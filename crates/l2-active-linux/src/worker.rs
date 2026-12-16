use crate::{
    InterfaceSelector,
    channel::{Channel, Peer},
    direct::DirectLink,
    intent::{ActiveAssessmentAcknowledgement, Intent, ListenKind, MplsScope},
    packet::errno,
    wire::{self, Reader, Writer},
};
use l2_active::{
    ActiveLink, ArpProbe, Limits, NdpProbe, ReceiveEvent,
    canary::CanaryTx,
    dhcp::{
        DhcpDiscoverLoadProbe, DhcpProbe, DhcpReleaseProbe, DhcpRogueServerProbe,
        DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
    },
    dhcpv6::Dhcpv6Probe,
    discovery::{CdpAdvertiseProbe, CdpLoadProbe},
    dot1x::{Dot1xProbe, Dot1xRelayProbe, RelayDestination},
    first_hop::hsrp::HsrpActiveProbe,
    mpls::{MplsIcmpEchoProbe, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
    router::RouterProbe,
    stp::{StpGuardProbe, StpTcnProbe},
    switching::dtp::DtpProbe,
    switching::vtp::{
        VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDatabaseSnapshot, VtpDeleteMode,
        VtpDeleteVlanProbe, VtpEthernetVlan, VtpVersion,
    },
};
use l2_capture::{CapturedFrame, Direction};
use l2_onpath::MacAddress;
use nix::{
    poll::{PollFd, PollFlags, poll},
    unistd::dup,
};
use std::{
    io,
    net::Ipv4Addr,
    num::NonZeroU8,
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_RESERVE: Duration = Duration::from_secs(2);

#[cfg(test)]
#[path = "../tests/worker/admission.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/worker/discovery.rs"]
mod discovery_tests;

#[cfg(test)]
#[path = "../tests/worker/operation.rs"]
mod operation_tests;

#[cfg(test)]
#[path = "../tests/worker/extended.rs"]
mod extended_tests;

struct VtpTransactionFields<'a> {
    version: VtpVersion,
    domain: &'a [u8],
    learned_revision: u32,
    updater: Ipv4Addr,
    current_vlans: Vec<VtpEthernetVlan>,
}

impl VtpTransactionFields<'_> {
    fn snapshot(&self, source_mac: MacAddress) -> io::Result<VtpDatabaseSnapshot> {
        VtpDatabaseSnapshot::from_fields(
            source_mac,
            self.version,
            self.domain,
            self.learned_revision,
            &self.current_vlans,
        )
        .map_err(invalid_input)
    }
}

/// Run the inherited, credential-checked one-operation worker protocol
///
/// This entry point is for the separately installed helper binary
///
/// # Errors
/// Returns an error if the inherited channel, request, or operation fails
pub fn run_helper() -> io::Result<()> {
    let fd = dup(io::stdin().as_fd()).map_err(errno)?;
    let control = dup(io::stdout().as_fd()).map_err(errno)?;
    let peer = l2_helper::process_security::verify_parent_peer(&fd, false, false)?;
    let channel = Channel::from_owned(
        fd,
        Peer {
            pid: peer.pid,
            uid: peer.uid,
        },
    )?;
    let startup_deadline = Instant::now() + STARTUP_TIMEOUT;
    if let Err(error) = crate::privileges::restrict_startup() {
        channel.send(&wire::error_record(&error), startup_deadline)?;
        return Err(error);
    }
    let request = channel.receive(startup_deadline)?;
    let opened = open_request(&request).and_then(|opened| {
        // The already-bound socket remains usable after dropping raw authority
        crate::privileges::drop_all()?;
        Ok(opened)
    });
    let (mut link, deadline) = match opened {
        Ok(value) => value,
        Err(error) => {
            channel.send(&wire::error_record(&error), startup_deadline)?;
            return Err(error);
        }
    };
    let operation_deadline = deadline + CLEANUP_RESERVE;
    let cancelled = Arc::new(AtomicBool::new(false));
    if let Err(error) = start_cancellation_monitor(control, Arc::clone(&cancelled)) {
        channel.send(&wire::error_record(&error), startup_deadline)?;
        return Err(error);
    }
    let frame = link.request_frame();
    let mut opened = Writer::with_capacity(wire::OK, frame.len() + 14)?;
    opened.u8(link.request_tag());
    opened.u16(link.request_profile());
    opened.u16(u16::try_from(frame.len()).map_err(io::Error::other)?);
    opened.bytes(frame);
    opened.u64(link.deadline_bound());
    channel.send(&opened.finish(), startup_deadline)?;
    loop {
        let request = channel.receive(operation_deadline)?;
        let mut reader = Reader::new(&request);
        let opcode = reader.u8()?;
        if opcode == wire::CLOSE {
            reader.finish()?;
            // Release the raw socket before acknowledging a clean close
            drop(link);
            channel.send(&Writer::new(wire::OK).finish(), operation_deadline)?;
            return Ok(());
        }
        let response = match operation(opcode, reader, &mut link, &cancelled) {
            Ok(response) => response,
            Err(error) => wire::error_record(&error),
        };
        channel.send(&response, operation_deadline)?;
    }
}

fn open_request(bytes: &[u8]) -> io::Result<(DirectLink, Instant)> {
    let mut reader = Reader::new(bytes);
    if reader.u8()? != wire::OPEN || reader.u8()? != wire::VERSION {
        return Err(wire::invalid_record());
    }
    let kind = reader.u8()?;
    let name = std::str::from_utf8(reader.u8_slice()?).map_err(|_| wire::invalid_record())?;
    let selector = InterfaceSelector::new(name)?;
    let identity = wire::read_identity(&mut reader)?;
    let vlan = wire::read_vlan(&mut reader, identity)?;
    let mac = reader.mac()?;
    let profile = reader.u16()?;
    let (intent, requested) = decode_open_intent(&mut reader, kind, profile, mac)?;
    reader.finish()?;
    let deadline = requested.min(Instant::now() + intent.limits().timeout());
    let link = DirectLink::open(&selector, identity, vlan, intent, deadline)?;
    Ok((link, deadline))
}

fn read_trailer(reader: &mut Reader<'_>) -> io::Result<(Limits, Instant)> {
    let limits = Limits::new(
        Duration::from_millis(u64::from(reader.u32()?)),
        reader.u32()?,
        reader.u64()?,
    )
    .map_err(invalid_input)?;
    let requested = crate::deadline::decode_deadline(reader.u64()?)?;
    Ok((limits, requested))
}

fn decode_open_intent(
    reader: &mut Reader<'_>,
    kind: u8,
    profile: u16,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    if !matches!(kind, 7 | 8 | 22) && profile != 0 {
        return Err(wire::invalid_record());
    }
    if let Some(listen) = read_listen_kind(reader, kind, profile)? {
        let (limits, requested) = read_trailer(reader)?;
        return Ok((Intent::listen(mac, limits, listen), requested));
    }
    match kind {
        1 | 2 | 3 | 6 | 13 | 14 => decode_core_probe(reader, kind, mac),
        16 | 17 | 32 => decode_canary_tx(reader, kind, mac),
        18 | 19 | 20 | 22 | 24 | 26 => decode_control_probe(reader, kind, profile, mac),
        23 | 36 | 37 => decode_dhcp_active(reader, kind, mac),
        25 | 34 | 35 => decode_vtp_active(reader, kind, mac),
        27 | 30 | 31 => decode_mpls_active(reader, kind, mac),
        29 => decode_dot1x_relay(reader, mac),
        38..=64 => crate::intent::decode_extended_open(kind, reader, mac),
        _ => Err(wire::invalid_record()),
    }
}

fn read_listen_kind(
    reader: &mut Reader<'_>,
    kind: u8,
    profile: u16,
) -> io::Result<Option<ListenKind>> {
    Ok(Some(match kind {
        4 => ListenKind::Discovery,
        5 => ListenKind::Stp,
        7 => ListenKind::Vrrp {
            vrid: NonZeroU8::new(u8::try_from(profile).map_err(|_| wire::invalid_record())?),
        },
        8 => ListenKind::Hsrp {
            group: if profile == 0 {
                None
            } else {
                Some(u8::try_from(profile - 1).map_err(|_| wire::invalid_record())?)
            },
        },
        9 => ListenKind::Dtp,
        10 => ListenKind::Vtp,
        11 => ListenKind::Mpls,
        12 => ListenKind::Isl,
        15 => ListenKind::Canary,
        21 => ListenKind::CanaryDoubleTagged {
            outer_vlan: reader.u16()?,
            inner_vlan: reader.u16()?,
        },
        28 => ListenKind::Dot1xRelay,
        33 => ListenKind::CanarySingleTagged {
            vlan: reader.u16()?,
        },
        _ => return Ok(None),
    }))
}

fn decode_core_probe(
    reader: &mut Reader<'_>,
    kind: u8,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    match kind {
        1 => {
            let source = reader.ipv4()?;
            let target = reader.ipv4()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = ArpProbe::new(mac, source, target, None, limits).map_err(invalid_input)?;
            Ok((Intent::arp(&probe)?, requested))
        }
        2 => {
            let transaction = reader.non_zero_u32()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = DhcpProbe::new(mac, transaction, None, limits).map_err(invalid_input)?;
            Ok((Intent::dhcp(&probe)?, requested))
        }
        3 => {
            let source = reader.ipv6()?;
            let prefix_len = reader.u8()?;
            let target = reader.ipv6()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = NdpProbe::new(mac, source, prefix_len, target, None, limits)
                .map_err(invalid_input)?;
            Ok((Intent::ndp(&probe)?, requested))
        }
        6 => {
            match reader.u8()? {
                1 => {}
                0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "802.1X requires dedicated-interface acknowledgement",
                    ));
                }
                _ => return Err(wire::invalid_record()),
            }
            let (limits, requested) = read_trailer(reader)?;
            Ok((
                Intent::dot1x(&Dot1xProbe::new(mac, limits).map_err(invalid_input)?)?,
                requested,
            ))
        }
        13 => {
            let source = reader.ipv6()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = RouterProbe::new(mac, source, None, limits).map_err(invalid_input)?;
            Ok((Intent::router_solicit(&probe)?, requested))
        }
        14 => {
            let source = reader.ipv6()?;
            let transaction = reader.array::<3>()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                Dhcpv6Probe::new(mac, source, transaction, None, limits).map_err(invalid_input)?;
            Ok((Intent::dhcpv6(&probe)?, requested))
        }
        _ => Err(wire::invalid_record()),
    }
}

fn decode_canary_tx(
    reader: &mut Reader<'_>,
    kind: u8,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    let destination = reader.array::<6>()?;
    let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
    let tx = match kind {
        16 => {
            let (limits, requested) = read_trailer(reader)?;
            return Ok((
                Intent::canary_tx(
                    &CanaryTx::from_payload(mac, destination, payload, limits)
                        .map_err(invalid_input)?,
                )?,
                requested,
            ));
        }
        32 => {
            require_active_ack(reader)?;
            let vlan = reader.u16()?;
            let (limits, requested) = read_trailer(reader)?;
            (
                CanaryTx::from_single_tagged_payload(mac, destination, vlan, payload, limits)
                    .map_err(invalid_input)?,
                requested,
            )
        }
        17 => {
            require_active_ack(reader)?;
            let outer_vlan = reader.u16()?;
            let inner_vlan = reader.u16()?;
            let (limits, requested) = read_trailer(reader)?;
            (
                CanaryTx::from_double_tagged_payload(
                    mac,
                    destination,
                    outer_vlan,
                    inner_vlan,
                    payload,
                    limits,
                )
                .map_err(invalid_input)?,
                requested,
            )
        }
        _ => return Err(wire::invalid_record()),
    };
    Ok((Intent::canary_tx(&tx.0)?, tx.1))
}

fn decode_control_probe(
    reader: &mut Reader<'_>,
    kind: u8,
    profile: u16,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    match kind {
        18 => {
            let domain = reader.u8_slice()?;
            let interval_ms = reader.u16()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = DtpProbe::new(
                mac,
                domain,
                Duration::from_millis(u64::from(interval_ms)),
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::dtp_probe(&probe)?, requested))
        }
        19 => {
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            Ok((
                Intent::stp_guard_probe(&StpGuardProbe::new(mac, limits).map_err(invalid_input)?)?,
                requested,
            ))
        }
        20 => {
            let device = reader.u8_slice()?;
            let port = reader.u8_slice()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = CdpAdvertiseProbe::new(mac, device, port, limits).map_err(invalid_input)?;
            Ok((Intent::cdp_advertise_probe(&probe)?, requested))
        }
        22 => {
            let source = reader.ipv4()?;
            let virtual_ip = reader.ipv4()?;
            let group = reader.u8()?;
            let authentication = reader.array::<8>()?;
            require_active_ack(reader)?;
            if profile != u16::from(group) + 1 {
                return Err(wire::invalid_record());
            }
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                HsrpActiveProbe::new(mac, source, virtual_ip, group, authentication, limits)
                    .map_err(invalid_input)?;
            Ok((Intent::hsrp_active_probe(&probe)?, requested))
        }
        24 => {
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            Ok((
                Intent::stp_tcn_probe(&StpTcnProbe::new(mac, limits).map_err(invalid_input)?)?,
                requested,
            ))
        }
        26 => {
            let device_prefix = reader.u8_slice()?;
            let port = reader.u8_slice()?;
            let identity_count = reader.u8()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = CdpLoadProbe::new(mac, device_prefix, port, identity_count, limits)
                .map_err(invalid_input)?;
            Ok((Intent::cdp_load_probe(&probe)?, requested))
        }
        _ => Err(wire::invalid_record()),
    }
}

fn decode_dhcp_active(
    reader: &mut Reader<'_>,
    kind: u8,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    match kind {
        23 => {
            let client_ip = reader.ipv4()?;
            let server_mac = reader.mac()?;
            let server_ip = reader.ipv4()?;
            let transaction = reader.non_zero_u32()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                DhcpReleaseProbe::new(mac, client_ip, server_mac, server_ip, transaction, limits)
                    .map_err(invalid_input)?;
            Ok((Intent::dhcp_release(&probe)?, requested))
        }
        36 => {
            let seed = reader.non_zero_u32()?;
            let count = reader.u8()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                DhcpDiscoverLoadProbe::new(mac, seed, count, limits).map_err(invalid_input)?;
            Ok((
                Intent::dhcp_discover_load(
                    &probe,
                    ActiveAssessmentAcknowledgement::from_validated_wire(),
                )?,
                requested,
            ))
        }
        37 => decode_dhcp_rogue_server(reader, mac),
        _ => Err(wire::invalid_record()),
    }
}

fn decode_dhcp_rogue_server(
    reader: &mut Reader<'_>,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    let scope = DhcpServerScope::new(
        reader.mac()?,
        reader.ipv4()?,
        reader.mac()?,
        reader.non_zero_u32()?,
    )
    .map_err(invalid_input)?;
    let lease = DhcpServerLease::new(
        reader.ipv4()?,
        reader.ipv4()?,
        reader.ipv4()?,
        reader.ipv4()?,
        reader.u32()?,
        reader.u32()?,
        std::str::from_utf8(reader.u8_slice()?).map_err(invalid_input)?,
    )
    .map_err(invalid_input)?;
    let final_response = match reader.u8()? {
        1 => DhcpServerFinalResponse::Ack,
        2 => DhcpServerFinalResponse::Nak,
        _ => return Err(wire::invalid_record()),
    };
    require_active_ack(reader)?;
    let (limits, requested) = read_trailer(reader)?;
    if scope.server_mac() != mac {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DHCP server identity must match the selected interface",
        ));
    }
    let probe =
        DhcpRogueServerProbe::new(scope, lease, final_response, limits).map_err(invalid_input)?;
    Ok((
        Intent::dhcp_rogue_server(
            &probe,
            ActiveAssessmentAcknowledgement::from_validated_wire(),
        )?,
        requested,
    ))
}

fn decode_vtp_active(
    reader: &mut Reader<'_>,
    kind: u8,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    match kind {
        25 => {
            let domain = reader.u8_slice()?;
            let revision = reader.u32()?;
            let vlan_id = reader.u16()?;
            let vlan_name = reader.u8_slice()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = VtpAddVlanProbe::new(mac, domain, revision, vlan_id, vlan_name, limits)
                .map_err(invalid_input)?;
            Ok((Intent::vtp_add_vlan_probe(&probe)?, requested))
        }
        34 => {
            let fields = read_vtp_transaction(reader)?;
            let added = read_vtp_vlan(reader)?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let snapshot = fields.snapshot(mac)?;
            let probe = VtpAddVlanTransactionProbe::from_snapshot(
                mac,
                fields.updater,
                &snapshot,
                added,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::vtp_add_vlan_transaction(&probe)?, requested))
        }
        35 => {
            let fields = read_vtp_transaction(reader)?;
            let mode = match reader.u8()? {
                1 => VtpDeleteMode::One(reader.u16()?),
                2 => VtpDeleteMode::AllUserVlans,
                _ => return Err(wire::invalid_record()),
            };
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let snapshot = fields.snapshot(mac)?;
            let probe =
                VtpDeleteVlanProbe::from_snapshot(mac, fields.updater, &snapshot, mode, limits)
                    .map_err(invalid_input)?;
            Ok((
                Intent::vtp_delete_vlan_transaction_from_snapshot(&probe, &snapshot)?,
                requested,
            ))
        }
        _ => Err(wire::invalid_record()),
    }
}

fn read_mpls_scope(reader: &mut Reader<'_>) -> io::Result<MplsScope> {
    let destination_mac = reader.mac()?;
    let labels = match reader.u8()? {
        1 => MplsProbeLabels::Single(reader.u32()?),
        2 => MplsProbeLabels::Double {
            outer: reader.u32()?,
            inner: reader.u32()?,
        },
        _ => return Err(wire::invalid_record()),
    };
    Ok(MplsScope {
        destination_mac,
        labels,
        source_ip: reader.ipv4()?,
        destination_ip: reader.ipv4()?,
    })
}

fn decode_mpls_active(
    reader: &mut Reader<'_>,
    kind: u8,
    mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    let scope = read_mpls_scope(reader)?;
    match kind {
        27 => {
            let source_port = reader.non_zero_u16()?;
            let destination_port = reader.non_zero_u16()?;
            let canary_identity = l2_canary::CanaryIdentity::new(
                l2_canary::RunId::from_recorded(reader.array::<{ l2_canary::ID_LEN }>()?)
                    .map_err(invalid_input)?,
                l2_canary::AgentId::new(reader.array::<{ l2_canary::ID_LEN }>()?)
                    .map_err(invalid_input)?,
                l2_canary::AgentId::new(reader.array::<{ l2_canary::ID_LEN }>()?)
                    .map_err(invalid_input)?,
            )
            .map_err(invalid_input)?;
            let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = MplsUdpProbe::from_authenticated_payload(
                mac,
                scope.destination_mac,
                scope.labels,
                scope.source_ip,
                scope.destination_ip,
                source_port,
                destination_port,
                canary_identity,
                payload,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::mpls_udp_probe(&probe)?, requested))
        }
        30 => {
            let source_port = reader.non_zero_u16()?;
            let destination_port = reader.non_zero_u16()?;
            let sequence = reader.u32()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = MplsTcpSynProbe::new(
                mac,
                scope.destination_mac,
                scope.labels,
                scope.source_ip,
                scope.destination_ip,
                source_port,
                destination_port,
                sequence,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::mpls_tcp_syn_probe(&probe)?, requested))
        }
        31 => {
            let identifier = reader.u16()?;
            let sequence = reader.u16()?;
            require_active_ack(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = MplsIcmpEchoProbe::new(
                mac,
                scope.destination_mac,
                scope.labels,
                scope.source_ip,
                scope.destination_ip,
                identifier,
                sequence,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::mpls_icmp_echo_probe(&probe)?, requested))
        }
        _ => Err(wire::invalid_record()),
    }
}

fn decode_dot1x_relay(reader: &mut Reader<'_>, mac: MacAddress) -> io::Result<(Intent, Instant)> {
    let ingress_source = reader.mac()?;
    let destination = match reader.u8()? {
        0 => RelayDestination::PaeGroup,
        1 => RelayDestination::Unicast(reader.mac()?),
        _ => return Err(wire::invalid_record()),
    };
    let version = reader.u8()?;
    let eap_len = usize::from(reader.u16()?);
    let eap = reader.take(eap_len)?;
    let transparent = reader.bool()?;
    require_active_ack(reader)?;
    let (limits, requested) = read_trailer(reader)?;
    let probe = if transparent {
        Dot1xRelayProbe::from_eap_transparent(ingress_source, destination, version, eap, limits)
    } else {
        Dot1xRelayProbe::from_eap(ingress_source, mac, destination, version, eap, limits)
    }
    .map_err(invalid_input)?;
    Ok((Intent::dot1x_relay_on(&probe, mac)?, requested))
}

fn read_vtp_transaction<'a>(reader: &mut Reader<'a>) -> io::Result<VtpTransactionFields<'a>> {
    let version = VtpVersion::try_from(reader.u8()?).map_err(invalid_input)?;
    let domain = reader.u8_slice()?;
    let learned_revision = reader.u32()?;
    let updater = reader.ipv4()?;
    let count = usize::from(reader.u8()?);
    let mut current_vlans = Vec::new();
    current_vlans
        .try_reserve_exact(count)
        .map_err(io::Error::other)?;
    for _ in 0..count {
        current_vlans.push(read_vtp_vlan(reader)?);
    }
    Ok(VtpTransactionFields {
        version,
        domain,
        learned_revision,
        updater,
        current_vlans,
    })
}

fn read_vtp_vlan(reader: &mut Reader<'_>) -> io::Result<VtpEthernetVlan> {
    let id = reader.u16()?;
    let status = reader.u8()?;
    let vlan_type = reader.u8()?;
    let mtu = reader.u16()?;
    let said = reader.u32()?;
    let name = reader.u8_slice()?;
    let tlv_count = usize::from(reader.u8()?);
    let mut tlvs = Vec::new();
    tlvs.try_reserve_exact(tlv_count)
        .map_err(io::Error::other)?;
    for _ in 0..tlv_count {
        let tag = reader.u8()?;
        let value_count = usize::from(reader.u8()?);
        let mut values = Vec::new();
        values
            .try_reserve_exact(value_count)
            .map_err(io::Error::other)?;
        for _ in 0..value_count {
            values.push(reader.u16()?);
        }
        tlvs.push(l2_active::switching::vtp::VtpVlanTlv { tag, values });
    }
    VtpEthernetVlan::from_fields(id, status, vlan_type, mtu, said, name, &tlvs)
        .map_err(invalid_input)
}

fn require_active_ack(reader: &mut Reader<'_>) -> io::Result<()> {
    if reader.u8()? == 1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "active assessment requires explicit acknowledgement",
        ))
    }
}

fn operation(
    opcode: u8,
    mut reader: Reader<'_>,
    link: &mut DirectLink,
    cancelled: &AtomicBool,
) -> io::Result<Vec<u8>> {
    match opcode {
        wire::SEND => {
            let attempt = reader.u8()?;
            let deadline = crate::deadline::decode_deadline(reader.u64()?)?;
            reader.finish()?;
            // Sequence intents authorize a distinct independently reconstructed
            // frame per send. The explicit index prevents a retry after a kernel
            // failure from advancing to a different authorized frame.
            link.send_attempt(attempt, deadline, cancelled)?;
            Ok(Writer::new(wire::OK).finish())
        }
        wire::RECEIVE => {
            let encoded_deadline = reader.u64()?;
            let max_bytes = usize::try_from(reader.u32()?).map_err(io::Error::other)?;
            reader.finish()?;
            let deadline = match crate::deadline::decode_deadline(encoded_deadline) {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    // A slice known to end before the worker bound consumed no frame
                    let status =
                        if encoded_deadline > link.deadline_bound() && link.deadline_elapsed() {
                            wire::FINAL_TIMEOUT
                        } else {
                            wire::TIMEOUT
                        };
                    return Ok(Writer::new(status).finish());
                }
                Err(error) => return Err(error),
            };
            match link.receive(deadline, cancelled, max_bytes)? {
                ReceiveEvent::Frame(frame) => encode_frame(&frame),
                ReceiveEvent::TimedOut => Ok(Writer::new(wire::TIMEOUT).finish()),
                ReceiveEvent::BackendTimedOut => Ok(Writer::new(wire::FINAL_TIMEOUT).finish()),
                ReceiveEvent::Cancelled => Ok(Writer::new(wire::CANCELLED).finish()),
                ReceiveEvent::InterfaceDown => Ok(Writer::new(wire::DOWN).finish()),
            }
        }
        wire::PRE_SEND => {
            reader.finish()?;
            let mut writer = Writer::new(wire::USAGE);
            match link.pre_send_usage()? {
                Some(usage) => {
                    writer.u8(1);
                    writer.u32(usage.packets());
                    writer.u64(usage.bytes());
                }
                None => writer.u8(0),
            }
            Ok(writer.finish())
        }
        wire::BACKLOG => {
            reader.finish()?;
            let mut writer = Writer::new(wire::BACKLOG_RESULT);
            writer.u8(match link.capture_backlog()? {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            });
            Ok(writer.finish())
        }
        wire::LOSS => {
            reader.finish()?;
            let mut writer = Writer::new(wire::STATS);
            match link.capture_loss()? {
                Some(loss) => {
                    writer.u8(1);
                    writer.u64(loss);
                }
                None => writer.u8(0),
            }
            Ok(writer.finish())
        }
        _ => Err(wire::invalid_record()),
    }
}

fn encode_frame(frame: &CapturedFrame) -> io::Result<Vec<u8>> {
    let metadata = frame.metadata();
    let mut writer = Writer::with_capacity(wire::FRAME, frame.captured_len() + 16)?;
    writer.u8(u8::from(metadata.linux_interface().is_some()));
    writer.u8(match metadata.direction() {
        Direction::Inbound => 1,
        Direction::Outbound => 2,
        Direction::Unknown => 0,
    });
    match metadata.vlan() {
        Some(vlan) => {
            writer.u8(1);
            writer.u16(vlan.tpid);
            writer.u16(vlan.tci);
        }
        None => writer.u8(0),
    }
    writer.u32(metadata.original_len());
    writer.bytes(frame.bytes());
    let record = writer.finish();
    if record.len() > wire::MAX_RECORD {
        return Err(wire::invalid_record());
    }
    Ok(record)
}

fn start_cancellation_monitor(control: OwnedFd, cancelled: Arc<AtomicBool>) -> io::Result<()> {
    std::thread::Builder::new()
        .name("l2-active-cancel".into())
        .spawn(move || {
            let mut descriptors = [PollFd::new(
                control.as_fd(),
                PollFlags::POLLIN | PollFlags::POLLHUP,
            )];
            loop {
                match poll(&mut descriptors, 20_u16) {
                    Ok(0) | Err(nix::errno::Errno::EINTR) => {}
                    _ => {
                        cancelled.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        })?;
    Ok(())
}

fn invalid_input(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
