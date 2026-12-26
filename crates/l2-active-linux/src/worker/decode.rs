//! Typed OPEN-record decoding and independent probe reconstruction

use std::{
    io,
    net::Ipv4Addr,
    num::NonZeroU8,
    time::{Duration, Instant},
};

use l2_active::{
    ArpProbe, NdpProbe,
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
    switching::{
        dtp::DtpProbe,
        vtp::{
            VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDatabaseSnapshot, VtpDeleteMode,
            VtpDeleteVlanProbe, VtpEthernetVlan, VtpVersion,
        },
    },
};
use l2_core::MacAddress;

use crate::{
    intent::{ActiveAssessmentAcknowledgement, Intent, ListenKind, MplsScope},
    invalid_input,
    wire::{self, Reader, read_trailer},
};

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

pub(super) fn decode_open_intent(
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
            let canary_identity = wire::read_canary_identity(reader)?;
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
    let current_vlans = reader.read_vec(read_vtp_vlan)?;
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
    let tlvs = reader.read_vec(|reader| {
        let tag = reader.u8()?;
        let values = reader.read_vec(Reader::u16)?;
        Ok(l2_active::switching::vtp::VtpVlanTlv { tag, values })
    })?;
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
