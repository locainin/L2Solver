//! Typed OPEN request serialization and helper reply decoding

use std::{io, net::Ipv4Addr, time::Instant};

use l2_active::{
    ReceiveEvent,
    canary::CanaryEncapsulation,
    dot1x::RelayDestination,
    mpls::MplsProbeLabels,
    switching::vtp::{VtpEthernetVlan, VtpVersion},
};
use l2_capture::{
    CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId, LinuxInterfaceIdentity,
    VlanAuxData,
};

use crate::{
    InterfaceInfo, InterfaceSelector,
    intent::{Intent, IntentKind, ListenKind, MplsScope},
    wire::{self, Reader, Writer},
};

pub fn open_record(
    selector: &InterfaceSelector,
    expected: &InterfaceInfo,
    intent: &Intent,
    deadline: u64,
) -> io::Result<Vec<u8>> {
    let mut writer = Writer::with_capacity(wire::OPEN, 128)?;
    writer.u8(wire::VERSION);
    writer.u8(intent.tag());
    writer.u8_bytes(selector.name().as_bytes())?;
    wire::write_identity(&mut writer, expected.identity());
    wire::write_vlan(&mut writer, expected.vlan());
    writer.bytes(&intent.source_mac().bytes());
    writer.u16(intent.profile());
    write_open_kind(&mut writer, intent.kind())?;
    writer.u32(u32::try_from(intent.limits().timeout().as_millis()).map_err(io::Error::other)?);
    writer.u32(intent.limits().max_received_packets());
    writer.u64(intent.limits().max_received_bytes());
    writer.u64(deadline);
    Ok(writer.finish())
}

fn write_vtp_transaction_header(
    writer: &mut Writer,
    version: VtpVersion,
    domain: &[u8],
    learned_revision: u32,
    updater: Ipv4Addr,
    vlans: &[VtpEthernetVlan],
) -> io::Result<()> {
    writer.u8(match version {
        VtpVersion::One => 1,
        VtpVersion::Two => 2,
    });
    writer.u8_bytes(domain)?;
    writer.u32(learned_revision);
    writer.ipv4(updater);
    writer.write_vec(vlans, write_vtp_vlan)
}

fn write_vtp_vlan(writer: &mut Writer, vlan: &VtpEthernetVlan) -> io::Result<()> {
    writer.u16(vlan.id());
    writer.u8(vlan.status());
    writer.u8(vlan.vlan_type());
    writer.u16(vlan.mtu());
    writer.u32(vlan.said());
    writer.u8_bytes(vlan.name())?;
    writer.write_vec(vlan.tlvs(), |writer, tlv| {
        writer.u8(tlv.tag);
        writer.write_vec(&tlv.values, |writer, value| {
            writer.u16(*value);
            Ok(())
        })
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive typed helper serializer is intentionally centralized"
)]
pub fn write_open_kind(writer: &mut Writer, kind: &IntentKind) -> io::Result<()> {
    match kind {
        IntentKind::Arp { source, target } => {
            writer.ipv4(*source);
            writer.ipv4(*target);
        }
        IntentKind::Dhcp { transaction } => writer.u32(transaction.get()),
        IntentKind::Ndp {
            source,
            prefix_len,
            target,
        } => {
            writer.ipv6(*source);
            writer.u8(*prefix_len);
            writer.ipv6(*target);
        }
        IntentKind::Listen(ListenKind::CanaryDoubleTagged {
            outer_vlan,
            inner_vlan,
        }) => {
            writer.u16(*outer_vlan);
            writer.u16(*inner_vlan);
        }
        IntentKind::Listen(ListenKind::CanarySingleTagged { vlan }) => writer.u16(*vlan),
        IntentKind::Listen(_) => {}
        IntentKind::Dot1x | IntentKind::StpGuardProbe | IntentKind::StpTcnProbe => writer.u8(1),
        IntentKind::RouterSolicit { source } => writer.ipv6(*source),
        IntentKind::Dhcpv6 {
            source,
            transaction,
        } => {
            writer.ipv6(*source);
            writer.bytes(transaction);
        }
        IntentKind::CanaryTx {
            destination,
            payload,
            encapsulation,
        } => {
            writer.bytes(destination);
            writer.bytes(payload);
            match encapsulation {
                CanaryEncapsulation::Untagged => {}
                CanaryEncapsulation::SingleTagged { vlan } => {
                    writer.u8(1);
                    writer.u16(*vlan);
                }
                CanaryEncapsulation::DoubleTagged {
                    outer_vlan,
                    inner_vlan,
                } => {
                    writer.u8(1);
                    writer.u16(*outer_vlan);
                    writer.u16(*inner_vlan);
                }
            }
        }
        IntentKind::DtpProbe {
            domain,
            interval_ms,
        } => {
            writer.u8_bytes(domain)?;
            writer.u16(*interval_ms);
            writer.u8(1);
        }
        IntentKind::CdpAdvertiseProbe { device, port } => {
            writer.u8_bytes(device)?;
            writer.u8_bytes(port)?;
            writer.u8(1);
        }
        IntentKind::CdpLoadProbe {
            device_prefix,
            port,
            identity_count,
        } => {
            writer.u8_bytes(device_prefix)?;
            writer.u8_bytes(port)?;
            writer.u8(*identity_count);
            writer.u8(1);
        }
        IntentKind::HsrpActiveProbe {
            source,
            virtual_ip,
            group,
            authentication,
        } => {
            writer.ipv4(*source);
            writer.ipv4(*virtual_ip);
            writer.u8(*group);
            writer.bytes(authentication);
            writer.u8(1);
        }
        IntentKind::DhcpRelease {
            client_ip,
            server_mac,
            server_ip,
            transaction,
        } => {
            writer.ipv4(*client_ip);
            writer.bytes(&server_mac.bytes());
            writer.ipv4(*server_ip);
            writer.u32(transaction.get());
            writer.u8(1);
        }
        IntentKind::DhcpDiscoverLoad {
            transaction_seed,
            identity_count,
            acknowledgement,
            ..
        } => {
            writer.u32(transaction_seed.get());
            writer.u8(*identity_count);
            writer.u8(acknowledgement.wire_value());
        }
        IntentKind::DhcpRogueServer {
            scope,
            lease,
            final_response,
            acknowledgement,
        } => {
            writer.bytes(&scope.server_mac().bytes());
            writer.ipv4(scope.server_ip());
            writer.bytes(&scope.client_mac().bytes());
            writer.u32(scope.transaction().get());
            writer.ipv4(lease.address());
            writer.ipv4(lease.subnet_mask());
            writer.ipv4(lease.router());
            writer.ipv4(lease.dns_server());
            writer.u32(lease.lease_seconds());
            writer.u32(lease.renew_seconds());
            writer.u8_bytes(lease.domain().as_bytes())?;
            writer.u8(match final_response {
                l2_active::dhcp::DhcpServerFinalResponse::Ack => 1,
                l2_active::dhcp::DhcpServerFinalResponse::Nak => 2,
            });
            writer.u8(acknowledgement.wire_value());
        }
        IntentKind::Dot1xRelay {
            ingress_source,
            destination,
            version,
            eap,
            transparent,
        } => {
            writer.bytes(&ingress_source.bytes());
            match destination {
                RelayDestination::PaeGroup => writer.u8(0),
                RelayDestination::Unicast(mac) => {
                    writer.u8(1);
                    writer.bytes(&mac.bytes());
                }
            }
            writer.u8(*version);
            writer.u16(u16::try_from(eap.len()).map_err(io::Error::other)?);
            writer.bytes(eap);
            writer.bool(*transparent);
            writer.u8(1);
        }
        IntentKind::VtpAddVlanProbe {
            domain,
            revision,
            vlan_id,
            vlan_name,
        } => {
            writer.u8_bytes(domain)?;
            writer.u32(*revision);
            writer.u16(*vlan_id);
            writer.u8_bytes(vlan_name)?;
            writer.u8(1);
        }
        IntentKind::VtpAddVlanTransaction {
            version,
            domain,
            learned_revision,
            updater,
            current_vlans,
            added_vlan,
        } => {
            write_vtp_transaction_header(
                writer,
                *version,
                domain,
                *learned_revision,
                *updater,
                current_vlans,
            )?;
            write_vtp_vlan(writer, added_vlan)?;
            writer.u8(1);
        }
        IntentKind::VtpDeleteVlanTransaction {
            version,
            domain,
            learned_revision,
            updater,
            current_vlans,
            mode,
        } => {
            write_vtp_transaction_header(
                writer,
                *version,
                domain,
                *learned_revision,
                *updater,
                current_vlans,
            )?;
            match mode {
                l2_active::switching::vtp::VtpDeleteMode::One(id) => {
                    writer.u8(1);
                    writer.u16(*id);
                }
                l2_active::switching::vtp::VtpDeleteMode::AllUserVlans => writer.u8(2),
            }
            writer.u8(1);
        }
        IntentKind::MplsUdpProbe {
            scope,
            source_port,
            destination_port,
            canary_identity,
            payload,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(source_port.get());
            writer.u16(destination_port.get());
            wire::write_canary_identity(writer, *canary_identity);
            writer.bytes(payload);
            writer.u8(1);
        }
        IntentKind::MplsTcpSynProbe {
            scope,
            source_port,
            destination_port,
            sequence,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(source_port.get());
            writer.u16(destination_port.get());
            writer.u32(*sequence);
            writer.u8(1);
        }
        IntentKind::MplsIcmpEchoProbe {
            scope,
            identifier,
            sequence,
        } => {
            write_mpls_scope(writer, *scope);
            writer.u16(*identifier);
            writer.u16(*sequence);
            writer.u8(1);
        }
        IntentKind::Extended(kind) => kind.write_open(writer)?,
    }
    Ok(())
}

fn write_mpls_scope(writer: &mut Writer, scope: MplsScope) {
    writer.bytes(&scope.destination_mac.bytes());
    match scope.labels {
        MplsProbeLabels::Single(label) => {
            writer.u8(1);
            writer.u32(label);
        }
        MplsProbeLabels::Double { outer, inner } => {
            writer.u8(2);
            writer.u32(outer);
            writer.u32(inner);
        }
    }
    writer.ipv4(scope.source_ip);
    writer.ipv4(scope.destination_ip);
}

pub(super) fn expect_ok(record: &[u8]) -> io::Result<()> {
    let mut reader = Reader::new(record);
    match reader.u8()? {
        wire::OK => reader.finish(),
        wire::ERROR => Err(wire::read_error(&mut reader)?),
        _ => Err(wire::invalid_record()),
    }
}

pub(super) fn expect_open(
    record: &[u8],
    expected_tag: u8,
    expected_profile: u16,
    expected: &[u8],
    requested_deadline: u64,
    client_deadline: Instant,
) -> io::Result<Instant> {
    let mut reader = Reader::new(record);
    match reader.u8()? {
        wire::OK => {
            if reader.u8()? != expected_tag {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper admitted a different operation",
                ));
            }
            if reader.u16()? != expected_profile {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper admitted a different listener selection",
                ));
            }
            let length = usize::from(reader.u16()?);
            let actual = reader.take(length)?;
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper reconstructed a different request",
                ));
            }
            let admitted_deadline = reader.u64()?;
            reader.finish()?;
            if admitted_deadline == 0 || admitted_deadline > requested_deadline {
                return Err(wire::invalid_record());
            }
            let admitted =
                client_deadline.min(crate::deadline::decode_deadline(admitted_deadline)?);
            crate::deadline::ensure_before(admitted)?;
            Ok(admitted)
        }
        wire::ERROR => Err(wire::read_error(&mut reader)?),
        _ => Err(wire::invalid_record()),
    }
}

pub(super) fn decode_receive_reply(
    response: &[u8],
    now: Instant,
    deadline: Instant,
    backend_deadline: Instant,
    identity: LinuxInterfaceIdentity,
    max_bytes: usize,
) -> io::Result<Option<ReceiveEvent>> {
    let mut reader = Reader::new(response);
    match reader.u8()? {
        wire::FRAME => {
            // IPC scheduling cannot turn a late read into timely evidence, but a deadline
            // boundary race is still a clean timeout rather than a transport failure
            if let Some(status) = crate::direct::deadline_status(now, deadline, backend_deadline) {
                return Ok(Some(status));
            }
            decode_frame(&mut reader, identity, max_bytes)
                .map(ReceiveEvent::Frame)
                .map(Some)
        }
        wire::TIMEOUT => {
            reader.finish()?;
            Ok(None)
        }
        wire::FINAL_TIMEOUT => {
            reader.finish()?;
            Ok(Some(ReceiveEvent::BackendTimedOut))
        }
        wire::CANCELLED => {
            reader.finish()?;
            Ok(Some(ReceiveEvent::Cancelled))
        }
        wire::DOWN => {
            reader.finish()?;
            Ok(Some(ReceiveEvent::InterfaceDown))
        }
        wire::ERROR => Err(wire::read_error(&mut reader)?),
        _ => Err(wire::invalid_record()),
    }
}

fn decode_frame(
    reader: &mut Reader<'_>,
    identity: LinuxInterfaceIdentity,
    max_bytes: usize,
) -> io::Result<CapturedFrame> {
    let source_matches = reader.bool()?;
    let direction = match reader.u8()? {
        0 => Direction::Unknown,
        1 => Direction::Inbound,
        2 => Direction::Outbound,
        _ => return Err(wire::invalid_record()),
    };
    let vlan = match reader.u8()? {
        0 => None,
        1 => Some(VlanAuxData {
            tpid: reader.u16()?,
            tci: reader.u16()?,
        }),
        _ => return Err(wire::invalid_record()),
    };
    let original_len = reader.u32()?;
    let bytes = reader.rest()?;
    if bytes.len() > max_bytes {
        return Err(wire::invalid_record());
    }
    let mut metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: identity.ifindex(),
        },
        original_len,
        None,
        None,
        direction,
        vlan,
        FcsStatus::Unknown,
    );
    if source_matches {
        metadata = metadata.with_linux_interface(identity);
    }
    CapturedFrame::new(crate::buffer::copy(bytes)?, metadata)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
