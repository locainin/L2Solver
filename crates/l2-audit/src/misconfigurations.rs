//! Real control-plane misconfiguration extraction from decoded Layer-2 frames

use l2_codecs::{
    HsrpAuthPosture, IpFamily, StpFrame, VrrpAuthPosture, VtpKind, classify_hsrp_v1_auth,
    classify_hsrp_v2_auth, classify_vrrp_auth, decode_dtp, decode_vtp,
};
use l2_core::{EthernetFrame, FrameField};
use l2_discovery::{Fingerprint, FingerprintStatus, Protocol, ip_header, ip_packet};
use std::fmt::Write;

use crate::{
    InterfaceObservation, MisconfigurationKind, MisconfigurationObservation, ResourceLimit,
    ResourceLimitStatus, inventory,
};

const MAX_MISCONFIGURATIONS_PER_INTERFACE: usize = 64;
const SNAP_HEADER_LEN: usize = 8;

/// Inspect one decoded Ethernet frame for concrete Layer-2 security misconfigurations
///
/// Returns `true` if a new misconfiguration observation was recorded and its packet
/// should be retained as evidence
pub fn collect(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    discovery: Option<Fingerprint>,
    stp: Option<&StpFrame<'_>>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let mut changed = false;
    if frame.vlan_tags.len() >= 2 {
        let stack = format_vlan_stack(frame);
        changed |= record(
            interface,
            MisconfigurationKind::DoubleTaggedVlan,
            sequence,
            format!("double-tagged 802.1Q frame observed with tag stack {stack}"),
            limits,
        );
    }
    if let Some(stp) = stp
        && let Some(root) = stp.root
        && root.priority == 0
    {
        changed |= record(
            interface,
            MisconfigurationKind::StpRootPriorityZero,
            sequence,
            format!(
                "STP BPDU advertises root bridge priority 0 (ext={}, mac={})",
                root.system_id_extension,
                inventory::mac(root.mac),
            ),
            limits,
        );
    }
    let Some(fp) = discovery else {
        return changed;
    };
    if fp.status != FingerprintStatus::Observed {
        return changed;
    }
    match fp.protocol {
        Protocol::Hsrp => changed |= inspect_hsrp(interface, frame, sequence, limits),
        Protocol::Vrrp => changed |= inspect_vrrp(interface, frame, sequence, limits),
        Protocol::Dtp => changed |= inspect_dtp(interface, frame, sequence, limits),
        Protocol::Vtp => changed |= inspect_vtp(interface, frame, sequence, limits),
        Protocol::Cdp => changed |= inspect_cdp(interface, frame, sequence, limits),
        _ => {}
    }
    changed
}

fn inspect_hsrp(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let Some(packet) = ip_packet(frame) else {
        return false;
    };
    let Some(transport) = packet.transport else {
        return false;
    };
    let payload = transport.payload;
    let (version, posture) = if payload.first() == Some(&1) {
        let Some(posture) = classify_hsrp_v2_auth(payload) else {
            return false;
        };
        ("HSRPv2", posture)
    } else {
        let Some(posture) = classify_hsrp_v1_auth(payload) else {
            return false;
        };
        ("HSRPv1", posture)
    };
    let (kind, reason) = match posture {
        HsrpAuthPosture::NoneOrEmpty => {
            (MisconfigurationKind::HsrpWeakAuth, "uses no authentication")
        }
        HsrpAuthPosture::DefaultCisco => (
            MisconfigurationKind::HsrpWeakAuth,
            "uses default 'cisco' plaintext authentication",
        ),
        HsrpAuthPosture::Plaintext => (
            MisconfigurationKind::HsrpPlaintextAuth,
            "uses plaintext authentication instead of MD5",
        ),
        HsrpAuthPosture::Md5 => return false,
    };
    record(
        interface,
        kind,
        sequence,
        format!(
            "{version} advertisement from {} {reason}",
            inventory::mac(frame.source)
        ),
        limits,
    )
}

fn inspect_vrrp(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let Some(header) = ip_header(frame) else {
        return false;
    };
    if header.protocol != 112 {
        return false;
    }
    let family = match frame.field {
        FrameField::EtherType(0x0800) => IpFamily::V4,
        FrameField::EtherType(0x86dd) => IpFamily::V6,
        _ => return false,
    };
    let Some(body) = frame.payload.get(header.header_len..) else {
        return false;
    };
    let Some(posture) = classify_vrrp_auth(body, family) else {
        return false;
    };
    let (kind, detail) = match posture {
        VrrpAuthPosture::None => (
            MisconfigurationKind::VrrpNoAuth,
            format!(
                "VRRP advertisement from {} carries no built-in authentication",
                inventory::mac(frame.source)
            ),
        ),
        VrrpAuthPosture::SimpleText => (
            MisconfigurationKind::VrrpPlaintextAuth,
            format!(
                "VRRPv2 advertisement from {} uses deprecated plaintext authentication",
                inventory::mac(frame.source)
            ),
        ),
        VrrpAuthPosture::IpAuthHeader => return false,
    };
    record(interface, kind, sequence, detail, limits)
}

fn inspect_dtp(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let Some(body) = frame.payload.get(SNAP_HEADER_LEN..) else {
        return false;
    };
    let Ok(dtp) = decode_dtp(body) else {
        return false;
    };
    let Some(status) = dtp.status else {
        return false;
    };
    // DTP Status TLV low nibble carries Trunk Administrative Status (3=desirable, 4=auto)
    let admin_mode = match status & 0x0f {
        0x03 => "dynamic desirable",
        0x04 => "dynamic auto",
        _ => return false,
    };
    record(
        interface,
        MisconfigurationKind::DtpNegotiableTrunk,
        sequence,
        format!(
            "DTP frame from {} advertises negotiable mode '{admin_mode}' (status=0x{status:02x})",
            inventory::mac(frame.source)
        ),
        limits,
    )
}

fn inspect_vtp(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let Some(body) = frame.payload.get(SNAP_HEADER_LEN..) else {
        return false;
    };
    let Ok(vtp) = decode_vtp(body) else {
        return false;
    };
    let domain = String::from_utf8_lossy(&vtp.domain);
    let extra = match &vtp.kind {
        VtpKind::Summary {
            revision, updater, ..
        } => format!("summary revision={revision} updater={updater}"),
        VtpKind::Subset {
            revision, vlans, ..
        } => format!("subset revision={revision} vlans={}", vlans.len()),
        VtpKind::Request { start_value } => format!("request start={start_value}"),
    };
    record(
        interface,
        MisconfigurationKind::VtpLegacyVersion,
        sequence,
        format!(
            "VTP v{} exposed from {} domain='{}' ({extra})",
            vtp.version,
            inventory::mac(frame.source),
            domain.escape_debug(),
        ),
        limits,
    )
}

fn inspect_cdp(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    sequence: u64,
    limits: &mut ResourceLimitStatus,
) -> bool {
    let Some(body) = frame.payload.get(SNAP_HEADER_LEN..) else {
        return false;
    };
    // Observed CDP fingerprints already passed decode_cdp including checksum
    let (Some(device), has_version, has_platform, has_mgmt) = scan_cdp_tlvs(body) else {
        return false;
    };
    if !has_version && !has_platform && !has_mgmt {
        return false;
    }
    let device = String::from_utf8_lossy(device);
    record(
        interface,
        MisconfigurationKind::CdpMetadataDisclosure,
        sequence,
        format!(
            "CDP advertisement from {} (device='{}') exposes metadata (software_version={has_version}, platform={has_platform}, addresses={has_mgmt})",
            inventory::mac(frame.source),
            device.escape_debug(),
        ),
        limits,
    )
}

fn scan_cdp_tlvs(body: &[u8]) -> (Option<&[u8]>, bool, bool, bool) {
    let Some(mut remaining) = body.get(4..) else {
        return (None, false, false, false);
    };
    let (mut device, mut has_version, mut has_platform, mut has_mgmt) = (None, false, false, false);
    while let Some((hdr, rest)) = remaining.split_first_chunk::<4>() {
        let kind = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let Some(value_len) = len.checked_sub(4) else {
            break;
        };
        let Some((value, next)) = rest.split_at_checked(value_len) else {
            break;
        };
        // Non-empty TLVs only: 1 = Device ID, 2/22 = Addresses, 5 = Software Version, 6 = Platform
        if !value.is_empty() {
            match kind {
                1 => device = Some(value),
                2 | 22 => has_mgmt = true,
                5 => has_version = true,
                6 => has_platform = true,
                _ => {}
            }
        }
        remaining = next;
    }
    (device, has_version, has_platform, has_mgmt)
}

fn record(
    interface: &mut InterfaceObservation,
    kind: MisconfigurationKind,
    packet: u64,
    detail: String,
    limits: &mut ResourceLimitStatus,
) -> bool {
    if interface
        .misconfigurations
        .iter()
        .any(|existing| existing.kind == kind && existing.detail == detail)
    {
        return false;
    }
    if interface.misconfigurations.len() >= MAX_MISCONFIGURATIONS_PER_INTERFACE {
        limits.mark(ResourceLimit::Misconfigurations);
        return false;
    }
    interface
        .misconfigurations
        .push(MisconfigurationObservation {
            kind,
            packet,
            detail,
        });
    true
}

fn format_vlan_stack(frame: &EthernetFrame<'_>) -> String {
    let mut output = String::with_capacity(frame.vlan_tags.len() * 14);
    for (index, tag) in frame.vlan_tags.iter().enumerate() {
        if index > 0 {
            output.push_str(" -> ");
        }
        let _ = write!(output, "0x{:04x}:{}", tag.tpid, tag.tci & 0x0fff);
    }
    output
}
