//! Real control-plane misconfiguration extraction from decoded Layer-2 frames

use l2_codecs::{
    CdpLimits, HsrpAuthPosture, IpFamily, MAX_CDP_BYTES, VrrpAuthPosture, VtpKind,
    classify_hsrp_v1_auth, classify_hsrp_v2_auth, classify_vrrp_auth, decode_cdp, decode_dtp,
    decode_stp, decode_vtp,
};
use l2_core::{EthernetFrame, FrameField};
use l2_discovery::{Fingerprint, FingerprintStatus, Protocol, ip_header, ip_packet};

use crate::{
    InterfaceObservation, MisconfigurationKind, MisconfigurationObservation, ResourceLimit,
    ResourceLimitStatus,
};

const MAX_MISCONFIGURATIONS_PER_INTERFACE: usize = 64;
const SNAP_HEADER_LEN: usize = 8;
const CDP_LIMITS: CdpLimits = CdpLimits::new(MAX_CDP_BYTES / 4, MAX_CDP_BYTES);

/// Inspect one decoded Ethernet frame for concrete Layer-2 security misconfigurations
///
/// Returns `true` if a new misconfiguration observation was recorded and its packet
/// should be retained as evidence
pub fn collect(
    interface: &mut InterfaceObservation,
    frame: &EthernetFrame<'_>,
    discovery: Option<Fingerprint>,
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
    if matches!(frame.field, FrameField::Length(_))
        && frame.payload.starts_with(&[0x42, 0x42, 0x03])
        && let Ok(stp) = decode_stp(frame.payload)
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
                format_mac(root.mac),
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
    match posture {
        HsrpAuthPosture::NoneOrEmpty => record(
            interface,
            MisconfigurationKind::HsrpWeakAuth,
            sequence,
            format!(
                "{version} advertisement from {} uses no authentication",
                format_mac(frame.source)
            ),
            limits,
        ),
        HsrpAuthPosture::DefaultCisco => record(
            interface,
            MisconfigurationKind::HsrpWeakAuth,
            sequence,
            format!(
                "{version} advertisement from {} uses default 'cisco' plaintext authentication",
                format_mac(frame.source)
            ),
            limits,
        ),
        HsrpAuthPosture::Plaintext => record(
            interface,
            MisconfigurationKind::HsrpPlaintextAuth,
            sequence,
            format!(
                "{version} advertisement from {} uses plaintext authentication instead of MD5",
                format_mac(frame.source)
            ),
            limits,
        ),
        HsrpAuthPosture::Md5 => false,
    }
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
    match posture {
        VrrpAuthPosture::None => record(
            interface,
            MisconfigurationKind::VrrpNoAuth,
            sequence,
            format!(
                "VRRP advertisement from {} carries no built-in authentication",
                format_mac(frame.source)
            ),
            limits,
        ),
        VrrpAuthPosture::SimpleText => record(
            interface,
            MisconfigurationKind::VrrpPlaintextAuth,
            sequence,
            format!(
                "VRRPv2 advertisement from {} uses deprecated plaintext authentication",
                format_mac(frame.source)
            ),
            limits,
        ),
        VrrpAuthPosture::IpAuthHeader => false,
    }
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
            format_mac(frame.source)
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
            format_mac(frame.source),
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
    let Ok(cdp) = decode_cdp(body, CDP_LIMITS) else {
        return false;
    };
    let (has_version, has_platform, has_mgmt) = scan_cdp_disclosure_tlvs(body);
    if !has_version && !has_platform && !has_mgmt {
        return false;
    }
    let device = String::from_utf8_lossy(cdp.device.value);
    record(
        interface,
        MisconfigurationKind::CdpMetadataDisclosure,
        sequence,
        format!(
            "CDP advertisement from {} (device='{}') exposes metadata (software_version={has_version}, platform={has_platform}, addresses={has_mgmt})",
            format_mac(frame.source),
            device.escape_debug(),
        ),
        limits,
    )
}

fn scan_cdp_disclosure_tlvs(body: &[u8]) -> (bool, bool, bool) {
    let Some(mut remaining) = body.get(4..) else {
        return (false, false, false);
    };
    let (mut has_version, mut has_platform, mut has_mgmt) = (false, false, false);
    while let Some((hdr, rest)) = remaining.split_first_chunk::<4>() {
        let kind = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let Some(value_len) = len.checked_sub(4) else {
            break;
        };
        let Some((_, next)) = rest.split_at_checked(value_len) else {
            break;
        };
        // CDP TLV 2/22 = Addresses/Management, TLV 5 = Software Version, TLV 6 = Platform
        match kind {
            2 | 22 => has_mgmt = true,
            5 => has_version = true,
            6 => has_platform = true,
            _ => {}
        }
        remaining = next;
    }
    (has_version, has_platform, has_mgmt)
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
    let mut parts = Vec::with_capacity(frame.vlan_tags.len());
    for tag in &frame.vlan_tags {
        parts.push(format!("0x{:04x}:{}", tag.tpid, tag.tci & 0x0fff));
    }
    parts.join(" -> ")
}

fn format_mac(bytes: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = bytes;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}
