//! Fixed filters for typed extended operations

use crate::intent::ExtendedIntentKind;

use super::{
    AND, EQUAL, GREATER, GREATER_EQUAL, LOAD_BYTE, LOAD_BYTE_INDEXED, LOAD_HALF, LOAD_HALF_INDEXED,
    LOAD_WORD, LOAD_WORD_INDEXED, Label, Program, eapol_destination, ethernet_type,
    local_or_broadcast,
};

pub(super) fn apply(program: &mut Program, kind: &ExtendedIntentKind, local: [u8; 6]) {
    match kind {
        ExtendedIntentKind::RaGuard { .. }
        | ExtendedIntentKind::Dhcpv6Shield { .. }
        | ExtendedIntentKind::NeighborOverride { .. }
        | ExtendedIntentKind::TaggedArp { .. }
        | ExtendedIntentKind::ProviderQinQProbe { .. } => program.jump(Label::Reject),
        ExtendedIntentKind::ProviderQinQMonitor { stack, .. } => {
            provider_qinq_monitor(program, local, *stack);
        }
        ExtendedIntentKind::Vxlan {
            destination,
            vni,
            inner_source,
            steps,
            ..
        } => vxlan(program, *destination, *vni, *inner_source, steps),
        ExtendedIntentKind::IslCanary { .. } => super::isl::isl(program),
        ExtendedIntentKind::StpLoad { .. }
        | ExtendedIntentKind::StpAlternate { .. }
        | ExtendedIntentKind::Mstp { .. } => super::stp(program),
        ExtendedIntentKind::Pvst { .. } => pvst(program),
        ExtendedIntentKind::CdpRefresh { .. }
        | ExtendedIntentKind::LldpMed { .. }
        | ExtendedIntentKind::Dcbx { .. } => super::discovery(program),
        _ => apply_first_hop_and_access(program, kind, local),
    }
}

fn apply_first_hop_and_access(program: &mut Program, kind: &ExtendedIntentKind, local: [u8; 6]) {
    match kind {
        ExtendedIntentKind::HsrpAdvertisement { group, .. } => {
            super::hsrp::hsrp(program, Some(*group));
        }
        ExtendedIntentKind::VrrpV3 { family, vrid, .. } if family.is_ipv6() => {
            super::vrrp::vrrp_v6(program, std::num::NonZeroU8::new(*vrid));
        }
        ExtendedIntentKind::VrrpV3 { vrid, .. } => {
            super::vrrp::vrrp(program, std::num::NonZeroU8::new(*vrid));
        }
        ExtendedIntentKind::GlbpMonitor { group } => glbp(program, *group),
        ExtendedIntentKind::GlbpProbe { group, .. } => glbp(program, Some(*group)),
        ExtendedIntentKind::Lacp { .. } => lacp(program),
        ExtendedIntentKind::Pagp { .. } => cisco_snap(program, 0x0104),
        ExtendedIntentKind::Udld { .. } => cisco_snap(program, 0x0111),
        ExtendedIntentKind::MkaPosture { .. } => mka_posture(program, local),
        ExtendedIntentKind::EapolKeyMonitor {
            authenticator,
            supplicant,
            direction,
        } => eapol_key_for_direction(program, *authenticator, *supplicant, *direction, false),
        ExtendedIntentKind::EapolKeyRelay {
            authenticator,
            supplicant,
            direction,
            ..
        } => eapol_key_for_direction(program, *authenticator, *supplicant, *direction, true),
        ExtendedIntentKind::PppoeDiscovery { .. } => pppoe_discovery(program, local),
        ExtendedIntentKind::VtpDatabaseRequest {
            peer,
            version,
            domain,
            ..
        } => vtp_database_response(program, *peer, *version, domain),
        ExtendedIntentKind::RaGuard { .. }
        | ExtendedIntentKind::Dhcpv6Shield { .. }
        | ExtendedIntentKind::NeighborOverride { .. }
        | ExtendedIntentKind::TaggedArp { .. }
        | ExtendedIntentKind::ProviderQinQProbe { .. }
        | ExtendedIntentKind::ProviderQinQMonitor { .. }
        | ExtendedIntentKind::Vxlan { .. }
        | ExtendedIntentKind::IslCanary { .. }
        | ExtendedIntentKind::StpLoad { .. }
        | ExtendedIntentKind::StpAlternate { .. }
        | ExtendedIntentKind::Mstp { .. }
        | ExtendedIntentKind::Pvst { .. }
        | ExtendedIntentKind::CdpRefresh { .. }
        | ExtendedIntentKind::LldpMed { .. }
        | ExtendedIntentKind::Dcbx { .. } => program.jump(Label::Reject),
    }
}

fn eapol_key_for_direction(
    program: &mut Program,
    authenticator: l2_onpath::MacAddress,
    supplicant: l2_onpath::MacAddress,
    direction: l2_active::dot1x::EapolKeyRelayDirection,
    expect_opposite: bool,
) {
    let from_authenticator = matches!(
        direction,
        l2_active::dot1x::EapolKeyRelayDirection::AuthenticatorToSupplicant
    ) ^ expect_opposite;
    let (expected_source, expected_destination) = if from_authenticator {
        (authenticator, supplicant)
    } else {
        (supplicant, authenticator)
    };
    eapol_key(program, expected_source, expected_destination);
}

fn vxlan(
    program: &mut Program,
    destination: l2_active::vxlan::VxlanEndpoint,
    vni: u32,
    inner_source: l2_onpath::MacAddress,
    steps: &[l2_active::vxlan::VxlanAuthenticatedStep],
) {
    let Some((last, earlier)) = steps.split_last() else {
        program.jump(Label::Reject);
        return;
    };
    if earlier.is_empty() {
        let (local_prefix, local_suffix) = super::mac_parts(last.source().mac().bytes());
        program.load_eq(LOAD_WORD, 0, local_prefix);
        program.load_eq(LOAD_HALF, 4, local_suffix);
    } else {
        // Reject broadcast and multicast outer destinations across multi-VTEP mobility steps
        program.emit(LOAD_BYTE, 0);
        program.emit(AND, 1);
        program.require(EQUAL, 0);
    }
    let (remote_prefix, remote_suffix) = super::mac_parts(destination.mac().bytes());
    program.load_eq(LOAD_WORD, 6, remote_prefix);
    program.load_eq(LOAD_HALF, 10, remote_suffix);
    super::ipv4_header(program, 17, 0x3fff);
    program.load_eq(LOAD_WORD, 26, u32::from_be_bytes(destination.ip().octets()));

    program.emit(LOAD_WORD, 30);
    for step in earlier {
        program.branch(
            EQUAL,
            u32::from_be_bytes(step.source().ip().octets()),
            Some(Label::VxlanDestinationIp),
            None,
        );
    }
    program.require(EQUAL, u32::from_be_bytes(last.source().ip().octets()));
    program.mark(Label::VxlanDestinationIp);

    // X is the IPv4 header length. Bind the UDP port, fixed VXLAN flags, VNI, and inner target.
    program.load_eq(
        LOAD_HALF_INDEXED,
        16,
        u32::from(l2_active::vxlan::VXLAN_UDP_PORT),
    );
    program.load_eq(LOAD_WORD_INDEXED, 22, 0x0800_0000);
    program.load_eq(LOAD_WORD_INDEXED, 26, vni << 8);
    let (inner_prefix, inner_suffix) = super::mac_parts(inner_source.bytes());
    program.load_eq(LOAD_WORD_INDEXED, 30, inner_prefix);
    program.load_eq(LOAD_HALF_INDEXED, 34, inner_suffix);
    // The canary EtherType immediately after the inner source rules out unrelated VXLAN payloads.
    program.load_eq(LOAD_HALF_INDEXED, 42, u32::from(l2_canary::ETHER_TYPE));
    // Requiring a nonzero version byte also makes short out-of-bounds packets fail closed.
    program.load_eq(LOAD_BYTE_INDEXED, 44, u32::from(l2_canary::VERSION));
    program.accept();
}

fn provider_qinq_monitor(
    program: &mut Program,
    local: [u8; 6],
    stack: l2_active::dot1q::QinQStack,
) {
    let outer = stack.outer();
    let inner = stack.inner();
    program.emit(LOAD_HALF, 12);
    program.branch(
        EQUAL,
        u32::from(l2_canary::ETHER_TYPE),
        Some(Label::CanaryDestination),
        Some(Label::CanaryTagged),
    );
    program.mark(Label::CanaryTagged);
    // Branch on offset 16 so matching outer/inner TPIDs (e.g. 0x8100/0x8100) still match double tags
    program.emit(LOAD_HALF, 16);
    program.branch(
        EQUAL,
        u32::from(l2_canary::ETHER_TYPE),
        Some(Label::CanarySingleTag),
        Some(Label::CanaryDoubleTag),
    );
    program.mark(Label::CanarySingleTag);
    program.load_eq(LOAD_HALF, 12, u32::from(inner.tpid().wire()));
    program.load_eq(LOAD_HALF, 14, u32::from(inner.tci()));
    program.jump(Label::CanaryDestination);
    program.mark(Label::CanaryDoubleTag);
    // A still contains the inner TPID loaded at offset 16
    program.require(EQUAL, u32::from(inner.tpid().wire()));
    program.load_eq(LOAD_HALF, 12, u32::from(outer.tpid().wire()));
    program.load_eq(LOAD_HALF, 14, u32::from(outer.tci()));
    program.load_eq(LOAD_HALF, 18, u32::from(inner.tci()));
    program.load_eq(LOAD_HALF, 20, u32::from(l2_canary::ETHER_TYPE));
    program.mark(Label::CanaryDestination);
    local_or_broadcast(program, local);
}

fn glbp(program: &mut Program, group: Option<u16>) {
    let minimum_udp = if group.is_some() { 12 } else { 10 };
    super::ipv4_multicast_payload(
        program,
        [1, 0, 0x5e, 0, 0, 0x66],
        0xe000_0066,
        17,
        0x3fff,
        minimum_udp,
    );
    program.emit(LOAD_HALF_INDEXED, 14);
    program.require(EQUAL, 3222);
    program.emit(LOAD_HALF_INDEXED, 16);
    program.require(EQUAL, 3222);
    program.emit(LOAD_HALF_INDEXED, 18);
    program.require(GREATER_EQUAL, minimum_udp);
    // Require GLBP version 1 and Hello class 0
    program.emit(LOAD_HALF_INDEXED, 22);
    program.require(EQUAL, 0x0100);
    if let Some(group) = group {
        program.emit(LOAD_HALF_INDEXED, 24);
        program.require(EQUAL, u32::from(group));
    }
    program.accept();
}

fn lacp(program: &mut Program) {
    program.emit(LOAD_WORD, 0);
    program.require(EQUAL, 0x0180_c200);
    program.emit(LOAD_HALF, 4);
    program.require(EQUAL, 2);
    program.load_eq(LOAD_HALF, 12, 0x8809);
    program.load_eq(LOAD_HALF, 14, 0x0101);
    program.accept();
}

fn cisco_snap_header(program: &mut Program, dst_suffix: u32, protocol: u16) {
    program.emit(LOAD_WORD, 0);
    program.require(EQUAL, 0x0100_0ccc);
    program.load_eq(LOAD_HALF, 4, dst_suffix);
    program.emit(LOAD_HALF, 12);
    program.require(GREATER_EQUAL, 8);
    program.branch(GREATER, 1500, Some(Label::Reject), None);
    program.load_eq(LOAD_WORD, 14, 0xaaaa_0300);
    program.load_eq(LOAD_WORD, 18, 0x000c_0000 | u32::from(protocol));
}

fn cisco_snap(program: &mut Program, protocol: u16) {
    cisco_snap_header(program, 0xcccc, protocol);
    program.accept();
}

fn pvst(program: &mut Program) {
    cisco_snap_header(program, 0xcccd, 0x010b);
    program.accept();
}

fn mka_posture(program: &mut Program, local: [u8; 6]) {
    eapol_destination(program, local, None);
    // IEEE 802.1X assigns packet type 5 to MKA
    program.load_eq(LOAD_BYTE, 15, 5);
    program.accept();
}

fn eapol_key(
    program: &mut Program,
    expected_source: l2_onpath::MacAddress,
    expected_destination: l2_onpath::MacAddress,
) {
    let (source_prefix, source_suffix) = super::mac_parts(expected_source.bytes());
    program.load_eq(LOAD_WORD, 6, source_prefix);
    program.load_eq(LOAD_HALF, 10, source_suffix);
    program.emit(LOAD_WORD, 0);
    program.branch(
        EQUAL,
        0x0180_c200,
        Some(Label::EapolKeyDestinationSuffix),
        None,
    );
    let (destination_prefix, destination_suffix) = super::mac_parts(expected_destination.bytes());
    program.require(EQUAL, destination_prefix);
    program.load_eq(LOAD_HALF, 4, destination_suffix);
    program.jump(Label::EapolKeyEnvelope);
    program.mark(Label::EapolKeyDestinationSuffix);
    program.load_eq(LOAD_HALF, 4, 3);
    program.mark(Label::EapolKeyEnvelope);
    program.load_eq(LOAD_HALF, 12, 0x888e);
    program.load_eq(LOAD_BYTE, 15, 3);
    // Touch the last byte of the fixed descriptor so truncated candidates fail closed in cBPF.
    program.emit(LOAD_BYTE, 112);
    program.accept();
}

fn pppoe_discovery(program: &mut Program, local: [u8; 6]) {
    ethernet_type(program, 0x8863);
    // Admit only standards-shaped PADO replies for the local or broadcast destination
    program.load_eq(LOAD_BYTE, 14, 0x11);
    program.load_eq(LOAD_BYTE, 15, 0x07);
    program.load_eq(LOAD_HALF, 16, 0);
    local_or_broadcast(program, local);
}

fn vtp_database_response(
    program: &mut Program,
    peer: l2_onpath::MacAddress,
    version: l2_active::switching::vtp::VtpVersion,
    domain: &[u8],
) {
    let (source_prefix, source_suffix) = super::mac_parts(peer.bytes());
    program.load_eq(LOAD_WORD, 6, source_prefix);
    program.load_eq(LOAD_HALF, 10, source_suffix);
    cisco_snap_header(program, 0xcccc, 0x2003);
    program.load_eq(
        LOAD_BYTE,
        22,
        match version {
            l2_active::switching::vtp::VtpVersion::One => 1,
            l2_active::switching::vtp::VtpVersion::Two => 2,
        },
    );
    // Only Summary and Subset responses can advance the acquisition state machine
    program.emit(LOAD_BYTE, 23);
    program.require(GREATER_EQUAL, 1);
    program.branch(GREATER, 2, Some(Label::Reject), None);
    program.load_eq(
        LOAD_BYTE,
        25,
        u32::try_from(domain.len()).unwrap_or(u32::MAX),
    );
    let (words, remainder) = domain.as_chunks::<4>();
    for (index, chunk) in words.iter().enumerate() {
        let offset = index.saturating_mul(4);
        program.load_eq(
            LOAD_WORD,
            26 + u32::try_from(offset).unwrap_or(u32::MAX),
            u32::from_be_bytes(*chunk),
        );
    }
    let mut offset = words.len().saturating_mul(4);
    if let [first, second, tail @ ..] = remainder {
        program.load_eq(
            LOAD_HALF,
            26 + u32::try_from(offset).unwrap_or(u32::MAX),
            u32::from(u16::from_be_bytes([*first, *second])),
        );
        offset += 2;
        if let Some(last) = tail.first() {
            program.load_eq(
                LOAD_BYTE,
                26 + u32::try_from(offset).unwrap_or(u32::MAX),
                u32::from(*last),
            );
        }
    } else if let [last] = remainder {
        program.load_eq(
            LOAD_BYTE,
            26 + u32::try_from(offset).unwrap_or(u32::MAX),
            u32::from(*last),
        );
    }
    program.accept();
}
