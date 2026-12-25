use std::{net::Ipv4Addr, num::NonZeroU16, time::Duration};

use l2_active::{
    Limits, NeighborOverrideAssessment,
    dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment},
    dot1q::{
        ProviderQinQMonitor, ProviderQinQProbe, QinQStack, QinQTag, QinQTpid, TaggedArpAssessment,
    },
    isl::IslCanaryProbe,
    router::RaGuardAssessment,
    vxlan::{VxlanCanaryStep, VxlanEndpoint, VxlanProbe},
};
use l2_canary::{Canary, SessionKey};
use l2_core::MacAddress;

use super::super::{
    ActiveAssessmentAcknowledgement, Intent, ListenKind, MembershipPlan, test_fixture,
};
use crate::{
    Ipv6PrefixAssignment,
    test_fixtures::{TestResult, canary_context, eapol_key},
};

pub(super) fn canary_pair(seq: u64, nonce: [u8; 16]) -> TestResult<(Canary, SessionKey)> {
    let (_, canary, key) = canary_context(seq, nonce)?;
    Ok((canary, key))
}

pub(super) fn eapol_key_bytes(acknowledgement: bool) -> TestResult<Vec<u8>> {
    eapol_key(2, 7, acknowledgement)
}

pub(super) fn dual_stack_interface(
    vlan: Option<crate::VlanInfo>,
) -> TestResult<crate::InterfaceInfo> {
    let mut info = test_fixture::ipv4(0x1003)?;
    info.ipv6_assignments = vec![
        Ipv6PrefixAssignment {
            address: "fe80::10".parse()?,
            prefix_len: 64,
        },
        Ipv6PrefixAssignment {
            address: "2001:db8::10".parse()?,
            prefix_len: 64,
        },
    ];
    info.vlan = vlan;
    Ok(info)
}

pub(super) fn vlan_tag() -> TestResult<crate::VlanInfo> {
    Ok(crate::VlanInfo {
        protocol: crate::VlanProtocol::Ieee8021Q,
        id: 20,
        parent: l2_capture::LinuxInterfaceIdentity::new(9, 2, 3, 4, 5)?,
        reorders_headers: true,
    })
}

pub(super) fn ipv6_arp_intents(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let ra_guard = RaGuardAssessment::new(
        source,
        "fe80::10".parse()?,
        "2001:db8:100::".parse()?,
        64,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(30),
        limits,
    )?;
    let shield = Dhcpv6ShieldAssessment::new(
        Dhcpv6ServerMessage::Advertise,
        Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2], 7)?,
        source,
        "fe80::10".parse()?,
        &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1],
        peer,
        "fe80::20".parse()?,
        "2001:db8::20".parse()?,
        Duration::from_secs(60),
        Duration::from_secs(120),
        limits,
    )?;
    let neighbor = NeighborOverrideAssessment::new(
        peer,
        "2001:db8::20".parse()?,
        64,
        "2001:db8::30".parse()?,
        source,
        owner,
        limits,
    )?;
    let tagged_arp = TaggedArpAssessment::new(
        source,
        owner,
        peer,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 20),
        37,
        limits,
    )?;
    Ok(vec![
        (
            38,
            Intent::ra_guard(&ra_guard, ack)?,
            l2_active::router::RA_GUARD_INTERVAL,
            MembershipPlan::None,
        ),
        (
            39,
            Intent::dhcpv6_shield(&shield, ack)?,
            Duration::ZERO,
            MembershipPlan::None,
        ),
        (
            40,
            Intent::neighbor_override(&neighbor, ack)?,
            l2_active::NEIGHBOR_OVERRIDE_INTERVAL,
            MembershipPlan::None,
        ),
        (
            41,
            Intent::tagged_arp(&tagged_arp, ack)?,
            l2_active::dot1q::TAGGED_ARP_INTERVAL,
            MembershipPlan::None,
        ),
    ])
}

pub(super) fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

pub(super) fn encapsulation_intents(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let (canary_a, key) = canary_pair(7, fresh_nonce(1))?;
    let canary_b = Canary::new(canary_a.identity(), 8, fresh_nonce(2))?;
    let stack = QinQStack::new(
        QinQTag::new(QinQTpid::Service, 100, 5, true)?,
        QinQTag::new(QinQTpid::Customer, 37, 3, false)?,
    );
    let qinq_probe = ProviderQinQProbe::new(source, peer.bytes(), stack, &canary_a, &key, limits)?;
    let qinq_mon = ProviderQinQMonitor::new(source, &canary_a, stack, limits);
    let src_a = VxlanEndpoint::new(source, Ipv4Addr::new(192, 0, 2, 10))?;
    let src_b = VxlanEndpoint::new(owner, Ipv4Addr::new(192, 0, 2, 11))?;
    let dst = VxlanEndpoint::new(peer, Ipv4Addr::new(192, 0, 2, 20))?;
    let vxlan = VxlanProbe::new_mobility(
        &[
            VxlanCanaryStep::new(src_a, canary_a),
            VxlanCanaryStep::new(src_b, canary_b),
        ],
        dst,
        7000,
        MacAddress::new([2, 0, 0, 0, 1, 1])?,
        MacAddress::new([2, 0, 0, 0, 1, 2])?,
        &key,
        Duration::from_millis(25),
        limits,
    )?;
    let isl = IslCanaryProbe::new(
        source,
        peer,
        37,
        2,
        NonZeroU16::new(9).ok_or("zero port")?,
        &canary_a,
        &key,
        limits,
    )?;
    Ok(vec![
        (
            42,
            Intent::provider_qinq_probe(&qinq_probe, ack)?,
            Duration::ZERO,
            MembershipPlan::None,
        ),
        (
            43,
            Intent::provider_qinq_monitor(&qinq_mon),
            Duration::ZERO,
            MembershipPlan::None,
        ),
        (
            44,
            Intent::vxlan(&vxlan, ack)?,
            Duration::from_millis(25),
            MembershipPlan::Unicast,
        ),
        (
            45,
            Intent::isl_canary(&isl, ack)?,
            Duration::ZERO,
            MembershipPlan::Listen(ListenKind::Isl),
        ),
    ])
}
