use std::{
    collections::BTreeSet,
    io,
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::Duration,
};

use l2_active::{
    Limits, NeighborOverrideAssessment,
    dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment},
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxApplicationSelector, DcbxEts, DcbxPfc,
        DcbxProbe, DcbxProfile, DcbxTsa, LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    dot1q::{
        ProviderQinQMonitor, ProviderQinQProbe, QinQStack, QinQTag, QinQTpid, TaggedArpAssessment,
    },
    dot1x::{EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState},
        vrrp::VrrpV3Probe,
    },
    isl::IslCanaryProbe,
    lacp::{LacpParticipant, LacpProbe, LacpState},
    mka::MkaPostureProbe,
    pagp::{PagpFlags, PagpLearnCapability, PagpParticipant, PagpProbe},
    pppoe::PppoeDiscoveryProbe,
    router::RaGuardAssessment,
    switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
    udld::{UdldFlags, UdldIdentity, UdldOpcode, UdldProbe},
    vxlan::{VxlanCanaryStep, VxlanEndpoint, VxlanProbe},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_onpath::MacAddress;

use super::{
    ActiveAssessmentAcknowledgement, Intent, IntentKind, ListenKind, MembershipPlan, test_fixture,
};
use crate::{
    EXTENDED_LINUX_CAPABILITIES, Ipv4Assignment, Ipv6PrefixAssignment, extended_linux_tags,
};

fn dcbx_profile() -> Result<DcbxProfile, Box<dyn std::error::Error>> {
    Ok(DcbxProfile::new(
        b"Audit0",
        4,
        DcbxEts::new(
            true,
            false,
            8,
            [0, 1, 2, 3, 4, 5, 6, 7],
            [25, 25, 25, 25, 0, 0, 0, 0],
            [DcbxTsa::Strict; 8],
        )?,
        DcbxPfc::new(true, false, 8, 0x0c)?,
        vec![DcbxApplication::new(
            3,
            DcbxApplicationSelector::EtherType,
            0x8906,
        )?],
    )?)
}

struct ExtendedIntentCase {
    tag: u8,
    intent: Intent,
    first_frame: Vec<u8>,
    sends: u8,
    membership: Option<MembershipPlan>,
}

impl ExtendedIntentCase {
    fn new(
        tag: u8,
        intent: Intent,
        first_frame: &[u8],
        sends: u8,
        membership: Option<MembershipPlan>,
    ) -> Self {
        Self {
            tag,
            intent,
            first_frame: first_frame.to_vec(),
            sends,
            membership,
        }
    }
}

fn stp_cases(
    source: MacAddress,
    peer: MacAddress,
    limits: Limits,
    ack: super::ActiveAssessmentAcknowledgement,
) -> Result<Vec<ExtendedIntentCase>, Box<dyn std::error::Error>> {
    let stp_load = l2_active::stp::StpLoadProbe::new(
        source,
        l2_active::stp::StpLoadKind::Configuration,
        4,
        limits,
    )?;
    let stp_alt = l2_active::stp::StpAlternateProbe::new(
        source,
        peer,
        NonZeroU32::new(20_000).ok_or("zero cost")?,
        NonZeroU16::new(7).ok_or("zero port")?,
        limits,
    )?;
    let mstp = l2_active::stp::MstpProbe::new(
        source,
        peer,
        MacAddress::new([2, 0, 0, 0, 0, 3])?,
        b"AUDIT-REGION",
        9,
        [0x5a; 16],
        19,
        7,
        NonZeroU16::new(4).ok_or("zero port")?,
        NonZeroU8::new(20).ok_or("zero hops")?,
        NonZeroU8::new(3).ok_or("zero sends")?,
        limits,
    )?;
    let pvst = l2_active::stp::PvstProbe::new(source, peer, &[10, 20, 30], limits)?;
    let stp_load_frame = stp_load.frames().first().ok_or("missing stp load")?;
    let pvst_frame = pvst.frames().first().ok_or("missing pvst")?;

    Ok(vec![
        ExtendedIntentCase::new(
            46,
            Intent::stp_load(&stp_load, ack)?,
            stp_load_frame.as_slice(),
            4,
            Some(MembershipPlan::Listen(super::ListenKind::Stp)),
        ),
        ExtendedIntentCase::new(
            47,
            Intent::stp_alternate(&stp_alt, ack)?,
            stp_alt.frame(),
            l2_active::stp::STP_ALTERNATE_SENDS,
            None,
        ),
        ExtendedIntentCase::new(48, Intent::mstp(&mstp, ack)?, mstp.frame(), 3, None),
        ExtendedIntentCase::new(
            49,
            Intent::pvst(&pvst, ack)?,
            pvst_frame.as_slice(),
            3,
            Some(MembershipPlan::Pvst),
        ),
    ])
}

fn access_and_discovery_cases(
    source: MacAddress,
    limits: Limits,
    ack: super::ActiveAssessmentAcknowledgement,
) -> Result<Vec<ExtendedIntentCase>, Box<dyn std::error::Error>> {
    let pppoe = PppoeDiscoveryProbe::new(source, b"audit-service", [0x5a; 16], None, limits)?;
    let mka = MkaPostureProbe::new(source, limits)?;
    let cdp = CdpRefreshProbe::new(
        source,
        CdpProfile::new(b"audit-switch", b"Ethernet0")?.with_hold_seconds(3),
        2,
        limits,
    )?;
    let med = LldpMedProbe::new(
        source,
        LldpMedProfile::new(b"Audit0", 4, LldpMedApplication::Voice, true, 37, 5, 46)?,
        2,
        limits,
    )?;
    let dcbx = DcbxProbe::new(source, dcbx_profile()?, 2, limits)?;

    Ok(vec![
        ExtendedIntentCase::new(63, Intent::pppoe_discovery(&pppoe)?, pppoe.frame(), 1, None),
        ExtendedIntentCase::new(
            60,
            Intent::mka_posture(&mka, ack)?,
            mka.frame(),
            1,
            Some(MembershipPlan::Pae),
        ),
        ExtendedIntentCase::new(
            50,
            Intent::cdp_refresh(&cdp, ack)?,
            cdp.frame(),
            2,
            Some(MembershipPlan::Listen(super::ListenKind::Discovery)),
        ),
        ExtendedIntentCase::new(
            51,
            Intent::lldp_med(&med, ack)?,
            med.frame(),
            2,
            Some(MembershipPlan::Listen(super::ListenKind::Discovery)),
        ),
        ExtendedIntentCase::new(
            52,
            Intent::dcbx(&dcbx, ack)?,
            dcbx.frame(),
            2,
            Some(MembershipPlan::Listen(super::ListenKind::Discovery)),
        ),
    ])
}

#[test]
fn extended_intents_preserve_tags_schedules_and_memberships()
-> Result<(), Box<dyn std::error::Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let peer = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = super::ActiveAssessmentAcknowledgement::new(true, true)?;
    let ethernet = test_fixture::ethernet(0x1003)?;

    let mut cases = access_and_discovery_cases(source, limits, ack)?;
    cases.extend(stp_cases(source, peer, limits, ack)?);

    for case in cases {
        assert_eq!(case.intent.tag(), case.tag);
        assert_eq!(case.intent.max_sends(), case.sends);
        assert_eq!(
            case.intent.expected_frame(0),
            Some(case.first_frame.as_slice())
        );
        assert_eq!(case.intent.expected_frame(case.sends), None);
        assert!(matches!(case.intent.kind(), IntentKind::Extended(_)));
        if let Some(expected_membership) = case.membership {
            assert_eq!(case.intent.membership(), expected_membership);
        }
        case.intent.validate(&ethernet)?;
    }
    Ok(())
}

#[test]
fn extended_validation_rejects_vlan_subinterfaces_offlink_vips_and_zero_ipv6_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    use l2_active::first_hop::hsrp::{
        HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState,
    };

    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = super::ActiveAssessmentAcknowledgement::new(true, true)?;
    let vlan_if = test_fixture::with_vlan(Some(crate::VlanInfo {
        protocol: crate::VlanProtocol::Ieee8021Q,
        id: 20,
        parent: l2_capture::LinuxInterfaceIdentity::new(9, 2, 3, 4, 5)?,
        reorders_headers: true,
    }))?;
    let physical = test_fixture::ipv4(0x1003)?;

    let cdp = CdpRefreshProbe::new(
        source,
        CdpProfile::new(b"audit-switch", b"Ethernet0")?.with_hold_seconds(3),
        2,
        limits,
    )?;
    assert_eq!(
        Intent::cdp_refresh(&cdp, ack)?
            .validate(&vlan_if)
            .err()
            .map(|e| e.kind()),
        Some(std::io::ErrorKind::Unsupported)
    );

    let offlink_hsrp = HsrpAdvertisementProbe::new(
        source,
        std::net::Ipv4Addr::new(192, 0, 2, 10),
        HsrpAdvertisementProfile::new(
            std::net::Ipv4Addr::new(198, 51, 100, 1),
            7,
            1,
            3,
            120,
            HsrpOpcode::Hello,
            HsrpState::Speak,
            *b"audit\0\0\0",
        )?,
        NonZeroU8::new(2).ok_or("zero")?,
        Duration::from_millis(100),
        limits,
    )?;
    assert!(
        Intent::hsrp_advertisement(&offlink_hsrp, source, ack)?
            .validate(&physical)
            .is_err()
    );

    let onlink_virtual_hsrp = HsrpAdvertisementProbe::new(
        MacAddress::new([0, 0, 0x0c, 0x07, 0xac, 7])?,
        std::net::Ipv4Addr::new(192, 0, 2, 10),
        HsrpAdvertisementProfile::new(
            std::net::Ipv4Addr::new(192, 0, 2, 1),
            7,
            1,
            3,
            120,
            HsrpOpcode::Hello,
            HsrpState::Speak,
            *b"audit\0\0\0",
        )?,
        NonZeroU8::new(2).ok_or("zero")?,
        Duration::from_millis(100),
        limits,
    )?;
    Intent::hsrp_advertisement(&onlink_virtual_hsrp, source, ack)?.validate(&physical)?;

    let zero_prefix = crate::Ipv6PrefixAssignment {
        address: "2001:db8::1".parse()?,
        prefix_len: 0,
    };
    assert!(!zero_prefix.contains("2001:db8::2".parse()?));
    Ok(())
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_mac(last: u8) -> TestResult<MacAddress> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn canary_pair(seq: u64, nonce: [u8; 16]) -> TestResult<(Canary, SessionKey)> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, seq, nonce)?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    Ok((canary, key))
}

fn eapol_key_bytes(acknowledgement: bool) -> TestResult<Vec<u8>> {
    let mut body = vec![0_u8; 95];
    *body.first_mut().ok_or("missing descriptor type")? = 2;
    let info: u16 = 2 | (1 << 3) | if acknowledgement { 1 << 7 } else { 1 << 8 };
    body.get_mut(1..3)
        .ok_or("missing key-info")?
        .copy_from_slice(&info.to_be_bytes());
    body.get_mut(3..5)
        .ok_or("missing key-len")?
        .copy_from_slice(&16_u16.to_be_bytes());
    body.get_mut(5..13)
        .ok_or("missing replay")?
        .copy_from_slice(&7_u64.to_be_bytes());
    let mut output = vec![2, 3, 0, 95];
    output.extend_from_slice(&body);
    Ok(output)
}

fn dual_stack_interface(vlan: Option<crate::VlanInfo>) -> TestResult<crate::InterfaceInfo> {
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

fn vlan_tag() -> TestResult<crate::VlanInfo> {
    Ok(crate::VlanInfo {
        protocol: crate::VlanProtocol::Ieee8021Q,
        id: 20,
        parent: l2_capture::LinuxInterfaceIdentity::new(9, 2, 3, 4, 5)?,
        reorders_headers: true,
    })
}

fn ipv6_and_arp_intents(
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

fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

fn encapsulation_intents(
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

fn first_hop_and_control_intents(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let mut items = first_hop_intents(source, limits, ack)?;
    items.extend(link_control_intents(source, peer, limits, ack)?);
    items.extend(eapol_key_intents(source, peer, owner, limits, ack)?);
    Ok(items)
}

fn first_hop_intents(
    source: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let two = NonZeroU8::new(2).ok_or("zero")?;
    let src_ip = Ipv4Addr::new(192, 0, 2, 10);
    let vip = Ipv4Addr::new(192, 0, 2, 1);
    let hsrp_profile = HsrpAdvertisementProfile::new(
        vip,
        7,
        1,
        3,
        120,
        HsrpOpcode::Hello,
        HsrpState::Speak,
        *b"audit\0\0\0",
    )?;
    let hsrp = HsrpAdvertisementProbe::new(
        source,
        src_ip,
        hsrp_profile,
        two,
        Duration::from_millis(100),
        limits,
    )?;
    let vrrp4 = VrrpV3Probe::ipv4(
        src_ip,
        NonZeroU8::new(11).ok_or("zero")?,
        110,
        NonZeroU16::new(100).ok_or("zero")?,
        &[vip],
        two,
        Duration::from_millis(120),
        limits,
    )?;
    let vrrp6 = VrrpV3Probe::ipv6(
        "fe80::10".parse()?,
        NonZeroU8::new(12).ok_or("zero")?,
        110,
        NonZeroU16::new(100).ok_or("zero")?,
        &["2001:db8::1".parse()?],
        two,
        Duration::from_millis(130),
        limits,
    )?;
    let glbp_profile =
        GlbpProfile::new(17, vip, GlbpGatewayState::Speak, 120, 150, 450, 600, 1_200)?;
    let glbp = GlbpProbe::new(source, src_ip, glbp_profile, two, limits)?;
    Ok(vec![
        (
            53,
            Intent::hsrp_advertisement(&hsrp, source, ack)?,
            Duration::from_millis(100),
            MembershipPlan::Listen(ListenKind::Hsrp { group: Some(7) }),
        ),
        (
            54,
            Intent::vrrp_v3(&vrrp4, source, ack)?,
            Duration::from_millis(120),
            MembershipPlan::Listen(ListenKind::Vrrp {
                vrid: NonZeroU8::new(11),
            }),
        ),
        (
            54,
            Intent::vrrp_v3(&vrrp6, source, ack)?,
            Duration::from_millis(130),
            MembershipPlan::VrrpV6,
        ),
        (
            55,
            Intent::glbp_monitor(source, &GlbpMonitor::new(Some(17), limits)),
            Duration::ZERO,
            MembershipPlan::Glbp,
        ),
        (
            56,
            Intent::glbp_probe(&glbp, ack)?,
            Duration::from_millis(150),
            MembershipPlan::Glbp,
        ),
    ])
}

fn link_control_intents(
    source: MacAddress,
    peer: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let two = NonZeroU8::new(2).ok_or("zero")?;
    let state = LacpState::new(true, true, true, false, false, false, false, false);
    let lacp = LacpProbe::new(
        source,
        LacpParticipant::new(0x8000, source, 7, 0x8000, 1, state)?,
        LacpParticipant::new(0x7000, peer, 8, 0x7000, 2, state)?,
        9,
        two,
        Duration::from_millis(140),
        limits,
    )?;
    let pagp = PagpProbe::new(
        source,
        PagpFlags::new(false, false, true),
        PagpParticipant::new(source, PagpLearnCapability::SourceBased, 0x80, 1, 1, 2)?,
        None,
        0,
        two,
        Duration::from_millis(160),
        limits,
    )?;
    let udld = UdldProbe::new(
        source,
        UdldOpcode::Probe,
        UdldFlags::new(true, false),
        UdldIdentity::new(b"DEV", b"Gi0/1")?,
        b"S1",
        None,
        NonZeroU8::new(7).ok_or("zero")?,
        None,
        NonZeroU32::new(1).ok_or("zero")?,
        two,
        Duration::from_millis(170),
        limits,
    )?;
    let vtp =
        VtpDatabaseRequestProbe::from_fields(source, peer, VtpVersion::Two, b"LAB", 7, 1, limits)?;
    Ok(vec![
        (
            57,
            Intent::lacp(&lacp, ack)?,
            Duration::from_millis(140),
            MembershipPlan::Lacp,
        ),
        (
            58,
            Intent::pagp(&pagp, ack)?,
            Duration::from_millis(160),
            MembershipPlan::Cisco,
        ),
        (
            59,
            Intent::udld(&udld, ack)?,
            Duration::from_millis(170),
            MembershipPlan::Cisco,
        ),
        (
            64,
            Intent::vtp_database_request(&vtp, ack)?,
            Duration::ZERO,
            MembershipPlan::Listen(ListenKind::Vtp),
        ),
    ])
}

fn eapol_key_intents(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
) -> TestResult<Vec<(u8, Intent, Duration, MembershipPlan)>> {
    let mon_a2s = EapolKeyMonitor::new(
        peer,
        owner,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        limits,
    )?;
    let mon_s2a = EapolKeyMonitor::new(
        peer,
        owner,
        EapolKeyRelayDirection::SupplicantToAuthenticator,
        limits,
    )?;
    let relay_a2s = EapolKeyRelayProbe::from_eapol(
        peer,
        owner,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        &eapol_key_bytes(true)?,
        limits,
    )?;
    let relay_s2a = EapolKeyRelayProbe::from_eapol(
        peer,
        owner,
        EapolKeyRelayDirection::SupplicantToAuthenticator,
        &eapol_key_bytes(false)?,
        limits,
    )?;
    Ok(vec![
        (
            61,
            Intent::eapol_key_monitor(source, &mon_a2s),
            Duration::ZERO,
            MembershipPlan::PaeAndUnicast(owner.bytes()),
        ),
        (
            61,
            Intent::eapol_key_monitor(source, &mon_s2a),
            Duration::ZERO,
            MembershipPlan::PaeAndUnicast(peer.bytes()),
        ),
        (
            62,
            Intent::eapol_key_relay(source, &relay_a2s, ack)?,
            Duration::ZERO,
            MembershipPlan::PaeAndUnicast(peer.bytes()),
        ),
        (
            62,
            Intent::eapol_key_relay(source, &relay_s2a, ack)?,
            Duration::ZERO,
            MembershipPlan::PaeAndUnicast(owner.bytes()),
        ),
    ])
}

#[test]
fn extended_intents_cover_all_tags_intervals_memberships_and_capabilities() -> TestResult {
    let (source, peer, owner) = (test_mac(1)?, test_mac(2)?, test_mac(3)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;

    for (disruption, dedicated) in [(false, false), (true, false), (false, true)] {
        assert_eq!(
            ActiveAssessmentAcknowledgement::new(disruption, dedicated)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }

    let mut all = ipv6_and_arp_intents(source, peer, owner, limits, ack)?;
    all.extend(encapsulation_intents(source, peer, owner, limits, ack)?);
    all.extend(first_hop_and_control_intents(
        source, peer, owner, limits, ack,
    )?);

    for (tag, intent, interval, membership) in &all {
        assert_eq!(intent.tag(), *tag);
        assert_eq!(intent.minimum_send_interval(), *interval);
        assert_eq!(intent.membership(), *membership);
        if *tag == 44 {
            assert_eq!(
                intent.unicast_memberships(),
                vec![source.bytes(), owner.bytes()]
            );
        }
    }

    // Verify capability-to-tag inventory covers 38..=64 without duplicates
    let mut tags = BTreeSet::new();
    for &capability in EXTENDED_LINUX_CAPABILITIES {
        let mapped = extended_linux_tags(capability);
        assert!(!mapped.is_empty(), "missing tags for {capability:?}");
        for &tag in mapped {
            assert!(tags.insert(tag), "duplicate tag {tag}");
        }
    }
    let expected: BTreeSet<u8> = (38..=64).collect();
    assert_eq!(tags, expected);
    assert_eq!(
        EXTENDED_LINUX_CAPABILITIES,
        l2_active::EXTENDED_CAPABILITIES
    );
    Ok(())
}

#[test]
fn extended_validation_enforces_non_vlan_restrictions_and_vlan_allowance() -> TestResult {
    let (source, peer, owner) = (test_mac(1)?, test_mac(2)?, test_mac(3)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
    let mut vlan_if = dual_stack_interface(Some(vlan_tag()?))?;
    vlan_if.assignments.push(Ipv4Assignment {
        address: Ipv4Addr::new(192, 0, 2, 11),
        netmask: Ipv4Addr::new(255, 255, 255, 0),
    });

    // Intents that MUST be rejected on VLAN subinterfaces
    let mut rejected = Vec::new();
    for (_, intent, _, _) in encapsulation_intents(source, peer, owner, limits, ack)? {
        rejected.push(intent);
    }
    for case in stp_cases(source, peer, limits, ack)? {
        rejected.push(case.intent);
    }
    for case in access_and_discovery_cases(source, limits, ack)? {
        if case.tag != 63 {
            rejected.push(case.intent);
        }
    }
    for (tag, intent, _, _) in first_hop_and_control_intents(source, peer, owner, limits, ack)? {
        if matches!(tag, 53 | 57 | 58 | 59 | 61 | 62 | 64) {
            rejected.push(intent);
        }
    }
    let tagged_arp = TaggedArpAssessment::new(
        source,
        owner,
        peer,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 20),
        37,
        limits,
    )?;
    rejected.push(Intent::tagged_arp(&tagged_arp, ack)?);

    for intent in rejected {
        assert_eq!(
            intent.validate(&vlan_if).err().map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported),
            "tag {} should be rejected on VLAN subinterface",
            intent.tag()
        );
    }

    // Intents that ARE allowed on a header-reordering VLAN subinterface
    let single_v4_vlan = dual_stack_interface(Some(vlan_tag()?))?;
    let pppoe = PppoeDiscoveryProbe::new(source, b"svc", [0x5a; 16], None, limits)?;
    Intent::pppoe_discovery(&pppoe)?.validate(&single_v4_vlan)?;
    for (tag, intent, _, _) in ipv6_and_arp_intents(source, peer, owner, limits, ack)? {
        if tag != 41 {
            intent.validate(&single_v4_vlan)?;
        }
    }
    for (tag, intent, _, _) in first_hop_and_control_intents(source, peer, owner, limits, ack)? {
        if matches!(tag, 54..=56) {
            intent.validate(&single_v4_vlan)?;
        }
    }
    Ok(())
}

#[test]
fn extended_validation_enforces_ipv6_scopes() -> TestResult {
    let (source, peer, owner) = (test_mac(1)?, test_mac(2)?, test_mac(3)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
    let physical = dual_stack_interface(None)?;

    let bad_ra = RaGuardAssessment::new(
        source,
        "fe80::99".parse()?,
        "2001:db8:100::".parse()?,
        64,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(30),
        limits,
    )?;
    assert_eq!(
        Intent::ra_guard(&bad_ra, ack)?
            .validate(&physical)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    for (server_ip, client_ip) in [("fe80::99", "fe80::20"), ("fe80::10", "fe80:0:0:1::20")] {
        let bad_shield = Dhcpv6ShieldAssessment::new(
            Dhcpv6ServerMessage::Advertise,
            Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2], 7)?,
            source,
            server_ip.parse()?,
            &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1],
            peer,
            client_ip.parse()?,
            "2001:db8::20".parse()?,
            Duration::from_secs(60),
            Duration::from_secs(120),
            limits,
        )?;
        assert_eq!(
            Intent::dhcpv6_shield(&bad_shield, ack)?
                .validate(&physical)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    let bad_neighbor = NeighborOverrideAssessment::new(
        peer,
        "2001:db8:99::20".parse()?,
        64,
        "2001:db8:99::30".parse()?,
        source,
        owner,
        limits,
    )?;
    assert_eq!(
        Intent::neighbor_override(&bad_neighbor, ack)?
            .validate(&physical)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn extended_validation_enforces_tagged_arp_and_vxlan_scopes() -> TestResult {
    let (source, peer, owner) = (test_mac(1)?, test_mac(2)?, test_mac(3)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
    let physical = dual_stack_interface(None)?;

    let good_arp = TaggedArpAssessment::new(
        source,
        owner,
        peer,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 20),
        37,
        limits,
    )?;
    Intent::tagged_arp(&good_arp, ack)?.validate(&physical)?;
    for (claimed, target) in [
        (Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(192, 0, 2, 20)),
        (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 20)),
    ] {
        let bad_arp = TaggedArpAssessment::new(source, owner, peer, claimed, target, 37, limits)?;
        assert_eq!(
            Intent::tagged_arp(&bad_arp, ack)?
                .validate(&physical)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    let (canary_a, key) = canary_pair(1, fresh_nonce(3))?;
    let canary_b = Canary::new(canary_a.identity(), 2, fresh_nonce(4))?;
    let vxlan = VxlanProbe::new_mobility(
        &[
            VxlanCanaryStep::new(
                VxlanEndpoint::new(source, Ipv4Addr::new(192, 0, 2, 10))?,
                canary_a,
            ),
            VxlanCanaryStep::new(
                VxlanEndpoint::new(owner, Ipv4Addr::new(192, 0, 2, 11))?,
                canary_b,
            ),
        ],
        VxlanEndpoint::new(peer, Ipv4Addr::new(192, 0, 2, 20))?,
        7000,
        MacAddress::new([2, 0, 0, 0, 1, 1])?,
        MacAddress::new([2, 0, 0, 0, 1, 2])?,
        &key,
        Duration::from_millis(25),
        limits,
    )?;
    let vxlan_intent = Intent::vxlan(&vxlan, ack)?;
    assert_eq!(
        vxlan_intent
            .validate(&physical)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let mut with_second_v4 = physical;
    with_second_v4.assignments.push(Ipv4Assignment {
        address: Ipv4Addr::new(192, 0, 2, 11),
        netmask: Ipv4Addr::new(255, 255, 255, 0),
    });
    vxlan_intent.validate(&with_second_v4)?;
    Ok(())
}

#[test]
fn extended_validation_enforces_eapol_key_and_pppoe_scopes() -> TestResult {
    let (source, peer) = (test_mac(1)?, test_mac(2)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
    let physical = dual_stack_interface(None)?;

    for mon in [
        EapolKeyMonitor::new(
            source,
            peer,
            EapolKeyRelayDirection::AuthenticatorToSupplicant,
            limits,
        )?,
        EapolKeyMonitor::new(
            peer,
            source,
            EapolKeyRelayDirection::AuthenticatorToSupplicant,
            limits,
        )?,
    ] {
        assert_eq!(
            Intent::eapol_key_monitor(source, &mon)
                .validate(&physical)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    let bad_relay = EapolKeyRelayProbe::from_eapol(
        source,
        peer,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        &eapol_key_bytes(true)?,
        limits,
    )?;
    assert_eq!(
        Intent::eapol_key_relay(source, &bad_relay, ack)?
            .validate(&physical)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    let pppoe = PppoeDiscoveryProbe::new(source, b"svc", [0x5a; 16], None, limits)?;
    let pppoe_intent = Intent::pppoe_discovery(&pppoe)?;
    let no_broadcast = test_fixture::ethernet(0x1001)?;
    assert_eq!(
        pppoe_intent
            .validate(&no_broadcast)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::Unsupported)
    );
    pppoe_intent.validate(&test_fixture::ethernet(0x0003)?)?;
    Ok(())
}

#[test]
fn extended_validation_enforces_first_hop_scopes_and_hsrp_mac_binding() -> TestResult {
    let (source, peer) = (test_mac(1)?, test_mac(2)?);
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
    let physical = dual_stack_interface(None)?;
    let two = NonZeroU8::new(2).ok_or("zero")?;

    let bad_mac_hsrp = HsrpAdvertisementProbe::new(
        peer,
        Ipv4Addr::new(192, 0, 2, 10),
        HsrpAdvertisementProfile::new(
            Ipv4Addr::new(192, 0, 2, 1),
            7,
            1,
            3,
            120,
            HsrpOpcode::Hello,
            HsrpState::Speak,
            *b"audit\0\0\0",
        )?,
        two,
        Duration::from_millis(100),
        limits,
    )?;
    assert_eq!(
        Intent::hsrp_advertisement(&bad_mac_hsrp, source, ack)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    let bad_glbp = GlbpProbe::new(
        source,
        Ipv4Addr::new(192, 0, 2, 10),
        GlbpProfile::new(
            17,
            Ipv4Addr::new(198, 51, 100, 1),
            GlbpGatewayState::Speak,
            120,
            100,
            300,
            600,
            1_200,
        )?,
        two,
        limits,
    )?;
    let bad_vrrp4 = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 10),
        NonZeroU8::new(11).ok_or("zero")?,
        110,
        NonZeroU16::new(100).ok_or("zero")?,
        &[Ipv4Addr::new(198, 51, 100, 1)],
        two,
        Duration::from_millis(100),
        limits,
    )?;
    let bad_vrrp6 = VrrpV3Probe::ipv6(
        "fe80::99".parse()?,
        NonZeroU8::new(12).ok_or("zero")?,
        110,
        NonZeroU16::new(100).ok_or("zero")?,
        &["2001:db8::1".parse()?],
        two,
        Duration::from_millis(100),
        limits,
    )?;
    for intent in [
        Intent::glbp_probe(&bad_glbp, ack)?,
        Intent::vrrp_v3(&bad_vrrp4, source, ack)?,
        Intent::vrrp_v3(&bad_vrrp6, source, ack)?,
    ] {
        assert_eq!(
            intent.validate(&physical).err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}
