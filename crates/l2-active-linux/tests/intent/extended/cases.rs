use std::{
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::Duration,
};

use l2_active::{
    Limits,
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxProbe, LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    dot1x::{EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState},
        vrrp::VrrpV3Probe,
    },
    lacp::{LacpParticipant, LacpProbe, LacpState},
    mka::MkaPostureProbe,
    pagp::{PagpFlags, PagpLearnCapability, PagpParticipant, PagpProbe},
    pppoe::PppoeDiscoveryProbe,
    switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
    udld::{UdldFlags, UdldIdentity, UdldOpcode, UdldProbe},
};
use l2_core::MacAddress;

use super::super::{ActiveAssessmentAcknowledgement, Intent, ListenKind, MembershipPlan};
use super::helpers::eapol_key_bytes;
use crate::test_fixtures::{TestResult, dcbx_profile};

pub(super) struct ExtendedIntentCase {
    pub(super) tag: u8,
    pub(super) intent: Intent,
    pub(super) first_frame: Vec<u8>,
    pub(super) sends: u8,
    pub(super) membership: Option<MembershipPlan>,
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

pub(super) fn stp_cases(
    source: MacAddress,
    peer: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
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
            Some(MembershipPlan::Listen(ListenKind::Stp)),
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

pub(super) fn access_and_discovery_cases(
    source: MacAddress,
    limits: Limits,
    ack: ActiveAssessmentAcknowledgement,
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
            Some(MembershipPlan::Listen(ListenKind::Discovery)),
        ),
        ExtendedIntentCase::new(
            51,
            Intent::lldp_med(&med, ack)?,
            med.frame(),
            2,
            Some(MembershipPlan::Listen(ListenKind::Discovery)),
        ),
        ExtendedIntentCase::new(
            52,
            Intent::dcbx(&dcbx, ack)?,
            dcbx.frame(),
            2,
            Some(MembershipPlan::Listen(ListenKind::Discovery)),
        ),
    ])
}

pub(super) fn first_hop_control_intents(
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

pub(super) fn first_hop_intents(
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

pub(super) fn link_control_intents(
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

pub(super) fn eapol_key_intents(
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
