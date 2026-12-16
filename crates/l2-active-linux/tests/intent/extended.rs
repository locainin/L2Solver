use std::{
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::Duration,
};

use l2_active::{
    Limits,
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxApplicationSelector, DcbxEts, DcbxPfc,
        DcbxProbe, DcbxProfile, DcbxTsa, LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    mka::MkaPostureProbe,
    pppoe::PppoeDiscoveryProbe,
};
use l2_onpath::MacAddress;

use super::{Intent, IntentKind, MembershipPlan, test_fixture};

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
