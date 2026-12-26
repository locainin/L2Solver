use std::{collections::BTreeSet, io, num::NonZeroU8, time::Duration};

use l2_active::{
    Limits,
    discovery::{CdpProfile, CdpRefreshProbe},
};
use l2_core::MacAddress;

use super::super::{ActiveAssessmentAcknowledgement, Intent, IntentKind, test_fixture};
use super::cases::{access_and_discovery_cases, first_hop_control_intents, stp_cases};
use super::helpers::{encapsulation_intents, ipv6_arp_intents};
use crate::{
    EXTENDED_LINUX_CAPABILITIES, extended_linux_tags,
    test_fixtures::{TestResult, mac as test_mac},
};

#[test]
fn extended_intents_preserve_tags_schedules_and_memberships()
-> Result<(), Box<dyn std::error::Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let peer = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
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
    let ack = ActiveAssessmentAcknowledgement::new(true, true)?;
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

#[test]
fn extended_intent_coverage() -> TestResult {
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

    let mut all = ipv6_arp_intents(source, peer, owner, limits, ack)?;
    all.extend(encapsulation_intents(source, peer, owner, limits, ack)?);
    all.extend(first_hop_control_intents(source, peer, owner, limits, ack)?);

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
