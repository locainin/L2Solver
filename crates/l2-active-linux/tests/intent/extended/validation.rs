use std::{
    io,
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16},
    time::Duration,
};

use l2_active::{
    Limits, NeighborOverrideAssessment,
    dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment},
    dot1q::TaggedArpAssessment,
    dot1x::{EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpGatewayState, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState},
        vrrp::VrrpV3Probe,
    },
    pppoe::PppoeDiscoveryProbe,
    router::RaGuardAssessment,
    vxlan::{VxlanCanaryStep, VxlanEndpoint, VxlanProbe},
};
use l2_canary::Canary;
use l2_core::MacAddress;

use super::super::{ActiveAssessmentAcknowledgement, Intent, test_fixture};
use super::cases::{access_and_discovery_cases, first_hop_control_intents, stp_cases};
use super::helpers::{
    canary_pair, dual_stack_interface, eapol_key_bytes, encapsulation_intents, ipv6_arp_intents,
    vlan_tag,
};
use crate::{
    Ipv4Assignment,
    test_fixtures::{TestResult, fresh_nonce, mac as test_mac},
};

#[test]
fn vlan_interface_validation() -> TestResult {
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
    for (tag, intent, _, _) in first_hop_control_intents(source, peer, owner, limits, ack)? {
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
    for (tag, intent, _, _) in ipv6_arp_intents(source, peer, owner, limits, ack)? {
        if tag != 41 {
            intent.validate(&single_v4_vlan)?;
        }
    }
    for (tag, intent, _, _) in first_hop_control_intents(source, peer, owner, limits, ack)? {
        if matches!(tag, 54..=56) {
            intent.validate(&single_v4_vlan)?;
        }
    }
    Ok(())
}

#[test]
fn ipv6_scope_validation() -> TestResult {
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
fn tagged_arp_vxlan_scopes() -> TestResult {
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
fn eapol_pppoe_scopes() -> TestResult {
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
fn first_hop_scope_validation() -> TestResult {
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
