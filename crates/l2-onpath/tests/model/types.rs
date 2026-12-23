use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use l2_onpath::{
    ActivityClass, AddressFamily, Budget, CanaryExpectation, CheckKind, ControlledEndpoint,
    MacAddress, ModelError, NeighborBinding, NeighborDisposition as D, PathExpectation,
    ProtocolFamily, RiskClass, Stimulus, StimulusId,
};

use super::support::{TestResult, agent, canary, iface};

#[test]
fn value_types_expose_checked_fields() -> TestResult {
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let v6 = IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>()?);
    assert_eq!(
        (
            ProtocolFamily::ArpIpv4.as_str(),
            ProtocolFamily::NdpIpv6.as_str(),
            ProtocolFamily::MacSwitch.as_str()
        ),
        ("arp_ipv4", "ndp_ipv6", "mac_switch")
    );
    assert_eq!(
        (AddressFamily::Ipv4.as_str(), AddressFamily::Ipv6.as_str()),
        ("ipv4", "ipv6")
    );
    assert_eq!(
        (
            AddressFamily::Ipv4.protocol(),
            AddressFamily::Ipv6.protocol()
        ),
        (ProtocolFamily::ArpIpv4, ProtocolFamily::NdpIpv6)
    );
    assert!(AddressFamily::Ipv4.matches(&v4) && !AddressFamily::Ipv4.matches(&v6));
    assert!(!AddressFamily::Ipv6.matches(&v4) && AddressFamily::Ipv6.matches(&v6));

    let mac = MacAddress::new([0x02, 1, 2, 3, 4, 5])?;
    assert_eq!(
        (mac.bytes(), mac.as_bytes()),
        ([0x02, 1, 2, 3, 4, 5], &[0x02, 1, 2, 3, 4, 5])
    );
    let binding = NeighborBinding::new(agent(3)?, v4, mac)?;
    assert_eq!(
        (binding.address(), binding.mac(), binding.family()),
        (v4, mac, AddressFamily::Ipv4)
    );
    let interface = iface(3)?;
    let ep = ControlledEndpoint::new(binding, interface);
    assert_eq!(
        (ep.id(), ep.family(), ep.interface()),
        (agent(3)?, AddressFamily::Ipv4, interface)
    );

    let budget = Budget::new(7, 8, 9)?;
    assert_eq!(
        (budget.packets(), budget.bytes(), budget.duration_millis()),
        (7, 8, 9)
    );
    assert_eq!(
        (
            ActivityClass::Passive.as_str(),
            RiskClass::Critical.as_str()
        ),
        ("passive", "critical")
    );

    let stim_id = StimulusId::new(7)?;
    let stim = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, agent(3)?, 11)?;
    assert_eq!(
        (
            stim_id.get(),
            stim.id(),
            stim.check(),
            stim.endpoint(),
            stim.sequence()
        ),
        (7, stim_id, CheckKind::ArpSpoofSusceptibility, agent(3)?, 11)
    );
    Ok(())
}

#[test]
fn canary_expectations_check_identity() -> TestResult {
    let base = canary(1, 3, 4, 11, 9)?;
    let stim_id = StimulusId::new(7)?;
    let expectation = CanaryExpectation::new(base, PathExpectation::Forwarded, stim_id.get())?;
    assert_eq!(
        (
            expectation.canary(),
            expectation.expectation(),
            expectation.stimulus()
        ),
        (base, PathExpectation::Forwarded, stim_id)
    );
    assert!(expectation.matches(&base));
    for changed in [
        canary(2, 3, 4, 11, 9)?,
        canary(1, 5, 4, 11, 9)?,
        canary(1, 3, 5, 11, 9)?,
        canary(1, 3, 4, 12, 9)?,
        canary(1, 3, 4, 11, 8)?,
    ] {
        assert!(!expectation.matches(&changed));
    }
    Ok(())
}

#[test]
fn stimulus_and_canary_expectation_reject_zero_ids_and_sequences() -> TestResult {
    assert_eq!(StimulusId::new(0), Err(ModelError::ZeroStimulusId));
    assert_eq!(
        Stimulus::new(0, CheckKind::ArpSpoofSusceptibility, agent(3)?, 1),
        Err(ModelError::ZeroStimulusId)
    );
    assert_eq!(
        Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, agent(3)?, 0),
        Err(ModelError::ZeroSequence)
    );
    assert_eq!(
        CanaryExpectation::new(canary(1, 3, 4, 11, 9)?, PathExpectation::Blocked, 0),
        Err(ModelError::ZeroStimulusId)
    );
    Ok(())
}

#[test]
fn dispositions_and_ra_check_acceptance() {
    for (value, label, vulnerable, clean) in [
        (D::Stable, "stable", false, true),
        (D::ConflictRejected, "conflict_rejected", false, true),
        (D::ConflictAccepted, "conflict_accepted", true, false),
        (
            D::UnsolicitedAdvertisementRejected,
            "unsolicited_advertisement_rejected",
            false,
            true,
        ),
        (
            D::UnsolicitedAdvertisementAccepted,
            "unsolicited_advertisement_accepted",
            true,
            false,
        ),
        (
            D::RouterAdvertisementRejected,
            "router_advertisement_rejected",
            false,
            true,
        ),
        (
            D::RouterAdvertisementAccepted,
            "router_advertisement_accepted",
            true,
            false,
        ),
        (D::MacMoveRejected, "mac_move_rejected", false, true),
        (D::MacMoveAccepted, "mac_move_accepted", true, false),
        (D::MitmBlocked, "mitm_blocked", false, true),
        (D::MitmObserved, "mitm_observed", true, false),
        (D::Unknown, "unknown", false, false),
    ] {
        assert_eq!(
            (value.as_str(), value.is_vulnerable(), value.is_clean()),
            (label, vulnerable, clean)
        );
    }

    for ra in [
        D::RouterAdvertisementRejected,
        D::RouterAdvertisementAccepted,
    ] {
        assert!(!CheckKind::Dhcpv6Guard.accepts_disposition(ra));
        for check in [
            CheckKind::NdpSpoofSusceptibility,
            CheckKind::RouterImpersonation,
            CheckKind::RaGuard,
        ] {
            assert!(check.accepts_disposition(ra));
        }
    }
}
