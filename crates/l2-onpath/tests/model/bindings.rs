use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use l2_onpath::{
    AddressFamily, AssessmentPlan, CheckKind, ControlledEndpoint, ID_LEN, MacAddress, ModelError,
    NeighborBinding, Stimulus,
};

use super::support::{TestResult, agent, iface};

#[test]
fn bindings_keep_family_identity_and_dual_family_targeting() -> TestResult {
    let v4 = NeighborBinding::new(
        agent(1)?,
        Ipv4Addr::new(192, 0, 2, 10).into(),
        MacAddress::new([0x02, 0, 0, 0, 0, 1])?,
    )?;
    assert_eq!(
        (v4.family(), v4.endpoint()),
        (AddressFamily::Ipv4, agent(1)?)
    );
    let v6 = NeighborBinding::new(
        agent(2)?,
        "2001:db8::20".parse::<Ipv6Addr>()?.into(),
        MacAddress::new([0x02, 0, 0, 0, 0, 2])?,
    )?;
    assert_eq!(v6.family(), AddressFamily::Ipv6);

    let interface = iface(1)?;
    let ep = ControlledEndpoint::new(v4, interface);
    assert_eq!((ep.binding(), ep.interface()), (v4, interface));
    assert!(agent(0).is_err());

    // One stable agent identity may carry independent IPv4 and IPv6 bindings
    let shared_if = iface(7)?;
    let mut plan = AssessmentPlan::for_replay([7; ID_LEN])?;
    plan.add_endpoint(ControlledEndpoint::new(
        NeighborBinding::new(
            agent(7)?,
            Ipv4Addr::new(192, 0, 2, 70).into(),
            MacAddress::new([0x02, 0, 0, 0, 0, 7])?,
        )?,
        shared_if,
    ))?;
    plan.add_endpoint(ControlledEndpoint::new(
        NeighborBinding::new(
            agent(7)?,
            "2001:db8::70".parse::<Ipv6Addr>()?.into(),
            MacAddress::new([0x02, 0, 0, 0, 0, 8])?,
        )?,
        shared_if,
    ))?;
    for (id, kind, seq) in [
        (1, CheckKind::ArpSpoofSusceptibility, 1),
        (2, CheckKind::NdpSpoofSusceptibility, 2),
    ] {
        plan.add_check(kind)?;
        plan.add_stimulus(Stimulus::new(id, kind, agent(7)?, seq)?)?;
    }
    assert_eq!(plan.stimuli().len(), 2);
    Ok(())
}

#[test]
fn neighbor_bindings_reject_non_unicast_ips_and_macs() -> TestResult {
    let ep = agent(8)?;
    let mac = MacAddress::new([0x02, 0, 0, 0, 0, 8])?;

    for (addr, expected) in [
        (
            IpAddr::V4(Ipv4Addr::BROADCAST),
            ModelError::BroadcastAddress,
        ),
        (
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            ModelError::MulticastAddress,
        ),
        (
            IpAddr::V6("ff02::1".parse::<Ipv6Addr>()?),
            ModelError::MulticastAddress,
        ),
        (IpAddr::V4(Ipv4Addr::LOCALHOST), ModelError::LoopbackAddress),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), ModelError::LoopbackAddress),
    ] {
        assert_eq!(NeighborBinding::new(ep, addr, mac), Err(expected));
    }

    for invalid in [[0; 6], [0xff; 6], [0x01, 0, 0, 0, 0, 1]] {
        assert!(MacAddress::new(invalid).is_err(), "accepted {invalid:02x?}");
    }
    assert_eq!(
        MacAddress::new([0x02, 1, 2, 3, 4, 5])?.bytes(),
        [0x02, 1, 2, 3, 4, 5]
    );
    Ok(())
}
