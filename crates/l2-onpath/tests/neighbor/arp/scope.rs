use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use l2_onpath::neighbor::arp::{ArpAnnouncementKind, ArpProofError, ArpScope};
use l2_onpath::{
    AgentId, CheckKind, ControlledEndpoint, InterfaceBindingRequest, MacAddress, NeighborBinding,
    Stimulus,
};

use super::fixture::{self, TestResult};

#[test]
fn scope_derives_control_conflict_and_namespace_isolation() -> TestResult {
    let (conflict, control) = (fixture::conflict()?, fixture::control()?);
    let (sender, observer, subject) = fixture::roles()?;
    assert_eq!(
        (conflict.kind(), control.kind()),
        (ArpAnnouncementKind::Conflict, ArpAnnouncementKind::Control)
    );
    assert_eq!(
        (conflict.sender(), conflict.observer(), conflict.subject()),
        (sender, observer, subject)
    );
    assert_eq!(
        (conflict.stimulus(), control.sender()),
        (fixture::stimulus(sender)?, subject)
    );

    // Same ifindex in another namespace is a distinct interface
    let isolated_sender = ControlledEndpoint::new(
        sender.binding(),
        InterfaceBindingRequest::new(2, 2, subject.interface().ifindex(), 1)?,
    );
    let scope = ArpScope::new(
        fixture::stimulus(isolated_sender)?,
        isolated_sender,
        observer,
        subject,
    )?;
    assert_eq!(scope.kind(), ArpAnnouncementKind::Conflict);
    Ok(())
}

#[test]
fn scope_rejects_invalid_roles_and_conflicting_identities() -> TestResult {
    let (sender, observer, subject) = fixture::roles()?;
    let wrong_check = Stimulus::new(7, CheckKind::Dai, sender.id(), 17)?;
    let bad_sub = fixture::endpoint(2, Ipv4Addr::new(192, 0, 2, 2), 2, 4)?;

    for (stim, s, o, sub, expected) in [
        (
            wrong_check,
            sender,
            observer,
            subject,
            ArpProofError::UnsupportedCheck,
        ),
        (
            fixture::stimulus(subject)?,
            sender,
            observer,
            subject,
            ArpProofError::SenderMismatch,
        ),
        (
            fixture::stimulus(sender)?,
            sender,
            sender,
            subject,
            ArpProofError::DuplicateAgent,
        ),
        (
            fixture::stimulus(sender)?,
            sender,
            subject,
            subject,
            ArpProofError::DuplicateAgent,
        ),
        (
            fixture::stimulus(subject)?,
            subject,
            observer,
            bad_sub,
            ArpProofError::ConflictingIdentity,
        ),
    ] {
        assert_eq!(ArpScope::new(stim, s, o, sub), Err(expected));
    }
    Ok(())
}

#[test]
fn scope_rejects_duplicate_identity_facts() -> TestResult {
    let (sender, observer, subject) = fixture::roles()?;
    let dup_mac = fixture::endpoint(3, Ipv4Addr::new(192, 0, 2, 66), 2, 3)?;
    let dup_ip = fixture::endpoint(3, Ipv4Addr::new(192, 0, 2, 1), 3, 3)?;
    let dup_iface = fixture::endpoint(3, Ipv4Addr::new(192, 0, 2, 66), 3, 2)?;
    let obs_sub_mac = fixture::endpoint(1, Ipv4Addr::new(192, 0, 2, 10), 2, 1)?;
    let obs_sub_ip = fixture::endpoint(1, Ipv4Addr::new(192, 0, 2, 1), 1, 1)?;
    let obs_sub_iface = fixture::endpoint(1, Ipv4Addr::new(192, 0, 2, 10), 1, 2)?;

    for (stim, s, o, sub, expected) in [
        (
            fixture::stimulus(dup_mac)?,
            dup_mac,
            observer,
            subject,
            ArpProofError::DuplicateMac,
        ),
        (
            fixture::stimulus(dup_ip)?,
            dup_ip,
            observer,
            subject,
            ArpProofError::DuplicateAddress,
        ),
        (
            fixture::stimulus(dup_iface)?,
            dup_iface,
            observer,
            subject,
            ArpProofError::DuplicateInterface,
        ),
        (
            fixture::stimulus(sender)?,
            sender,
            obs_sub_mac,
            subject,
            ArpProofError::DuplicateMac,
        ),
        (
            fixture::stimulus(sender)?,
            sender,
            obs_sub_ip,
            subject,
            ArpProofError::DuplicateAddress,
        ),
        (
            fixture::stimulus(sender)?,
            sender,
            obs_sub_iface,
            subject,
            ArpProofError::DuplicateInterface,
        ),
        (
            fixture::stimulus(subject)?,
            subject,
            obs_sub_iface,
            subject,
            ArpProofError::DuplicateInterface,
        ),
    ] {
        assert_eq!(ArpScope::new(stim, s, o, sub), Err(expected));
    }
    Ok(())
}

#[test]
fn scope_rejects_non_ethernet_bindings_and_ipv6_roles() -> TestResult {
    let (sender, observer, subject) = fixture::roles()?;
    let wireless = ControlledEndpoint::new(
        sender.binding(),
        InterfaceBindingRequest::new(1, 1, 3, 105)?,
    );
    assert_eq!(
        ArpScope::new(fixture::stimulus(wireless)?, wireless, observer, subject).err(),
        Some(ArpProofError::NonEthernetInterface)
    );
    let v6 = ControlledEndpoint::new(
        NeighborBinding::new(
            AgentId::new([4; 16])?,
            IpAddr::V6("2001:db8::4".parse::<Ipv6Addr>()?),
            MacAddress::new([2, 0, 0, 0, 0, 4])?,
        )?,
        InterfaceBindingRequest::new(1, 1, 4, 1)?,
    );
    for (s, o, sub) in [
        (v6, observer, subject),
        (sender, v6, subject),
        (sender, observer, v6),
    ] {
        assert_eq!(
            ArpScope::new(fixture::stimulus(s)?, s, o, sub).err(),
            Some(ArpProofError::Ipv4Required)
        );
    }
    Ok(())
}
