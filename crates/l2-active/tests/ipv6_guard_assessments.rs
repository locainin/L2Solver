use std::{error::Error, net::Ipv6Addr, time::Duration};

use l2_active::{
    Limits, NeighborOverrideAssessment, NeighborOverrideError,
    dhcpv6::{
        Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment, Dhcpv6ShieldError,
    },
    router::{RaGuardAssessment, RaGuardPlanError},
};
use l2_onpath::MacAddress;
use smoltcp::wire::{
    Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv6Packet, NdiscNeighborFlags, UdpPacket,
};

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(2), 32, 65_536)?)
}

fn mac(bytes: [u8; 6]) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new(bytes)?)
}

#[test]
fn ra_guard_frames_are_valid_and_extension_chain_is_explicit() -> Result<(), Box<dyn Error>> {
    let source_mac = mac([2, 0, 0, 0, 0, 1])?;
    let source_ip: Ipv6Addr = "fe80::1".parse()?;
    let prefix: Ipv6Addr = "2001:db8:1234::".parse()?;
    let assessment = RaGuardAssessment::new(
        source_mac,
        source_ip,
        prefix,
        64,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(30),
        limits()?,
    )?;

    let ethernet = l2_core::decode(assessment.standard_frame())?;
    assert_eq!(ethernet.destination, [0x33, 0x33, 0, 0, 0, 1]);
    assert_eq!(ethernet.source, source_mac.bytes());
    let ipv6 = Ipv6Packet::new_checked(ethernet.payload)?;
    assert_eq!(ipv6.hop_limit(), 255);
    assert_eq!(ipv6.next_header(), IpProtocol::Icmpv6);
    let icmp = Icmpv6Packet::new_checked(ipv6.payload())?;
    assert_eq!(icmp.msg_type(), Icmpv6Message::RouterAdvert);
    assert!(icmp.verify_checksum(&ipv6.src_addr(), &ipv6.dst_addr()));
    assert_eq!(
        ipv6.payload().get(6..8),
        Some(30_u16.to_be_bytes().as_slice())
    );
    assert_eq!(ipv6.payload().get(26).copied(), Some(64));
    assert_eq!(ipv6.payload().get(40..56), Some(prefix.octets().as_slice()));

    let extension_ethernet = l2_core::decode(assessment.extension_header_frame())?;
    let extension_ip = Ipv6Packet::new_checked(extension_ethernet.payload)?;
    assert_eq!(extension_ip.next_header(), IpProtocol::Ipv6Opts);
    assert_eq!(
        extension_ip.payload().get(..8),
        Some([58, 0, 1, 4, 0, 0, 0, 0].as_slice())
    );
    let extension_icmp = Icmpv6Packet::new_checked(
        extension_ip
            .payload()
            .get(8..)
            .ok_or("missing extension payload")?,
    )?;
    assert!(extension_icmp.verify_checksum(&extension_ip.src_addr(), &extension_ip.dst_addr()));

    let withdrawal = l2_core::decode(assessment.withdrawal_frame())?;
    let withdrawal_ip = Ipv6Packet::new_checked(withdrawal.payload)?;
    let withdrawal_icmp = Icmpv6Packet::new_checked(withdrawal_ip.payload())?;
    assert!(withdrawal_icmp.verify_checksum(&withdrawal_ip.src_addr(), &withdrawal_ip.dst_addr()));
    assert_eq!(withdrawal_ip.payload().get(6..8), Some([0, 0].as_slice()));
    assert_eq!(withdrawal_ip.payload().get(28..36), Some([0; 8].as_slice()));
    Ok(())
}

#[test]
fn ra_guard_rejects_non_link_local_source_and_bad_lifetimes() -> Result<(), Box<dyn Error>> {
    let source_mac = mac([2, 0, 0, 0, 0, 1])?;
    let global: Ipv6Addr = "2001:db8::1".parse()?;
    let prefix: Ipv6Addr = "2001:db8:1234::".parse()?;
    assert!(matches!(
        RaGuardAssessment::new(
            source_mac,
            global,
            prefix,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            limits()?,
        ),
        Err(RaGuardPlanError::InvalidSource)
    ));
    assert!(matches!(
        RaGuardAssessment::new(
            source_mac,
            "fe80::1".parse()?,
            prefix,
            64,
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(60),
            limits()?,
        ),
        Err(RaGuardPlanError::InvalidLifetime)
    ));
    assert!(matches!(
        RaGuardAssessment::new(
            source_mac,
            "fe80::1".parse()?,
            "2001:db8:1234::1".parse()?,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            limits()?,
        ),
        Err(RaGuardPlanError::InvalidPrefix)
    ));
    Ok(())
}

#[test]
fn dhcpv6_shield_rejects_uncorrelatable_or_invalid_scope() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        Dhcpv6ClientTransaction::new([0; 3], &[1], 1),
        Err(Dhcpv6ShieldError::ZeroTransaction)
    ));
    assert!(matches!(
        Dhcpv6ClientTransaction::new([1, 2, 3], &[], 1),
        Err(Dhcpv6ShieldError::InvalidDuid)
    ));
    let client = Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 3], 1)?;
    assert!(matches!(
        Dhcpv6ShieldAssessment::new(
            Dhcpv6ServerMessage::Reply,
            client,
            mac([2, 0, 0, 0, 0, 1])?,
            "fe80::1".parse()?,
            &[0, 3, 0, 1, 1],
            mac([2, 0, 0, 0, 0, 2])?,
            "fe80::2".parse()?,
            "2001:db8::20".parse()?,
            Duration::from_secs(120),
            Duration::from_secs(60),
            limits()?,
        ),
        Err(Dhcpv6ShieldError::InvalidLifetime)
    ));
    Ok(())
}

#[test]
fn dhcpv6_shield_response_correlates_xid_duid_and_lease() -> Result<(), Box<dyn Error>> {
    let server_mac = mac([2, 0, 0, 0, 0, 1])?;
    let client_mac = mac([2, 0, 0, 0, 0, 2])?;
    let client_duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 2];
    let server_duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    let transaction = Dhcpv6ClientTransaction::new([1, 2, 3], &client_duid, 0x1020_3040)?;
    let offered: Ipv6Addr = "2001:db8::20".parse()?;
    let assessment = Dhcpv6ShieldAssessment::new(
        Dhcpv6ServerMessage::Advertise,
        transaction,
        server_mac,
        "fe80::1".parse()?,
        &server_duid,
        client_mac,
        "fe80::2".parse()?,
        offered,
        Duration::from_secs(60),
        Duration::from_secs(120),
        limits()?,
    )?;

    let ethernet = l2_core::decode(assessment.frame())?;
    assert_eq!(ethernet.source, server_mac.bytes());
    assert_eq!(ethernet.destination, client_mac.bytes());
    let ipv6 = Ipv6Packet::new_checked(ethernet.payload)?;
    assert_eq!(ipv6.hop_limit(), 1);
    let udp = UdpPacket::new_checked(ipv6.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (547, 546));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv6(ipv6.src_addr()),
        &IpAddress::Ipv6(ipv6.dst_addr())
    ));
    let body = udp.payload();
    assert_eq!(body.get(..4), Some([2, 1, 2, 3].as_slice()));
    assert!(
        body.windows(client_duid.len())
            .any(|bytes| bytes == client_duid)
    );
    assert!(
        body.windows(server_duid.len())
            .any(|bytes| bytes == server_duid)
    );
    assert!(body.windows(16).any(|bytes| bytes == offered.octets()));
    assert_eq!(assessment.client().transaction(), [1, 2, 3]);
    assert_eq!(assessment.client().duid(), client_duid);
    Ok(())
}

#[test]
fn neighbor_override_claim_and_restoration_are_checksum_valid() -> Result<(), Box<dyn Error>> {
    let observer_mac = mac([2, 0, 0, 0, 0, 1])?;
    let claimant_mac = mac([2, 0, 0, 0, 0, 2])?;
    let owner_mac = mac([2, 0, 0, 0, 0, 3])?;
    let observer_ip: Ipv6Addr = "2001:db8::1".parse()?;
    let target_ip: Ipv6Addr = "2001:db8::2".parse()?;
    let assessment = NeighborOverrideAssessment::new(
        observer_mac,
        observer_ip,
        64,
        target_ip,
        claimant_mac,
        owner_mac,
        limits()?,
    )?;

    for (attempt, expected_mac) in [(0, claimant_mac), (1, owner_mac)] {
        let frame = assessment
            .expected_frame(attempt)
            .ok_or("missing authorized frame")?;
        let ethernet = l2_core::decode(frame)?;
        assert_eq!(ethernet.source, expected_mac.bytes());
        assert_eq!(ethernet.destination, observer_mac.bytes());
        let ipv6 = Ipv6Packet::new_checked(ethernet.payload)?;
        assert_eq!(ipv6.src_addr(), target_ip);
        assert_eq!(ipv6.dst_addr(), observer_ip);
        assert_eq!(ipv6.hop_limit(), 255);
        let icmp = Icmpv6Packet::new_checked(ipv6.payload())?;
        assert_eq!(icmp.msg_type(), Icmpv6Message::NeighborAdvert);
        assert_eq!(icmp.target_addr(), target_ip);
        assert!(
            icmp.neighbor_flags()
                .contains(NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE)
        );
        assert!(icmp.verify_checksum(&target_ip, &observer_ip));
        assert!(
            icmp.payload()
                .windows(6)
                .any(|bytes| bytes == expected_mac.as_bytes())
        );
    }
    assert!(assessment.expected_frame(2).is_none());
    Ok(())
}

#[test]
fn neighbor_override_rejects_off_link_and_ambiguous_owner() -> Result<(), Box<dyn Error>> {
    let observer = mac([2, 0, 0, 0, 0, 1])?;
    let claimant = mac([2, 0, 0, 0, 0, 2])?;
    assert!(matches!(
        NeighborOverrideAssessment::new(
            observer,
            "2001:db8::1".parse()?,
            64,
            "2001:db9::2".parse()?,
            claimant,
            mac([2, 0, 0, 0, 0, 3])?,
            limits()?,
        ),
        Err(NeighborOverrideError::TargetOffLink)
    ));
    assert!(matches!(
        NeighborOverrideAssessment::new(
            observer,
            "2001:db8::1".parse()?,
            64,
            "2001:db8::2".parse()?,
            claimant,
            claimant,
            limits()?,
        ),
        Err(NeighborOverrideError::InvalidIdentity)
    ));
    Ok(())
}
