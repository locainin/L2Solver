use std::{
    error::Error,
    net::Ipv6Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "support/mod.rs"]
pub mod support;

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

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn ra_guard(
    source_ip: &str,
    prefix: &str,
    valid: u64,
    preferred: u64,
    lim: Limits,
) -> Result<RaGuardAssessment, Box<dyn Error>> {
    Ok(RaGuardAssessment::new(
        mac(1)?,
        source_ip.parse()?,
        prefix.parse()?,
        64,
        Duration::from_secs(30),
        Duration::from_secs(valid),
        Duration::from_secs(preferred),
        lim,
    )?)
}

fn assert_ra_frames(
    assessment: &RaGuardAssessment,
    prefix: Ipv6Addr,
) -> Result<(), Box<dyn Error>> {
    let eth = l2_core::decode(assessment.standard_frame())?;
    assert_eq!(
        (eth.destination, eth.source),
        ([0x33, 0x33, 0, 0, 0, 1], mac(1)?.bytes())
    );
    let ipv6 = Ipv6Packet::new_checked(eth.payload)?;
    assert_eq!(
        (ipv6.hop_limit(), ipv6.next_header()),
        (255, IpProtocol::Icmpv6)
    );
    let icmp = Icmpv6Packet::new_checked(ipv6.payload())?;
    assert_eq!(icmp.msg_type(), Icmpv6Message::RouterAdvert);
    assert!(icmp.verify_checksum(&ipv6.src_addr(), &ipv6.dst_addr()));
    assert_eq!(
        ipv6.payload().get(6..8),
        Some(30_u16.to_be_bytes().as_slice())
    );
    assert_eq!(ipv6.payload().get(26).copied(), Some(64));
    assert_eq!(ipv6.payload().get(40..56), Some(prefix.octets().as_slice()));

    let ext_ip =
        Ipv6Packet::new_checked(l2_core::decode(assessment.extension_header_frame())?.payload)?;
    assert_eq!(ext_ip.next_header(), IpProtocol::Ipv6Opts);
    assert_eq!(
        ext_ip.payload().get(..8),
        Some([58, 0, 1, 4, 0, 0, 0, 0].as_slice())
    );
    let ext_icmp = Icmpv6Packet::new_checked(ext_ip.payload().get(8..).ok_or("missing ext")?)?;
    assert!(ext_icmp.verify_checksum(&ext_ip.src_addr(), &ext_ip.dst_addr()));

    let wd_ip = Ipv6Packet::new_checked(l2_core::decode(assessment.withdrawal_frame())?.payload)?;
    assert!(
        Icmpv6Packet::new_checked(wd_ip.payload())?
            .verify_checksum(&wd_ip.src_addr(), &wd_ip.dst_addr())
    );
    assert_eq!(wd_ip.payload().get(6..8), Some([0, 0].as_slice()));
    assert_eq!(wd_ip.payload().get(28..36), Some([0; 8].as_slice()));
    Ok(())
}

#[test]
fn ra_guard_frames_validation_and_cancel_withdrawal() -> Result<(), Box<dyn Error>> {
    let prefix: Ipv6Addr = "2001:db8:1234::".parse()?;
    let assessment = ra_guard("fe80::1", "2001:db8:1234::", 60, 30, limits()?)?;
    assert_ra_frames(&assessment, prefix)?;

    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            "2001:db8::1".parse()?,
            prefix,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            limits()?
        ),
        Err(RaGuardPlanError::InvalidSource)
    ));
    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            "fe80::1".parse()?,
            prefix,
            64,
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(60),
            limits()?
        ),
        Err(RaGuardPlanError::InvalidLifetime)
    ));
    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            "fe80::1".parse()?,
            "2001:db8:1234::1".parse()?,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            limits()?
        ),
        Err(RaGuardPlanError::InvalidPrefix)
    ));

    let cancel_run = ra_guard(
        "fe80::1",
        "2001:db8::",
        60,
        30,
        Limits::new(Duration::from_millis(500), 32, 65_536)?,
    )?;
    let mut link = support::Link::new(Vec::new(), Some(0))?;
    link.cancel_after_sends = Some(1);
    let summary = cancel_run.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        (
            summary.stop_reason(),
            summary.sent_packets(),
            summary.cleanup_transmitted()
        ),
        (l2_active::StopReason::Cancelled, 2, true)
    );
    assert_eq!(
        link.sent.as_slice(),
        [cancel_run.standard_frame(), cancel_run.withdrawal_frame()]
    );
    Ok(())
}

#[test]
fn dhcpv6_shield_frame_validation_and_run() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        Dhcpv6ClientTransaction::new([0; 3], &[1], 1),
        Err(Dhcpv6ShieldError::ZeroTransaction)
    ));
    assert!(matches!(
        Dhcpv6ClientTransaction::new([1, 2, 3], &[], 1),
        Err(Dhcpv6ShieldError::InvalidDuid)
    ));

    let client_duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 2];
    let server_duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    let offered: Ipv6Addr = "2001:db8::20".parse()?;
    assert!(matches!(
        Dhcpv6ShieldAssessment::new(
            Dhcpv6ServerMessage::Reply,
            Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 3], 1)?,
            mac(1)?,
            "fe80::1".parse()?,
            &[0, 3, 0, 1, 1],
            mac(2)?,
            "fe80::2".parse()?,
            offered,
            Duration::from_secs(120),
            Duration::from_secs(60),
            limits()?,
        ),
        Err(Dhcpv6ShieldError::InvalidLifetime)
    ));

    let assessment = Dhcpv6ShieldAssessment::new(
        Dhcpv6ServerMessage::Advertise,
        Dhcpv6ClientTransaction::new([1, 2, 3], &client_duid, 0x1020_3040)?,
        mac(1)?,
        "fe80::1".parse()?,
        &server_duid,
        mac(2)?,
        "fe80::2".parse()?,
        offered,
        Duration::from_secs(60),
        Duration::from_secs(120),
        limits()?,
    )?;
    let eth = l2_core::decode(assessment.frame())?;
    assert_eq!(
        (eth.source, eth.destination),
        (mac(1)?.bytes(), mac(2)?.bytes())
    );
    let ipv6 = Ipv6Packet::new_checked(eth.payload)?;
    assert_eq!(ipv6.hop_limit(), 1);
    let udp = UdpPacket::new_checked(ipv6.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (547, 546));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv6(ipv6.src_addr()),
        &IpAddress::Ipv6(ipv6.dst_addr())
    ));
    let body = udp.payload();
    assert_eq!(body.get(..4), Some([2, 1, 2, 3].as_slice()));
    assert!(body.windows(client_duid.len()).any(|b| b == client_duid));
    assert!(body.windows(server_duid.len()).any(|b| b == server_duid));
    assert!(body.windows(16).any(|b| b == offered.octets()));
    assert_eq!(
        (
            assessment.client().transaction(),
            assessment.client().duid()
        ),
        ([1, 2, 3], client_duid.as_slice())
    );

    let mut link = support::Link::new(Vec::new(), Some(0))?;
    let summary = assessment.run_until(
        &mut link,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_millis(250),
    )?;
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(link.sent, [assessment.frame()]);
    Ok(())
}

#[test]
fn neighbor_override_frames_validation_and_run() -> Result<(), Box<dyn Error>> {
    let (observer_ip, target_ip): (Ipv6Addr, Ipv6Addr) =
        ("2001:db8::1".parse()?, "2001:db8::2".parse()?);
    assert!(matches!(
        NeighborOverrideAssessment::new(
            mac(1)?,
            observer_ip,
            64,
            "2001:db9::2".parse()?,
            mac(2)?,
            mac(3)?,
            limits()?
        ),
        Err(NeighborOverrideError::TargetOffLink)
    ));
    assert!(matches!(
        NeighborOverrideAssessment::new(
            mac(1)?,
            observer_ip,
            64,
            target_ip,
            mac(2)?,
            mac(2)?,
            limits()?
        ),
        Err(NeighborOverrideError::InvalidIdentity)
    ));

    let assessment = NeighborOverrideAssessment::new(
        mac(1)?,
        observer_ip,
        64,
        target_ip,
        mac(2)?,
        mac(3)?,
        Limits::new(Duration::from_millis(250), 32, 65_536)?,
    )?;
    for (attempt, expected) in [(0, mac(2)?), (1, mac(3)?)] {
        let eth = l2_core::decode(assessment.expected_frame(attempt).ok_or("missing frame")?)?;
        assert_eq!(
            (eth.source, eth.destination),
            (expected.bytes(), mac(1)?.bytes())
        );
        let ipv6 = Ipv6Packet::new_checked(eth.payload)?;
        assert_eq!(
            (ipv6.src_addr(), ipv6.dst_addr(), ipv6.hop_limit()),
            (target_ip, observer_ip, 255)
        );
        let icmp = Icmpv6Packet::new_checked(ipv6.payload())?;
        assert_eq!(
            (icmp.msg_type(), icmp.target_addr()),
            (Icmpv6Message::NeighborAdvert, target_ip)
        );
        assert!(
            icmp.neighbor_flags()
                .contains(NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE)
        );
        assert!(icmp.verify_checksum(&target_ip, &observer_ip));
        assert!(icmp.payload().windows(6).any(|b| b == expected.as_bytes()));
    }
    assert!(assessment.expected_frame(2).is_none());

    let mut link = support::Link::new(Vec::new(), Some(0))?;
    let summary = assessment.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        (summary.sent_packets(), summary.cleanup_transmitted()),
        (2, true)
    );
    assert_eq!(
        link.sent.as_slice(),
        [assessment.claim_frame(), assessment.restoration_frame()]
    );
    // A shortened shared deadline without room for the cleanup interval + send reserve must not send
    let mut short_link = support::Link::new(Vec::new(), Some(0))?;
    let skipped = assessment.run_until(
        &mut short_link,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_millis(100),
    )?;
    assert!(!skipped.send_attempted() && !skipped.cleanup_transmitted());
    assert_eq!(short_link.sent.len(), 0);
    Ok(())
}

#[test]
fn state_mutating_assessments_reject_timeouts_shorter_than_cleanup_interval()
-> Result<(), Box<dyn Error>> {
    let short = Limits::new(Duration::from_millis(100), 32, 65_536)?;
    let ra_short = Limits::new(Duration::from_millis(200), 32, 65_536)?;
    assert!(ra_guard("fe80::1", "2001:db8::", 60, 30, ra_short).is_err());
    assert!(
        NeighborOverrideAssessment::new(
            mac(1)?,
            "2001:db8::1".parse()?,
            64,
            "2001:db8::2".parse()?,
            mac(2)?,
            mac(3)?,
            short,
        )
        .is_err()
    );
    assert!(
        l2_active::dot1q::TaggedArpAssessment::new(
            mac(2)?,
            mac(3)?,
            mac(1)?,
            std::net::Ipv4Addr::new(192, 0, 2, 20),
            std::net::Ipv4Addr::new(192, 0, 2, 10),
            20,
            short,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn ra_guard_validates_prefix_lengths_overflows_and_runs_full_sequence() -> Result<(), Box<dyn Error>>
{
    let prefix: Ipv6Addr = "2001:db8:1234::".parse()?;
    let link_local: Ipv6Addr = "fe80::1".parse()?;
    for bad_len in [0_u8, 129] {
        assert!(matches!(
            RaGuardAssessment::new(
                mac(1)?,
                link_local,
                prefix,
                bad_len,
                Duration::from_secs(30),
                Duration::from_secs(60),
                Duration::from_secs(30),
                limits()?,
            ),
            Err(RaGuardPlanError::InvalidPrefix)
        ));
    }
    for bad_prefix in ["fe80::", "::", "ff02::"] {
        assert!(matches!(
            RaGuardAssessment::new(
                mac(1)?,
                link_local,
                bad_prefix.parse()?,
                64,
                Duration::from_secs(30),
                Duration::from_secs(60),
                Duration::from_secs(30),
                limits()?,
            ),
            Err(RaGuardPlanError::InvalidPrefix)
        ));
    }
    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            link_local,
            prefix,
            64,
            Duration::from_secs(u64::from(u16::MAX) + 1),
            Duration::from_secs(60),
            Duration::from_secs(30),
            limits()?,
        ),
        Err(RaGuardPlanError::RouterLifetimeOverflow)
    ));
    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            link_local,
            prefix,
            64,
            Duration::from_secs(30),
            Duration::from_secs(u64::from(u32::MAX) + 1),
            Duration::from_secs(30),
            limits()?,
        ),
        Err(RaGuardPlanError::PrefixLifetimeOverflow)
    ));

    let full = ra_guard("fe80::1", "2001:db8::", 60, 30, limits()?)?;
    let mut link = support::Link::new(Vec::new(), Some(0))?;
    let summary = full.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        (summary.sent_packets(), summary.cleanup_transmitted()),
        (3, true)
    );
    assert_eq!(
        link.sent.as_slice(),
        [
            full.standard_frame(),
            full.extension_header_frame(),
            full.withdrawal_frame()
        ]
    );
    Ok(())
}

#[test]
fn ra_guard_error_display_covers_all_variants() {
    for (error, needle) in [
        (RaGuardPlanError::InvalidSource, "link-local"),
        (RaGuardPlanError::InvalidPrefix, "prefix"),
        (RaGuardPlanError::InvalidLifetime, "lifetime"),
        (RaGuardPlanError::PrefixLifetimeOverflow, "32-bit"),
        (RaGuardPlanError::RouterLifetimeOverflow, "16-bit"),
        (RaGuardPlanError::ScheduleExceedsTimeout, "timeout"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}

#[test]
fn dhcpv6_shield_validates_endpoints_offered_addresses_duids_and_reply_wire()
-> Result<(), Box<dyn Error>> {
    let client = Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2], 7)?;
    let server_duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    let offered: Ipv6Addr = "2001:db8::20".parse()?;
    let (pref, valid, lim) = (Duration::from_secs(30), Duration::from_secs(60), limits()?);

    assert!(matches!(
        Dhcpv6ClientTransaction::new([1, 2, 3], &[1; 129], 1),
        Err(Dhcpv6ShieldError::InvalidDuid)
    ));
    assert!(matches!(
        Dhcpv6ShieldAssessment::new(
            Dhcpv6ServerMessage::Reply,
            client.clone(),
            mac(1)?,
            "fe80::1".parse()?,
            &[],
            mac(2)?,
            "fe80::2".parse()?,
            offered,
            pref,
            valid,
            lim,
        ),
        Err(Dhcpv6ShieldError::InvalidDuid)
    ));
    for (s_mac, s_ip, c_mac, c_ip) in [
        (1, "2001:db8::1", 2, "fe80::2"),
        (1, "fe80::1", 2, "2001:db8::2"),
        (1, "fe80::1", 2, "fe80::1"),
        (1, "fe80::1", 1, "fe80::2"),
    ] {
        assert!(matches!(
            Dhcpv6ShieldAssessment::new(
                Dhcpv6ServerMessage::Reply,
                client.clone(),
                mac(s_mac)?,
                s_ip.parse()?,
                &server_duid,
                mac(c_mac)?,
                c_ip.parse()?,
                offered,
                pref,
                valid,
                lim,
            ),
            Err(Dhcpv6ShieldError::InvalidEndpoint)
        ));
    }
    for bad_offer in ["fe80::9", "::", "::1", "ff02::1", "::ffff:192.0.2.1"] {
        assert!(matches!(
            Dhcpv6ShieldAssessment::new(
                Dhcpv6ServerMessage::Reply,
                client.clone(),
                mac(1)?,
                "fe80::1".parse()?,
                &server_duid,
                mac(2)?,
                "fe80::2".parse()?,
                bad_offer.parse()?,
                pref,
                valid,
                lim,
            ),
            Err(Dhcpv6ShieldError::InvalidOfferedAddress)
        ));
    }
    Ok(())
}

#[test]
fn dhcpv6_shield_reply_encodes_message_type_seven() -> Result<(), Box<dyn Error>> {
    let client = Dhcpv6ClientTransaction::new([1, 2, 3], &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2], 7)?;
    let reply = Dhcpv6ShieldAssessment::new(
        Dhcpv6ServerMessage::Reply,
        client,
        mac(1)?,
        "fe80::1".parse()?,
        &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1],
        mac(2)?,
        "fe80::2".parse()?,
        "2001:db8::20".parse()?,
        Duration::from_secs(30),
        Duration::from_secs(60),
        limits()?,
    )?;
    let eth = l2_core::decode(reply.frame())?;
    let udp = UdpPacket::new_checked(Ipv6Packet::new_checked(eth.payload)?.payload())?;
    assert_eq!(udp.payload().first().copied(), Some(7));
    Ok(())
}

#[test]
fn dhcpv6_shield_error_display_covers_all_variants() {
    for (error, needle) in [
        (Dhcpv6ShieldError::ZeroTransaction, "zero"),
        (Dhcpv6ShieldError::InvalidDuid, "DUID"),
        (Dhcpv6ShieldError::InvalidEndpoint, "link-local"),
        (Dhcpv6ShieldError::InvalidOfferedAddress, "unicast"),
        (Dhcpv6ShieldError::InvalidLifetime, "lifetime"),
        (Dhcpv6ShieldError::LengthOverflow, "overflowed"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}

#[test]
fn neighbor_override_validates_addresses_prefixes_identities_and_errors()
-> Result<(), Box<dyn Error>> {
    let obs: Ipv6Addr = "2001:db8::1".parse()?;
    let tgt: Ipv6Addr = "2001:db8::2".parse()?;

    for (o, t) in [
        (obs, obs),
        (Ipv6Addr::LOCALHOST, tgt),
        (obs, Ipv6Addr::UNSPECIFIED),
    ] {
        assert!(matches!(
            NeighborOverrideAssessment::new(mac(1)?, o, 64, t, mac(2)?, mac(3)?, limits()?),
            Err(NeighborOverrideError::InvalidAddress)
        ));
    }
    for bad_prefix in [0_u8, 129] {
        assert!(matches!(
            NeighborOverrideAssessment::new(
                mac(1)?,
                obs,
                bad_prefix,
                tgt,
                mac(2)?,
                mac(3)?,
                limits()?
            ),
            Err(NeighborOverrideError::InvalidPrefix)
        ));
    }
    assert!(matches!(
        NeighborOverrideAssessment::new(mac(1)?, obs, 128, tgt, mac(2)?, mac(3)?, limits()?),
        Err(NeighborOverrideError::TargetOffLink)
    ));
    for (o_m, c_m, l_m) in [(1, 1, 3), (1, 2, 1)] {
        assert!(matches!(
            NeighborOverrideAssessment::new(
                mac(o_m)?,
                obs,
                64,
                tgt,
                mac(c_m)?,
                mac(l_m)?,
                limits()?
            ),
            Err(NeighborOverrideError::InvalidIdentity)
        ));
    }
    for (error, needle) in [
        (NeighborOverrideError::InvalidAddress, "IPv6"),
        (NeighborOverrideError::InvalidPrefix, "prefix"),
        (NeighborOverrideError::TargetOffLink, "on-link"),
        (NeighborOverrideError::InvalidIdentity, "MACs"),
        (NeighborOverrideError::ScheduleExceedsTimeout, "timeout"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}
