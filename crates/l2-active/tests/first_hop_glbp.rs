use std::{error::Error, net::Ipv4Addr, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    first_hop::glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe, GlbpProbeError, GlbpProfile},
};
use l2_core::{EthernetFrame, TPID_8021Q, VlanTag};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

#[path = "support/mod.rs"]
mod support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(8), 32, 65_536)?)
}

fn encoded_peer() -> Result<Vec<u8>, Box<dyn Error>> {
    encoded_peer_for(1, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 10))
}

fn encoded_peer_for(
    group: u16,
    source_mac: [u8; 6],
    source_ip: Ipv4Addr,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let profile = GlbpProfile::new(
        group,
        Ipv4Addr::new(192, 0, 2, 1),
        GlbpGatewayState::Active,
        100,
        3_000,
        10_000,
        600,
        14_400,
    )?;
    Ok(GlbpProbe::new(
        MacAddress::new(source_mac)?,
        source_ip,
        profile,
        NonZeroU8::new(2).ok_or("count")?,
        limits()?,
    )?
    .frame()
    .to_vec())
}

fn event(bytes: Vec<u8>) -> Result<ReceiveEvent, Box<dyn Error>> {
    let original_len = u32::try_from(bytes.len())?;
    Ok(ReceiveEvent::Frame(support::captured(
        bytes,
        Some(support::identity()?),
        original_len,
    )?))
}

fn rewrite_ipv4_udp_checksums(frame: &mut [u8]) -> Result<(), Box<dyn Error>> {
    let ip_bytes = frame.get_mut(14..).ok_or("missing IPv4 slice")?;
    let mut ip = Ipv4Packet::new_checked(ip_bytes)?;
    let src = IpAddress::Ipv4(ip.src_addr());
    let dst = IpAddress::Ipv4(ip.dst_addr());
    let mut udp = UdpPacket::new_checked(ip.payload_mut())?;
    udp.fill_checksum(&src, &dst);
    ip.fill_checksum();
    Ok(())
}

fn authenticated_peer_frame() -> Result<Vec<u8>, Box<dyn Error>> {
    let base = encoded_peer()?;
    let eth = l2_core::decode(&base)?;
    let ip = Ipv4Packet::new_checked(eth.payload)?;
    let udp = UdpPacket::new_checked(ip.payload())?;
    // Append GLBP Authentication TLV: kind=3, length=10, auth_type=1 (plaintext), auth_len=6, secret
    let mut glbp = udp.payload().to_vec();
    glbp.extend_from_slice(&[3, 10, 1, 6, b's', b'e', b'c', b'r', b'e', b't']);

    let udp_len = 8 + glbp.len();
    let ip_len = 20 + udp_len;
    let mut frame = vec![0_u8; 14 + ip_len];
    frame
        .get_mut(..14)
        .ok_or("eth header")?
        .copy_from_slice(base.get(..14).ok_or("base eth")?);
    frame
        .get_mut(14..34)
        .ok_or("ip header")?
        .copy_from_slice(base.get(14..34).ok_or("base ip")?);
    frame
        .get_mut(16..18)
        .ok_or("ip len")?
        .copy_from_slice(&u16::try_from(ip_len)?.to_be_bytes());
    frame
        .get_mut(34..42)
        .ok_or("udp header")?
        .copy_from_slice(base.get(34..42).ok_or("base udp")?);
    frame
        .get_mut(38..40)
        .ok_or("udp len")?
        .copy_from_slice(&u16::try_from(udp_len)?.to_be_bytes());
    frame
        .get_mut(42..)
        .ok_or("glbp body")?
        .copy_from_slice(&glbp);
    rewrite_ipv4_udp_checksums(&mut frame)?;
    Ok(frame)
}

#[test]
fn hello_probe_encodes_exact_multicast_profile() -> Result<(), Box<dyn Error>> {
    let frame = encoded_peer()?;
    let ethernet = l2_core::decode(&frame)?;
    assert_eq!(ethernet.destination, [1, 0, 0x5e, 0, 0, 0x66]);
    assert_eq!(ethernet.source, [2, 0, 0, 0, 0, 1]);
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.hop_limit(), 255);
    assert_eq!(ip.dst_addr(), Ipv4Addr::new(224, 0, 0, 102));
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (3222, 3222));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr())
    ));
    let hello = l2_codecs::decode_glbp_hello(udp.payload())?;
    assert_eq!(hello.state, l2_codecs::GlbpGatewayState::Active);
    assert_eq!(hello.virtual_ip, Ipv4Addr::new(192, 0, 2, 1));
    Ok(())
}

#[test]
fn monitor_and_learned_probe_preserve_peer_profile() -> Result<(), Box<dyn Error>> {
    let peer = encoded_peer()?;
    let original_len = u32::try_from(peer.len())?;
    let event = l2_active::ReceiveEvent::Frame(support::captured(
        peer,
        Some(support::identity()?),
        original_len,
    )?);
    let monitor_limits = Limits::new(Duration::from_millis(10), 32, 65_536)?;
    let mut link = support::Link::new(vec![event], Some(0))?;
    let report =
        GlbpMonitor::new(Some(1), monitor_limits).run(&mut link, &AtomicBool::new(false))?;
    let claim = report.observations().first().ok_or("claim")?.claim();
    assert_eq!(claim.hello().hello_millis, 3_000);

    let learned = GlbpProbe::from_peer(
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 11),
        claim,
        255,
        GlbpGatewayState::Speak,
        NonZeroU8::new(2).ok_or("count")?,
        limits()?,
    )?;
    assert_eq!(learned.profile().group(), 1);
    assert_eq!(learned.profile().hello_millis(), 3_000);
    assert_eq!(learned.profile().hold_millis(), 10_000);
    assert_eq!(learned.repetitions().get(), 2);
    Ok(())
}

#[test]
fn probe_sends_finite_sequence_and_reports_peer_claim() -> Result<(), Box<dyn Error>> {
    let peer = encoded_peer()?;
    let original_len = u32::try_from(peer.len())?;
    let event = l2_active::ReceiveEvent::Frame(support::captured(
        peer,
        Some(support::identity()?),
        original_len,
    )?);
    let profile = l2_active::first_hop::glbp::GlbpProfile::new(
        1,
        Ipv4Addr::new(192, 0, 2, 1),
        GlbpGatewayState::Speak,
        255,
        100,
        500,
        60,
        300,
    )?;
    let probe = GlbpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 11),
        profile,
        NonZeroU8::new(2).ok_or("count")?,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?;
    let mut link = support::Link::new(vec![event], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), 2);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.summary().sent_packets(), 2);
    Ok(())
}

#[test]
fn profile_validates_group_priority_state_address_and_timer_bounds() {
    let vip = Ipv4Addr::new(192, 0, 2, 1);
    assert!(GlbpProfile::new(1023, vip, GlbpGatewayState::Speak, 1, 10, 11, 1, 2).is_ok());
    assert_eq!(
        GlbpProfile::new(
            1024,
            vip,
            GlbpGatewayState::Active,
            100,
            3_000,
            10_000,
            600,
            14_400
        ),
        Err(GlbpProbeError::InvalidProfile)
    );
    assert_eq!(
        GlbpProfile::new(
            1,
            vip,
            GlbpGatewayState::Active,
            0,
            3_000,
            10_000,
            600,
            14_400
        ),
        Err(GlbpProbeError::InvalidProfile)
    );
    for state in [GlbpGatewayState::Listen, GlbpGatewayState::Standby] {
        assert_eq!(
            GlbpProfile::new(1, vip, state, 100, 3_000, 10_000, 600, 14_400),
            Err(GlbpProbeError::InvalidProfile)
        );
    }
    for bad_vip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert_eq!(
            GlbpProfile::new(
                1,
                bad_vip,
                GlbpGatewayState::Active,
                100,
                3_000,
                10_000,
                600,
                14_400
            ),
            Err(GlbpProbeError::InvalidProfile)
        );
    }
    for (hello, hold, redirect, fwd_timeout) in [
        (9, 100, 60, 120),
        (60_001, 120_000, 60, 120),
        (1_000, 1_000, 60, 120),
        (1_000, 180_001, 60, 120),
        (1_000, 3_000, 0, 120),
        (1_000, 3_000, 60, 60),
    ] {
        assert_eq!(
            GlbpProfile::new(
                1,
                vip,
                GlbpGatewayState::Speak,
                100,
                hello,
                hold,
                redirect,
                fwd_timeout
            ),
            Err(GlbpProbeError::InvalidProfile)
        );
    }
}

#[test]
fn probe_rejects_bad_source_counts_schedule_and_authenticated_peer() -> Result<(), Box<dyn Error>> {
    let vip = Ipv4Addr::new(192, 0, 2, 1);
    let valid = GlbpProfile::new(1, vip, GlbpGatewayState::Speak, 100, 1_000, 3_000, 60, 120)?;
    let mac = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let two = NonZeroU8::new(2).ok_or("two")?;
    let src = Ipv4Addr::new(192, 0, 2, 11);

    for bad_src in [vip, Ipv4Addr::LOCALHOST] {
        assert!(matches!(
            GlbpProbe::new(mac, bad_src, valid, two, limits()?),
            Err(GlbpProbeError::InvalidAddress)
        ));
    }
    for bad_count in [NonZeroU8::MIN, NonZeroU8::new(9).ok_or("nine")?] {
        assert!(matches!(
            GlbpProbe::new(mac, src, valid, bad_count, limits()?),
            Err(GlbpProbeError::InvalidProfile)
        ));
    }
    assert!(matches!(
        GlbpProbe::new(
            mac,
            src,
            valid,
            two,
            Limits::new(Duration::from_secs(1), 32, 65_536)?
        ),
        Err(GlbpProbeError::InvalidSchedule)
    ));

    let auth_frame = authenticated_peer_frame()?;
    let mut link = support::Link::new(vec![event(auth_frame)?], Some(0))?;
    let report = GlbpMonitor::new(Some(1), Limits::new(Duration::from_millis(20), 16, 65_536)?)
        .run(&mut link, &AtomicBool::new(false))?;
    let auth_claim = report
        .observations()
        .first()
        .ok_or("missing authenticated peer claim")?
        .claim();
    assert!(matches!(
        GlbpProbe::from_peer(
            mac,
            src,
            auth_claim,
            200,
            GlbpGatewayState::Speak,
            two,
            limits()?
        ),
        Err(GlbpProbeError::AuthenticatedPeer)
    ));

    for (error, needle) in [
        (GlbpProbeError::InvalidAddress, "IPv4"),
        (GlbpProbeError::InvalidProfile, "profile"),
        (GlbpProbeError::AuthenticatedPeer, "authenticated"),
        (GlbpProbeError::InvalidSchedule, "timeout"),
        (GlbpProbeError::Encode, "encode"),
    ] {
        assert!(error.to_string().contains(needle));
    }
    Ok(())
}

#[test]
fn monitor_distinguishes_unmatched_other_group_and_malformed_without_double_counting()
-> Result<(), Box<dyn Error>> {
    let group2 = encoded_peer_for(2, [2, 0, 0, 0, 0, 3], Ipv4Addr::new(192, 0, 2, 12))?;

    // Unrelated UDP traffic on shared multicast 224.0.0.102 (such as HSRPv2 on UDP/1985)
    let mut hsrpv2_port = encoded_peer()?;
    hsrpv2_port
        .get_mut(34..36)
        .ok_or("udp src port")?
        .copy_from_slice(&1985_u16.to_be_bytes());
    hsrpv2_port
        .get_mut(36..38)
        .ok_or("udp dst port")?
        .copy_from_slice(&1985_u16.to_be_bytes());
    rewrite_ipv4_udp_checksums(&mut hsrpv2_port)?;

    // VLAN-tagged frame is outside the untagged profile
    let base_peer = encoded_peer()?;
    let eth = l2_core::decode(&base_peer)?;
    let tagged_eth = EthernetFrame {
        destination: eth.destination,
        source: eth.source,
        vlan_tags: vec![VlanTag {
            tpid: TPID_8021Q,
            tci: 10,
        }],
        field: eth.field,
        payload: eth.payload,
        padding: &[],
    };
    let mut tagged = vec![0_u8; l2_core::encoded_len(&tagged_eth)?];
    l2_core::encode(&tagged_eth, &mut tagged)?;

    // Malformed GLBP candidates: TTL != 255, zero UDP checksum, reserved IP flag bit, fragmented IP
    let mut bad_ttl = encoded_peer()?;
    *bad_ttl.get_mut(22).ok_or("ttl")? = 64;
    rewrite_ipv4_udp_checksums(&mut bad_ttl)?;

    let mut zero_udp_csum = encoded_peer()?;
    zero_udp_csum
        .get_mut(40..42)
        .ok_or("udp checksum")?
        .copy_from_slice(&[0, 0]);

    let mut reserved_flag = encoded_peer()?;
    *reserved_flag.get_mut(20).ok_or("ip flags")? |= 0x80;
    rewrite_ipv4_udp_checksums(&mut reserved_flag)?;

    let mut non_udp = encoded_peer()?;
    *non_udp.get_mut(23).ok_or("ip proto")? = u8::from(IpProtocol::Tcp);
    let ip_slice = non_udp.get_mut(14..).ok_or("ip slice")?;
    Ipv4Packet::new_checked(ip_slice)?.fill_checksum();

    let mut link = support::Link::new(
        vec![
            event(group2)?,
            event(hsrpv2_port)?,
            event(tagged)?,
            event(non_udp)?,
            event(bad_ttl)?,
            event(zero_udp_csum)?,
            event(reserved_flag)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = GlbpMonitor::new(Some(1), Limits::new(Duration::from_millis(50), 32, 65_536)?)
        .run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 4);
    assert_eq!(report.malformed_packets(), 3);
    Ok(())
}

#[test]
fn probe_ignores_self_echo_by_mac_or_ip() -> Result<(), Box<dyn Error>> {
    let local_mac = [2, 0, 0, 0, 0, 2];
    let local_ip = Ipv4Addr::new(192, 0, 2, 11);
    let same_mac = encoded_peer_for(1, local_mac, Ipv4Addr::new(192, 0, 2, 99))?;
    let same_ip = encoded_peer_for(1, [2, 0, 0, 0, 0, 9], local_ip)?;
    let peer = encoded_peer_for(1, [2, 0, 0, 0, 0, 3], Ipv4Addr::new(192, 0, 2, 12))?;

    let profile = GlbpProfile::new(
        1,
        Ipv4Addr::new(192, 0, 2, 1),
        GlbpGatewayState::Speak,
        200,
        50,
        500,
        60,
        300,
    )?;
    let probe = GlbpProbe::new(
        MacAddress::new(local_mac)?,
        local_ip,
        profile,
        NonZeroU8::new(2).ok_or("two")?,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?;
    let mut link = support::Link::new(
        vec![
            event(same_mac)?,
            event(same_ip)?,
            event(peer)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 2);
    assert_eq!(report.malformed_packets(), 0);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing peer")?
            .claim()
            .source_ip(),
        Ipv4Addr::new(192, 0, 2, 12)
    );
    Ok(())
}
