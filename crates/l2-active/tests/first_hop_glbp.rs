use std::{error::Error, net::Ipv4Addr, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    first_hop::glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe},
};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

#[path = "support/mod.rs"]
mod support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(8), 32, 65_536)?)
}

fn encoded_peer() -> Result<Vec<u8>, Box<dyn Error>> {
    let profile = l2_active::first_hop::glbp::GlbpProfile::new(
        1,
        Ipv4Addr::new(192, 0, 2, 1),
        GlbpGatewayState::Active,
        100,
        3_000,
        10_000,
        600,
        14_400,
    )?;
    Ok(GlbpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        profile,
        NonZeroU8::new(2).ok_or("count")?,
        limits()?,
    )?
    .frame()
    .to_vec())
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
