use std::{
    error::Error,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_active::{Limits, first_hop::vrrp::VrrpV3Probe};
use l2_codecs::{
    IpFamily,
    checksum::{VrrpChecksumScope, verify_vrrp_v3_checksum},
    decode_vrrp_frame,
};
use smoltcp::wire::{Ipv4Packet, Ipv6Packet};

use crate::support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 32, 65_536)?)
}

#[test]
fn ipv4_probe_encodes_canonical_virtual_identity() -> Result<(), Box<dyn Error>> {
    let probe = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 10),
        NonZeroU8::new(42).ok_or("zero VRID")?,
        255,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
        NonZeroU8::new(3).ok_or("zero sends")?,
        Duration::from_millis(100),
        limits()?,
    )?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.source, [0, 0, 0x5e, 0, 1, 42]);
    assert_eq!(ethernet.destination, [1, 0, 0x5e, 0, 0, 0x12]);
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.hop_limit(), 255);
    assert!(ip.verify_checksum());
    let decoded = decode_vrrp_frame(ip.payload(), IpFamily::V4)?;
    assert_eq!(decoded.virtual_router_id, 42);
    assert_eq!(decoded.priority, 255);
    assert_eq!(decoded.max_adver_int, 100);
    assert_eq!(decoded.addresses.len(), 2);
    assert!(verify_vrrp_v3_checksum(
        ip.payload(),
        VrrpChecksumScope::Ipv4
    ));
    Ok(())
}

#[test]
fn ipv6_probe_encodes_pseudo_header_checksum() -> Result<(), Box<dyn Error>> {
    let source: Ipv6Addr = "fe80::10".parse()?;
    let virtual_ip: Ipv6Addr = "2001:db8::1".parse()?;
    let probe = VrrpV3Probe::ipv6(
        source,
        NonZeroU8::new(9).ok_or("zero VRID")?,
        120,
        NonZeroU16::new(250).ok_or("zero interval")?,
        &[virtual_ip],
        NonZeroU8::new(2).ok_or("zero sends")?,
        Duration::from_millis(100),
        limits()?,
    )?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.source, [0, 0, 0x5e, 0, 2, 9]);
    assert_eq!(ethernet.destination, [0x33, 0x33, 0, 0, 0, 0x12]);
    let ip = Ipv6Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.hop_limit(), 255);
    let decoded = decode_vrrp_frame(ip.payload(), IpFamily::V6)?;
    assert_eq!(decoded.virtual_router_id, 9);
    assert_eq!(decoded.addresses.len(), 1);
    assert!(verify_vrrp_v3_checksum(
        ip.payload(),
        VrrpChecksumScope::Ipv6 {
            src: source,
            dst: "ff02::12".parse()?
        },
    ));
    Ok(())
}

#[test]
fn probe_sends_finite_sequence_and_correlates_peer() -> Result<(), Box<dyn Error>> {
    let vrid = NonZeroU8::new(7).ok_or("zero VRID")?;
    let assessed = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 10),
        vrid,
        255,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1)],
        NonZeroU8::new(2).ok_or("zero sends")?,
        Duration::from_millis(10),
        limits()?,
    )?;
    let peer = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 11),
        vrid,
        100,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1)],
        NonZeroU8::new(1).ok_or("zero sends")?,
        Duration::from_millis(10),
        limits()?,
    )?;
    let mut link = support::Link::new(
        vec![
            l2_active::ReceiveEvent::Frame(support::captured(
                peer.frame().to_vec(),
                Some(support::identity()?),
                u32::try_from(peer.frame().len())?,
            )?),
            l2_active::ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = assessed.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), 2);
    assert_eq!(report.peer_advertisements(), 1);
    assert_eq!(report.summary().sent_packets(), 2);
    Ok(())
}

#[test]
fn probe_rejects_unbounded_or_invalid_scope() -> Result<(), Box<dyn Error>> {
    let vrid = NonZeroU8::new(1).ok_or("zero VRID")?;
    assert!(
        VrrpV3Probe::ipv4(
            Ipv4Addr::new(192, 0, 2, 10),
            vrid,
            100,
            NonZeroU16::new(100).ok_or("zero interval")?,
            &[],
            NonZeroU8::new(1).ok_or("zero sends")?,
            Duration::from_millis(10),
            limits()?,
        )
        .is_err()
    );
    assert!(
        VrrpV3Probe::ipv6(
            "2001:db8::10".parse()?,
            vrid,
            100,
            NonZeroU16::new(100).ok_or("zero interval")?,
            &["2001:db8::1".parse()?],
            NonZeroU8::new(1).ok_or("zero sends")?,
            Duration::from_millis(10),
            limits()?,
        )
        .is_err()
    );
    assert!(
        VrrpV3Probe::ipv6(
            "fe80::10".parse()?,
            vrid,
            100,
            NonZeroU16::new(100).ok_or("zero interval")?,
            &[Ipv6Addr::LOCALHOST],
            NonZeroU8::new(1).ok_or("zero sends")?,
            Duration::from_millis(10),
            limits()?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn priority_zero_is_a_valid_typed_relinquishment() -> Result<(), Box<dyn Error>> {
    let probe = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 10),
        NonZeroU8::new(42).ok_or("zero VRID")?,
        0,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1)],
        NonZeroU8::new(1).ok_or("zero sends")?,
        Duration::from_millis(10),
        limits()?,
    )?;
    assert_eq!(probe.priority(), 0);
    let ethernet = l2_core::decode(probe.frame())?;
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(decode_vrrp_frame(ip.payload(), IpFamily::V4)?.priority, 0);
    Ok(())
}
