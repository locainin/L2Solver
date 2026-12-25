use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    first_hop::hsrp::{
        HSRP_ACTIVE_FRAME_LEN, HSRP_ACTIVE_SENDS, HsrpActiveProbe, HsrpAdvertisementProbe,
        HsrpEvidence, HsrpMonitor, HsrpOpcode, HsrpProbeError, HsrpState,
    },
};
use l2_core::MacAddress;
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

use super::fixture;
use crate::support;

fn probe() -> Result<HsrpActiveProbe, Box<dyn Error>> {
    Ok(HsrpActiveProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 1),
        7,
        *b"cisco\0\0\0",
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?)
}

#[test]
fn active_probe_encodes_coup_hello_and_gratuitous_arp() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    assert_eq!(HSRP_ACTIVE_SENDS, 3);
    assert_eq!(HSRP_ACTIVE_FRAME_LEN, 62);
    assert_eq!(probe.group(), 7);
    assert_eq!(probe.priority(), 255);
    assert_eq!(probe.source_ip(), Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(probe.virtual_ip(), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(probe.virtual_mac().bytes(), [0, 0, 0x0c, 0x07, 0xac, 7]);
    assert_eq!(probe.frames().len(), usize::from(HSRP_ACTIVE_SENDS));

    assert_coup(&probe)?;
    assert_active_hello(&probe)?;
    assert_gratuitous_arp(&probe)?;
    Ok(())
}

#[test]
fn active_probe_learns_target_and_timers_from_peer_hello() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let mut peer_hello = fixture::ADVERTISEMENT.to_vec();
    // HSRP hello, hold, and group fields inside Ethernet + IPv4 + UDP
    *peer_hello.get_mut(45).ok_or("missing hello time")? = 5;
    *peer_hello.get_mut(46).ok_or("missing hold time")? = 15;
    *peer_hello.get_mut(48).ok_or("missing group")? = 9;
    fixture::fix_checksums(&mut peer_hello)?;
    let mut link = support::Link::new(vec![fixture::event(peer_hello)?], Some(0))?;
    let report = HsrpMonitor::new(Some(9), limits).run(&mut link, &AtomicBool::new(false))?;
    let HsrpEvidence::Advertisement(peer) = report
        .observations()
        .first()
        .ok_or("missing peer Hello")?
        .evidence()
    else {
        return Err("expected decoded peer Hello".into());
    };

    let learned = HsrpActiveProbe::from_peer_hello(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        peer,
        *b"cisco\0\0\0",
        limits,
    )?;
    assert_eq!(learned.virtual_ip(), peer.virtual_ip());
    assert_eq!(learned.group(), 9);
    assert_eq!(learned.hello_seconds(), 5);
    assert_eq!(learned.hold_seconds(), 15);

    for frame in learned.frames().iter().take(2) {
        let ethernet = l2_core::decode(frame)?;
        let ip = Ipv4Packet::new_checked(ethernet.payload)?;
        let udp = UdpPacket::new_checked(ip.payload())?;
        assert_eq!(udp.payload().get(3).copied(), Some(5));
        assert_eq!(udp.payload().get(4).copied(), Some(15));
        assert_eq!(udp.payload().get(6).copied(), Some(9));
    }
    Ok(())
}

#[test]
fn active_probe_does_not_learn_target_from_non_hello() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let mut peer_coup = fixture::ADVERTISEMENT.to_vec();
    *peer_coup.get_mut(43).ok_or("missing opcode")? = 1;
    fixture::fix_checksums(&mut peer_coup)?;
    let mut link = support::Link::new(vec![fixture::event(peer_coup)?], Some(0))?;
    let report = HsrpMonitor::new(None, limits).run(&mut link, &AtomicBool::new(false))?;
    let HsrpEvidence::Advertisement(peer) = report
        .observations()
        .first()
        .ok_or("missing peer Coup")?
        .evidence()
    else {
        return Err("expected decoded peer Coup".into());
    };

    assert!(matches!(
        HsrpActiveProbe::from_peer_hello(
            MacAddress::new([2, 0, 0, 0, 0, 1])?,
            Ipv4Addr::new(192, 0, 2, 10),
            peer,
            *b"cisco\0\0\0",
            limits,
        ),
        Err(HsrpProbeError::InvalidPeerHello)
    ));
    Ok(())
}

#[test]
fn learned_hello_builds_finite_active_maintenance() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(12), 32, 65_536)?;
    let monitor_limits = Limits::new(Duration::from_millis(25), 32, 65_536)?;
    let mut peer_hello = fixture::ADVERTISEMENT.to_vec();
    *peer_hello.get_mut(45).ok_or("missing hello time")? = 2;
    *peer_hello.get_mut(46).ok_or("missing hold time")? = 6;
    *peer_hello.get_mut(48).ok_or("missing group")? = 9;
    fixture::fix_checksums(&mut peer_hello)?;
    let mut link = support::Link::new(vec![fixture::event(peer_hello)?], Some(0))?;
    let report =
        HsrpMonitor::new(Some(9), monitor_limits).run(&mut link, &AtomicBool::new(false))?;
    let HsrpEvidence::Advertisement(peer) = report
        .observations()
        .first()
        .ok_or("missing peer Hello")?
        .evidence()
    else {
        return Err("expected decoded peer Hello".into());
    };

    let maintenance = HsrpAdvertisementProbe::from_peer_hello(
        Ipv4Addr::new(192, 0, 2, 10),
        peer,
        *b"cisco\0\0\0",
        std::num::NonZeroU8::new(4).ok_or("invalid count")?,
        limits,
    )?;
    assert_eq!(maintenance.repetitions().get(), 4);
    assert_eq!(maintenance.interval(), Duration::from_secs(2));
    let ethernet = l2_core::decode(maintenance.frame())?;
    assert_eq!(ethernet.source, [0, 0, 0x0c, 0x07, 0xac, 9]);
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!(
        udp.payload().get(..8),
        Some([0, 0, 16, 2, 6, 255, 9, 0].as_slice())
    );
    Ok(())
}

#[test]
fn learned_hello_maintenance_rejects_unbounded_or_impossible_schedule() -> Result<(), Box<dyn Error>>
{
    let limits = Limits::new(Duration::from_secs(3), 32, 65_536)?;
    let monitor_limits = Limits::new(Duration::from_millis(25), 32, 65_536)?;
    let mut link = support::Link::new(
        vec![fixture::event(fixture::ADVERTISEMENT.to_vec())?],
        Some(0),
    )?;
    let report = HsrpMonitor::new(None, monitor_limits).run(&mut link, &AtomicBool::new(false))?;
    let HsrpEvidence::Advertisement(peer) = report
        .observations()
        .first()
        .ok_or("missing peer Hello")?
        .evidence()
    else {
        return Err("expected decoded peer Hello".into());
    };
    assert!(
        HsrpAdvertisementProbe::from_peer_hello(
            Ipv4Addr::new(192, 0, 2, 10),
            peer,
            *b"cisco\0\0\0",
            std::num::NonZeroU8::new(9).ok_or("invalid count")?,
            limits,
        )
        .is_err()
    );
    assert!(
        HsrpAdvertisementProbe::from_peer_hello(
            Ipv4Addr::new(192, 0, 2, 10),
            peer,
            *b"cisco\0\0\0",
            std::num::NonZeroU8::new(2).ok_or("invalid count")?,
            limits,
        )
        .is_err()
    );
    Ok(())
}

fn assert_coup(probe: &HsrpActiveProbe) -> Result<(), Box<dyn Error>> {
    let ethernet = l2_core::decode(&probe.frames()[0])?;
    assert_eq!(ethernet.destination, [1, 0, 0x5e, 0, 0, 2]);
    assert_eq!(ethernet.source, probe.source_mac().bytes());
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.hop_limit(), 1);
    assert_eq!(ip.src_addr(), probe.source_ip());
    assert_eq!(ip.dst_addr(), Ipv4Addr::new(224, 0, 0, 2));
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (1985, 1985));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr())
    ));
    let body = udp.payload();
    assert_eq!(body.get(..8), Some([0, 1, 4, 3, 10, 255, 7, 0].as_slice()));
    assert_eq!(body.get(8..16), Some(b"cisco\0\0\0".as_slice()));
    assert_eq!(
        body.get(16..20),
        Some(probe.virtual_ip().octets().as_slice())
    );
    Ok(())
}

fn assert_active_hello(probe: &HsrpActiveProbe) -> Result<(), Box<dyn Error>> {
    let hello_ethernet = l2_core::decode(&probe.frames()[1])?;
    assert_eq!(hello_ethernet.destination, [1, 0, 0x5e, 0, 0, 2]);
    assert_eq!(hello_ethernet.source, probe.virtual_mac().bytes());
    let hello_ip = Ipv4Packet::new_checked(hello_ethernet.payload)?;
    assert_eq!(hello_ip.src_addr(), probe.source_ip());
    assert!(hello_ip.verify_checksum());
    let hello_udp = UdpPacket::new_checked(hello_ip.payload())?;
    assert!(hello_udp.verify_checksum(
        &IpAddress::Ipv4(hello_ip.src_addr()),
        &IpAddress::Ipv4(hello_ip.dst_addr())
    ));
    assert_eq!(hello_udp.payload().first().copied(), Some(0));
    assert_eq!(hello_udp.payload().get(1).copied(), Some(0));
    assert_eq!(hello_udp.payload().get(2).copied(), Some(16));
    Ok(())
}

fn assert_gratuitous_arp(probe: &HsrpActiveProbe) -> Result<(), Box<dyn Error>> {
    let arp_ethernet = l2_core::decode(&probe.frames()[2])?;
    assert_eq!(arp_ethernet.destination, [0xff; 6]);
    assert_eq!(arp_ethernet.source, probe.virtual_mac().bytes());
    let arp = l2_codecs::passive::arp_packet(&arp_ethernet).ok_or("missing gratuitous ARP")?;
    assert_eq!(arp.operation, 2);
    assert_eq!(arp.sender_mac, probe.virtual_mac().bytes());
    assert_eq!(arp.sender_ip, probe.virtual_ip().octets());
    assert_eq!(arp.target_mac, [0xff; 6]);
    assert_eq!(arp.target_ip, probe.virtual_ip().octets());
    Ok(())
}

#[test]
fn active_probe_sends_three_and_classifies_peer_resign() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    let mut resign = fixture::ADVERTISEMENT.to_vec();
    // HSRP opcode and selected group inside Ethernet + IPv4 + UDP
    *resign.get_mut(43).ok_or("missing opcode")? = 2;
    *resign.get_mut(48).ok_or("missing group")? = 7;
    fixture::fix_checksums(&mut resign)?;
    let mut link = support::Link::new(
        vec![fixture::event(resign)?, l2_active::ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), usize::from(HSRP_ACTIVE_SENDS));
    assert_eq!(link.sent.as_slice(), probe.frames());
    let HsrpEvidence::Advertisement(claim) = report
        .observations()
        .first()
        .ok_or("missing peer response")?
        .evidence()
    else {
        return Err("expected peer HSRP advertisement".into());
    };
    assert_eq!(claim.opcode(), HsrpOpcode::Resign);
    assert_eq!(claim.state(), HsrpState::Active);
    assert_eq!(claim.group(), 7);
    Ok(())
}

#[test]
fn active_probe_debug_redacts_authentication_and_frames() -> Result<(), Box<dyn Error>> {
    let rendered = format!("{:?}", probe()?);
    assert!(!rendered.contains("cisco"));
    assert!(!rendered.contains("99, 105, 115, 99, 111"));
    assert!(!rendered.contains("authentication"));
    assert!(!rendered.contains("frames"));
    Ok(())
}
