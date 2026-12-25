use std::{error::Error, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, dhcp::DhcpReleaseProbe};
use l2_core::MacAddress;
use smoltcp::wire::{DhcpMessageType, DhcpPacket, DhcpRepr, IpAddress, Ipv4Packet, UdpPacket};

use super::fixture;
use crate::support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 8, 4096)?)
}

fn probe() -> Result<DhcpReleaseProbe, Box<dyn Error>> {
    Ok(DhcpReleaseProbe::new(
        MacAddress::new(fixture::CLIENT_MAC)?,
        Ipv4Addr::new(192, 0, 2, 50),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 1),
        NonZeroU32::new(0x1234_5678).ok_or("zero xid")?,
        limits()?,
    )?)
}

#[test]
fn release_encodes_unicast_client_and_server_scope() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.source, fixture::CLIENT_MAC);
    assert_eq!(ethernet.destination, [2, 0, 0, 0, 0, 2]);
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.src_addr(), probe.client_ip());
    assert_eq!(ip.dst_addr(), probe.server_ip());
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (68, 67));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr())
    ));
    let packet = DhcpPacket::new_checked(udp.payload())?;
    let repr = DhcpRepr::parse(&packet)?;
    assert_eq!(repr.message_type, DhcpMessageType::Release);
    assert_eq!(repr.transaction_id, probe.transaction().get());
    assert_eq!(repr.client_ip, probe.client_ip());
    assert_eq!(repr.server_identifier, Some(probe.server_ip()));
    assert!(!repr.broadcast);
    Ok(())
}

#[test]
fn release_sends_exactly_once_without_waiting_for_a_reply() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    let mut link = support::Link::new(Vec::new(), Some(0))?;
    let summary = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, vec![probe.frame().to_vec()]);
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(summary.sent_bytes(), u64::try_from(probe.frame().len())?);
    assert_eq!(summary.received_packets(), 0);
    Ok(())
}

#[test]
fn release_rejects_ambiguous_or_unusable_endpoints() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new(fixture::CLIENT_MAC)?;
    let server = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let xid = NonZeroU32::new(1).ok_or("zero xid")?;
    let limits = limits()?;
    for (client_ip, server_ip) in [
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(192, 0, 2, 1)),
        (Ipv4Addr::new(192, 0, 2, 50), Ipv4Addr::BROADCAST),
        (Ipv4Addr::new(192, 0, 2, 50), Ipv4Addr::new(192, 0, 2, 50)),
    ] {
        assert!(DhcpReleaseProbe::new(source, client_ip, server, server_ip, xid, limits).is_err());
    }
    Ok(())
}
