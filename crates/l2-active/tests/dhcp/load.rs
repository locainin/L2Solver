use std::{error::Error, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    dhcp::{
        DHCP_DISCOVER_FRAME_LEN, DHCP_DISCOVER_LOAD_MAX_CLIENTS, DhcpDiscoverClient,
        DhcpDiscoverLoadProbe,
    },
};
use l2_onpath::MacAddress;
use smoltcp::wire::{DhcpMessageType, DhcpPacket, DhcpRepr, IpAddress, Ipv4Packet, UdpPacket};

use super::fixture::{OFFER, capture};
use crate::support::Link;

fn probe(count: u8) -> Result<DhcpDiscoverLoadProbe, Box<dyn Error>> {
    Ok(DhcpDiscoverLoadProbe::new(
        MacAddress::new([0, 0x11, 0x22, 0x33, 0x44, 0xf8])?,
        NonZeroU32::new(u32::MAX - 1).ok_or("zero seed")?,
        count,
        Limits::new(Duration::from_millis(300), 8, 4096)?,
    )?)
}

fn validate_client(
    client: &DhcpDiscoverClient,
    frame: &[u8; DHCP_DISCOVER_FRAME_LEN],
) -> Result<([u8; 6], NonZeroU32), Box<dyn Error>> {
    let ethernet = l2_core::decode(frame)?;
    assert_eq!(ethernet.destination, [0xff; 6]);
    assert_eq!(ethernet.source, client.source_mac().bytes());
    assert_eq!(ethernet.source[0] & 0x03, 0x02);

    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.src_addr(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(ip.dst_addr(), Ipv4Addr::BROADCAST);
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (68, 67));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr()),
    ));
    let packet = DhcpPacket::new_checked(udp.payload())?;
    let representation = DhcpRepr::parse(&packet)?;
    assert_eq!(representation.message_type, DhcpMessageType::Discover);
    assert_eq!(representation.transaction_id, client.transaction().get());
    assert_eq!(
        representation.client_hardware_address.0,
        client.source_mac().bytes()
    );
    assert!(representation.broadcast);
    Ok((client.source_mac().bytes(), client.transaction()))
}

#[test]
fn discover_load_encodes_distinct_valid_clients_and_transactions() -> Result<(), Box<dyn Error>> {
    let probe = probe(4)?;
    assert_eq!(probe.identity_count(), 4);
    assert_eq!(probe.clients().len(), 4);
    assert_eq!(probe.frames().len(), 4);

    let mut macs = Vec::new();
    let mut transactions = Vec::new();
    for (client, frame) in probe.clients().iter().zip(probe.frames()) {
        let (mac, transaction) = validate_client(client, frame)?;
        macs.push(mac);
        transactions.push(transaction);
    }
    macs.sort_unstable();
    macs.dedup();
    transactions.sort_unstable();
    transactions.dedup();
    assert_eq!(macs.len(), 4);
    assert_eq!(transactions.len(), 4);
    let values = transactions
        .iter()
        .copied()
        .map(std::num::NonZeroU32::get)
        .collect::<Vec<_>>();
    assert_eq!(values, [1, 2, u32::MAX - 1, u32::MAX]);
    Ok(())
}

#[test]
fn discover_load_transmits_the_exact_finite_sequence() -> Result<(), Box<dyn Error>> {
    let probe = probe(4)?;
    let mut link = Link::new(Vec::new(), Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), 4);
    assert_eq!(report.observations().len(), 0);
    assert_eq!(report.unmatched_packets(), 0);
    Ok(())
}

#[test]
fn discover_load_correlates_an_offer_to_the_exact_virtual_client() -> Result<(), Box<dyn Error>> {
    let probe = probe(4)?;
    let client = probe.clients().get(2).ok_or("missing third client")?;
    let mut offer = OFFER.to_vec();
    offer
        .get_mut(46..50)
        .ok_or("missing transaction field")?
        .copy_from_slice(&client.transaction().get().to_be_bytes());
    offer
        .get_mut(70..76)
        .ok_or("missing client hardware field")?
        .copy_from_slice(&client.source_mac().bytes());
    let ip = Ipv4Packet::new_checked(offer.get(14..).ok_or("missing IPv4 packet")?)?;
    let source = ip.src_addr();
    let destination = ip.dst_addr();
    let mut udp = UdpPacket::new_checked(offer.get_mut(34..).ok_or("missing UDP datagram")?)?;
    udp.fill_checksum(&IpAddress::Ipv4(source), &IpAddress::Ipv4(destination));

    let mut link = Link::new(
        vec![l2_active::ReceiveEvent::Frame(capture(&offer)?)],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let observation = report.observations().first().ok_or("missing offer")?;
    assert_eq!(observation.identity_index(), 2);
    assert_eq!(observation.offered_address(), Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(observation.server_identifier(), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(observation.lease_seconds(), 3_600);
    assert_eq!(observation.frame().bytes(), offer);
    Ok(())
}

#[test]
fn discover_load_enforces_the_small_fixed_client_ceiling() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let seed = NonZeroU32::new(1).ok_or("zero seed")?;
    let limits = Limits::new(Duration::from_millis(300), 8, 4096)?;
    for count in [0, 1, DHCP_DISCOVER_LOAD_MAX_CLIENTS.saturating_add(1)] {
        assert!(DhcpDiscoverLoadProbe::new(source, seed, count, limits).is_err());
    }
    Ok(())
}
