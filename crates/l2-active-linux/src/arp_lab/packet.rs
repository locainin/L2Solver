//! Fixed ARP announcement bytes and bounded UDP frame decoding

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use l2_onpath::{
    RunId,
    neighbor::arp::{ArpProofError, ArpScope, ValidatedArpAnnouncement},
};

// The checked scope fixes the sender and the address claimed by this frame
pub(super) fn garp(
    run: RunId,
    scope: ArpScope,
) -> Result<([u8; 60], ValidatedArpAnnouncement), ArpProofError> {
    let [
        mac_first,
        mac_second,
        mac_third,
        mac_fourth,
        mac_fifth,
        mac_sixth,
    ] = scope.sender().binding().mac().bytes();
    let IpAddr::V4(subject) = scope.subject().binding().address() else {
        return Err(ArpProofError::Ipv4Required);
    };
    let [ip_first, ip_second, ip_third, ip_fourth] = subject.octets();

    // Ethernet minimum-frame padding remains part of the exact commitment
    let frame = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, mac_first, mac_second, mac_third, mac_fourth,
        mac_fifth, mac_sixth, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1, mac_first, mac_second,
        mac_third, mac_fourth, mac_fifth, mac_sixth, ip_first, ip_second, ip_third, ip_fourth, 0,
        0, 0, 0, 0, 0, ip_first, ip_second, ip_third, ip_fourth, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0,
    ];
    let proof = ValidatedArpAnnouncement::from_frame(run, scope, &frame)?;
    Ok((frame, proof))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct ObservedUdp<'a> {
    pub(super) source_mac: [u8; 6],
    pub(super) destination_mac: [u8; 6],
    pub(super) source: SocketAddrV4,
    pub(super) destination: SocketAddrV4,
    pub(super) payload: &'a [u8],
}

// Parsing does not validate IP or UDP checksums, authentication, or provenance
pub(super) fn parse_udp(frame: &[u8]) -> Option<ObservedUdp<'_>> {
    if frame.get(12..14)? != [0x08, 0x00] {
        return None;
    }
    let destination_mac = frame.get(..6)?.try_into().ok()?;
    let source_mac = frame.get(6..12)?.try_into().ok()?;
    let ipv4 = frame.get(14..)?;
    let version_and_length = *ipv4.first()?;
    let header_length = usize::from(version_and_length & 0x0f) * 4;
    if version_and_length >> 4 != 4 || header_length < 20 {
        return None;
    }
    let total_length = usize::from(u16::from_be_bytes(ipv4.get(2..4)?.try_into().ok()?));
    let datagram = ipv4.get(..total_length)?;
    let flags_and_offset = u16::from_be_bytes(datagram.get(6..8)?.try_into().ok()?);
    // Do not parse fragments or packets with the reserved flag set
    if flags_and_offset & 0xbfff != 0 || *datagram.get(9)? != 17 {
        return None;
    }
    let source_ip = Ipv4Addr::from(<[u8; 4]>::try_from(datagram.get(12..16)?).ok()?);
    let destination_ip = Ipv4Addr::from(<[u8; 4]>::try_from(datagram.get(16..20)?).ok()?);
    let udp = datagram.get(header_length..)?;
    let udp_length = usize::from(u16::from_be_bytes(udp.get(4..6)?.try_into().ok()?));
    // A UDP datagram must fill the IPv4 payload and include its full header
    if udp_length < 8 || udp_length != udp.len() {
        return None;
    }
    let source_port = u16::from_be_bytes(udp.get(..2)?.try_into().ok()?);
    let destination_port = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
    Some(ObservedUdp {
        source_mac,
        destination_mac,
        source: SocketAddrV4::new(source_ip, source_port),
        destination: SocketAddrV4::new(destination_ip, destination_port),
        payload: udp.get(8..)?,
    })
}

#[cfg(test)]
#[path = "../../tests/arp_lab/packet.rs"]
mod tests;
