//! Shared single-buffer wire encoders and bounded validation helpers for active protocols

use std::net::{Ipv4Addr, Ipv6Addr};

use l2_core::{EthernetFrame, FrameField, VlanTag};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket};

pub const ETHERNET_HEADER_LEN: usize = 14;
pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const UDP_HEADER_LEN: usize = 8;
pub const IPV4_ETHER_TYPE: u16 = 0x0800;
pub const ARP_ETHER_TYPE: u16 = 0x0806;
pub const IPV6_ETHER_TYPE: u16 = 0x86dd;

const ZERO_PAD: [u8; 60] = [0; 60];

/// Return a static zero-padding slice up to 60 bytes without heap allocation
#[must_use]
pub fn zero_pad(len: usize) -> Option<&'static [u8]> {
    ZERO_PAD.get(..len)
}

/// Encode one Ethernet frame into a fixed-size stack array
pub fn encode_ethernet_array<const N: usize>(
    destination: [u8; 6],
    source: [u8; 6],
    vlan_tags: Vec<VlanTag>,
    field: FrameField,
    payload: &[u8],
    pad_len: usize,
) -> Option<[u8; N]> {
    let ethernet = EthernetFrame {
        destination,
        source,
        vlan_tags,
        field,
        payload,
        padding: zero_pad(pad_len)?,
    };
    let mut frame = [0_u8; N];
    l2_core::encode(&ethernet, &mut frame).ok()?;
    Some(frame)
}

/// Fill an Ethernet header (14 bytes) at the start of `frame`
pub fn write_ethernet_header(
    frame: &mut [u8],
    destination: [u8; 6],
    source: [u8; 6],
    ethertype: u16,
) -> Option<()> {
    frame.get_mut(..6)?.copy_from_slice(&destination);
    frame.get_mut(6..12)?.copy_from_slice(&source);
    frame
        .get_mut(12..14)?
        .copy_from_slice(&ethertype.to_be_bytes());
    Some(())
}

/// Fill a 20-byte IPv4 header and checksum in place over `buf` whose payload is already populated
pub fn fill_ipv4_header(
    buf: &mut [u8],
    source: Ipv4Addr,
    destination: Ipv4Addr,
    ttl: u8,
    protocol: IpProtocol,
) -> Option<()> {
    let total_len = u16::try_from(buf.len()).ok()?;
    *buf.first_mut()? = 0x45;
    buf.get_mut(2..4)?.copy_from_slice(&total_len.to_be_bytes());
    let mut ip = Ipv4Packet::new_checked(buf).ok()?;
    ip.set_hop_limit(ttl);
    ip.set_next_header(protocol);
    ip.set_src_addr(source);
    ip.set_dst_addr(destination);
    ip.fill_checksum();
    Some(())
}

/// Fill an 8-byte UDP header and checksum in place over `buf` whose payload is already populated
pub fn fill_udp_header(
    buf: &mut [u8],
    source: IpAddress,
    destination: IpAddress,
    src_port: u16,
    dst_port: u16,
) -> Option<()> {
    let udp_len = u16::try_from(buf.len()).ok()?;
    buf.get_mut(4..6)?.copy_from_slice(&udp_len.to_be_bytes());
    let mut udp = UdpPacket::new_checked(buf).ok()?;
    udp.set_src_port(src_port);
    udp.set_dst_port(dst_port);
    udp.fill_checksum(&source, &destination);
    Some(())
}

/// Fill a 40-byte IPv6 header in place over `buf` whose payload is already populated
pub fn fill_ipv6_header(
    buf: &mut [u8],
    source: Ipv6Addr,
    destination: Ipv6Addr,
    hop_limit: u8,
    next_header: IpProtocol,
) -> Option<()> {
    let payload_len = u16::try_from(buf.len().checked_sub(IPV6_HEADER_LEN)?).ok()?;
    *buf.first_mut()? = 0x60;
    buf.get_mut(4..6)?
        .copy_from_slice(&payload_len.to_be_bytes());
    let mut ip = Ipv6Packet::new_checked(buf).ok()?;
    ip.set_next_header(next_header);
    ip.set_hop_limit(hop_limit);
    ip.set_src_addr(source);
    ip.set_dst_addr(destination);
    Some(())
}

/// Encode an untagged Ethernet + IPv4 frame in one buffer
pub fn encode_ipv4_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    ttl: u8,
    protocol: IpProtocol,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total = ETHERNET_HEADER_LEN
        .checked_add(IPV4_HEADER_LEN)?
        .checked_add(payload.len())?;
    let mut frame = vec![0_u8; total];
    write_ethernet_header(&mut frame, destination_mac, source_mac, IPV4_ETHER_TYPE)?;
    frame
        .get_mut(ETHERNET_HEADER_LEN + IPV4_HEADER_LEN..)?
        .copy_from_slice(payload);
    fill_ipv4_header(
        frame.get_mut(ETHERNET_HEADER_LEN..)?,
        source_ip,
        destination_ip,
        ttl,
        protocol,
    )?;
    Some(frame)
}

/// Encode an untagged Ethernet + IPv4 + UDP frame into a fixed-size stack array
#[expect(
    clippy::too_many_arguments,
    reason = "single-buffer fixed IPv4 UDP frame encoder keeps L2, L3, and L4 fields explicit"
)]
pub fn encode_ipv4_udp_array<const N: usize>(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    ttl: u8,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<[u8; N]> {
    let udp_offset = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
    let payload_offset = udp_offset + UDP_HEADER_LEN;
    if payload_offset.checked_add(payload.len())? != N {
        return None;
    }
    let mut frame = [0_u8; N];
    write_ethernet_header(&mut frame, destination_mac, source_mac, IPV4_ETHER_TYPE)?;
    frame.get_mut(payload_offset..)?.copy_from_slice(payload);
    fill_udp_header(
        frame.get_mut(udp_offset..)?,
        IpAddress::Ipv4(source_ip),
        IpAddress::Ipv4(destination_ip),
        src_port,
        dst_port,
    )?;
    fill_ipv4_header(
        frame.get_mut(ETHERNET_HEADER_LEN..)?,
        source_ip,
        destination_ip,
        ttl,
        IpProtocol::Udp,
    )?;
    Some(frame)
}

/// Encode an untagged Ethernet + IPv6 frame in one buffer
pub fn encode_ipv6_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source_ip: Ipv6Addr,
    destination_ip: Ipv6Addr,
    hop_limit: u8,
    next_header: IpProtocol,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let payload_offset = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN;
    let total = payload_offset.checked_add(payload.len())?;
    let mut frame = vec![0_u8; total];
    write_ethernet_header(&mut frame, destination_mac, source_mac, IPV6_ETHER_TYPE)?;
    frame.get_mut(payload_offset..)?.copy_from_slice(payload);
    fill_ipv6_header(
        frame.get_mut(ETHERNET_HEADER_LEN..)?,
        source_ip,
        destination_ip,
        hop_limit,
        next_header,
    )?;
    Some(frame)
}

/// Encode an untagged Ethernet + IPv6 + UDP frame in one buffer
#[expect(
    clippy::too_many_arguments,
    reason = "single-buffer IPv6 UDP frame encoder keeps L2, L3, and L4 fields explicit"
)]
pub fn encode_ipv6_udp_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source_ip: Ipv6Addr,
    destination_ip: Ipv6Addr,
    hop_limit: u8,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_offset = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN;
    let payload_offset = udp_offset + UDP_HEADER_LEN;
    let total = payload_offset.checked_add(payload.len())?;
    let mut frame = vec![0_u8; total];
    write_ethernet_header(&mut frame, destination_mac, source_mac, IPV6_ETHER_TYPE)?;
    frame.get_mut(payload_offset..)?.copy_from_slice(payload);
    fill_udp_header(
        frame.get_mut(udp_offset..)?,
        IpAddress::Ipv6(source_ip),
        IpAddress::Ipv6(destination_ip),
        src_port,
        dst_port,
    )?;
    fill_ipv6_header(
        frame.get_mut(ETHERNET_HEADER_LEN..)?,
        source_ip,
        destination_ip,
        hop_limit,
        IpProtocol::Udp,
    )?;
    Some(frame)
}

/// Build the 28-byte IPv4-over-Ethernet ARP reply body
#[must_use]
pub const fn arp_reply_payload(
    sender_mac: [u8; 6],
    sender_ip: Ipv4Addr,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> [u8; 28] {
    let [sm0, sm1, sm2, sm3, sm4, sm5] = sender_mac;
    let [si0, si1, si2, si3] = sender_ip.octets();
    let [tm0, tm1, tm2, tm3, tm4, tm5] = target_mac;
    let [ti0, ti1, ti2, ti3] = target_ip.octets();
    [
        0, 1, 8, 0, 6, 4, 0, 2, sm0, sm1, sm2, sm3, sm4, sm5, si0, si1, si2, si3, tm0, tm1, tm2,
        tm3, tm4, tm5, ti0, ti1, ti2, ti3,
    ]
}

/// Check that `bytes` has length in `min..=max` and contains only printable ASCII (`0x20..=0x7e`)
#[must_use]
pub fn is_printable_ascii(bytes: &[u8], min: usize, max: usize) -> bool {
    (min..=max).contains(&bytes.len()) && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

/// Check whether an 802.1Q VLAN identifier is in the valid 1..=4094 range
#[must_use]
pub const fn valid_vlan(vlan: u16) -> bool {
    vlan >= 1 && vlan <= 4094
}

/// Derive a deterministic locally administered unicast MAC offset from `source`
#[must_use]
pub fn derive_virtual_mac(source: MacAddress, offset: u8) -> MacAddress {
    let mut octets = source.bytes();
    // Set the locally administered bit and clear the multicast bit
    octets[0] = (octets[0] | 0x02) & 0xfe;
    octets[5] = octets[5].wrapping_add(offset);
    if octets == [0; 6] {
        octets[5] = 1;
    }
    MacAddress::new(octets).unwrap_or(source)
}

/// Check whether an IPv6 address is usable as a global or ULA unicast address (excluding link-local and IPv4-mapped)
#[must_use]
pub const fn usable_non_link_local_ipv6(address: Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
        && address.to_ipv4().is_none()
}

/// Check whether a raw canary payload carries the expected version, identity, and non-zero sequence
#[must_use]
pub fn valid_canary_payload(
    payload: &[u8; l2_canary::WIRE_LEN],
    identity: l2_canary::CanaryIdentity,
) -> bool {
    structural_canary(payload).is_some_and(|canary| canary.identity() == identity)
}

/// Decode structurally checked canary fields without treating the HMAC as verified
pub fn structural_canary(payload: &[u8; l2_canary::WIRE_LEN]) -> Option<l2_canary::Canary> {
    if payload.first().copied() != Some(l2_canary::VERSION) {
        return None;
    }
    let run = payload
        .get(l2_canary::RUN_ID_OFFSET..l2_canary::SOURCE_AGENT_ID_OFFSET)?
        .try_into()
        .ok()?;
    let source = payload
        .get(l2_canary::SOURCE_AGENT_ID_OFFSET..l2_canary::DESTINATION_AGENT_ID_OFFSET)?
        .try_into()
        .ok()?;
    let destination = payload
        .get(l2_canary::DESTINATION_AGENT_ID_OFFSET..l2_canary::SEQUENCE_OFFSET)?
        .try_into()
        .ok()?;
    let sequence = payload
        .get(l2_canary::SEQUENCE_OFFSET..l2_canary::NONCE_OFFSET)?
        .try_into()
        .ok()
        .map(u64::from_be_bytes)?;
    let nonce = payload
        .get(l2_canary::NONCE_OFFSET..l2_canary::NONCE_OFFSET + l2_canary::NONCE_LEN)?
        .try_into()
        .ok()?;
    let identity = l2_canary::CanaryIdentity::new(
        l2_canary::RunId::from_recorded(run).ok()?,
        l2_canary::AgentId::new(source).ok()?,
        l2_canary::AgentId::new(destination).ok()?,
    )
    .ok()?;
    l2_canary::Canary::new(identity, sequence, nonce).ok()
}
