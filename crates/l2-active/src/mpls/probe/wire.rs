//! MPLS IPv4/UDP, TCP SYN, and ICMP Echo wire encoders

use std::{net::Ipv4Addr, num::NonZeroU16};

use l2_core::MacAddress;
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, IpAddress, IpProtocol, TcpPacket, TcpSeqNumber};

use crate::wire::{
    ETHERNET_HEADER_LEN, IPV4_HEADER_LEN, UDP_HEADER_LEN, fill_ipv4_header, fill_udp_header,
    write_ethernet_header,
};

use super::types::{
    ICMP_ECHO_HEADER_LEN, MPLS_ETHER_TYPE, MPLS_TTL, MplsProbeError, TCP_HEADER_LEN, TCP_WINDOW,
};

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps every MPLS, IPv4, UDP, and payload field explicit"
)]
pub(super) fn encode_udp(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    payload: &[u8; l2_canary::WIRE_LEN],
) -> Result<Vec<u8>, MplsProbeError> {
    let mut udp = [0_u8; UDP_HEADER_LEN + l2_canary::WIRE_LEN];
    udp.get_mut(UDP_HEADER_LEN..)
        .ok_or(MplsProbeError::Length)?
        .copy_from_slice(payload);
    fill_udp_header(
        &mut udp,
        IpAddress::Ipv4(source_ip),
        IpAddress::Ipv4(destination_ip),
        source_port.get(),
        destination_port.get(),
    )
    .ok_or(MplsProbeError::Length)?;
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Udp,
        &udp,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder keeps every MPLS, IPv4, and TCP wire field explicit"
)]
pub(super) fn encode_tcp_syn(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    sequence: u32,
) -> Result<Vec<u8>, MplsProbeError> {
    let mut tcp = [0_u8; TCP_HEADER_LEN];
    // Seed the fixed 20-byte header length before the checked view validates it
    tcp[12] = 0x50;
    let mut packet =
        TcpPacket::new_checked(tcp.as_mut_slice()).map_err(|_| MplsProbeError::Length)?;
    packet.set_src_port(source_port.get());
    packet.set_dst_port(destination_port.get());
    packet.set_seq_number(TcpSeqNumber(i32::from_be_bytes(sequence.to_be_bytes())));
    packet.set_syn(true);
    packet.set_window_len(TCP_WINDOW);
    packet.fill_checksum(
        &IpAddress::Ipv4(source_ip),
        &IpAddress::Ipv4(destination_ip),
    );
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Tcp,
        &tcp,
    )
}

pub(super) fn encode_icmp_echo(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    identifier: u16,
    sequence: u16,
) -> Result<Vec<u8>, MplsProbeError> {
    let mut icmp = [0_u8; ICMP_ECHO_HEADER_LEN];
    let mut packet =
        Icmpv4Packet::new_checked(icmp.as_mut_slice()).map_err(|_| MplsProbeError::Length)?;
    packet.set_msg_type(Icmpv4Message::EchoRequest);
    packet.set_msg_code(0);
    packet.set_echo_ident(identifier);
    packet.set_echo_seq_no(sequence);
    packet.fill_checksum();
    encode_ipv4_mpls(
        source_mac,
        destination_mac,
        labels,
        source_ip,
        destination_ip,
        IpProtocol::Icmp,
        &icmp,
    )
}

fn encode_ipv4_mpls(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    labels: &[u32],
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    protocol: IpProtocol,
    transport: &[u8],
) -> Result<Vec<u8>, MplsProbeError> {
    let mpls_len = labels.len() * 4;
    let ip_offset = ETHERNET_HEADER_LEN + mpls_len;
    let transport_offset = ip_offset + IPV4_HEADER_LEN;
    let total = transport_offset
        .checked_add(transport.len())
        .ok_or(MplsProbeError::Length)?;
    // Pad short Ethernet frames (e.g. ICMP Echo and 1-label TCP SYN) to the 60-byte minimum
    let mut frame = vec![0_u8; total.max(60)];
    write_ethernet_header(
        &mut frame,
        destination_mac.bytes(),
        source_mac.bytes(),
        MPLS_ETHER_TYPE,
    )
    .ok_or(MplsProbeError::Length)?;
    for (index, label) in labels.iter().copied().enumerate() {
        let bottom = index + 1 == labels.len();
        let entry = (label << 12) | (u32::from(bottom) << 8) | u32::from(MPLS_TTL);
        let offset = ETHERNET_HEADER_LEN + index * 4;
        frame
            .get_mut(offset..offset + 4)
            .ok_or(MplsProbeError::Length)?
            .copy_from_slice(&entry.to_be_bytes());
    }
    frame
        .get_mut(transport_offset..total)
        .ok_or(MplsProbeError::Length)?
        .copy_from_slice(transport);
    fill_ipv4_header(
        frame
            .get_mut(ip_offset..total)
            .ok_or(MplsProbeError::Length)?,
        source_ip,
        destination_ip,
        64,
        protocol,
    )
    .ok_or(MplsProbeError::Length)?;
    Ok(frame)
}
