//! Recognize and check the RFC 2281 fixed-header profile

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

use crate::validate_ipv4_target;

use super::{HsrpAdvertisement, HsrpEvidence, HsrpMalformed, HsrpOpcode, HsrpState};

const DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 2];
const DESTINATION_IP: [u8; 4] = [224, 0, 0, 2];
const HSRP_PORT: u16 = 1985;
const UDP_HEADER_LEN: usize = 8;

pub(super) fn classify(bytes: &[u8], selected: Option<u8>) -> Option<HsrpEvidence> {
    let frame = l2_core::decode(bytes).ok()?;
    let raw_ip = frame.payload;
    if frame.field != FrameField::EtherType(0x0800)
        || !frame.vlan_tags.is_empty()
        || frame.destination != DESTINATION_MAC
        || raw_ip.get(9) != Some(&17)
        || raw_ip.get(16..20) != Some(&DESTINATION_IP)
    {
        return None;
    }
    // Parse IPv4 length/fragment metadata once for both candidate scoping and full decode
    let first = *raw_ip.first()?;
    let header_len = usize::from(first & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes(raw_ip.get(2..4)?.try_into().ok()?));
    if header_len < 20 || total_len < header_len + 4 {
        return None;
    }
    let raw_udp = raw_ip.get(header_len..total_len.min(raw_ip.len()))?;
    let port = HSRP_PORT.to_be_bytes();
    if raw_udp.get(..2) != Some(port.as_slice()) || raw_udp.get(2..4) != Some(port.as_slice()) {
        return None;
    }
    let frag_bits = raw_ip
        .get(6..8)
        .and_then(|flags| <[u8; 2]>::try_from(flags).ok())
        .map(u16::from_be_bytes);
    let fragmented = frag_bits.is_none_or(|flags| flags & 0x3fff != 0);
    let reserved_flag = frag_bits.is_none_or(|flags| flags & 0x8000 != 0);
    if let Some(group) = selected {
        if fragmented {
            return None;
        }
        let udp_len = usize::from(u16::from_be_bytes(raw_udp.get(4..6)?.try_into().ok()?));
        if udp_len < UDP_HEADER_LEN + 7
            || raw_udp.get(UDP_HEADER_LEN) != Some(&0)
            || raw_udp.get(UDP_HEADER_LEN + 6) != Some(&group)
        {
            return None;
        }
    }
    Some(
        match decode(&frame, first >> 4, total_len, fragmented || reserved_flag) {
            Ok(evidence) => evidence,
            Err(reason) => HsrpEvidence::Malformed(reason),
        },
    )
}

fn decode(
    frame: &EthernetFrame<'_>,
    ip_version: u8,
    total_len: usize,
    fragmented: bool,
) -> Result<HsrpEvidence, HsrpMalformed> {
    let source_mac = MacAddress::new(frame.source).map_err(|_| HsrpMalformed::SourceMac)?;
    if ip_version != 4 || fragmented {
        return Err(HsrpMalformed::Ipv4);
    }
    // Ignore captured link padding beyond the declared IPv4 datagram
    let packet = frame.payload.get(..total_len).ok_or(HsrpMalformed::Ipv4)?;
    let ip = Ipv4Packet::new_checked(packet).map_err(|_| HsrpMalformed::Ipv4)?;
    if ip.hop_limit() != 1 || !ip.verify_checksum() || validate_ipv4_target(ip.src_addr()).is_err()
    {
        return Err(HsrpMalformed::Ipv4);
    }
    let payload = ip.payload();
    let udp = UdpPacket::new_checked(payload).map_err(|_| HsrpMalformed::Udp)?;
    if usize::from(udp.len()) != payload.len()
        || !udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        )
    {
        return Err(HsrpMalformed::Udp);
    }
    message(&ip, &udp, source_mac)
}

fn message(
    ip: &Ipv4Packet<&[u8]>,
    udp: &UdpPacket<&[u8]>,
    source_mac: MacAddress,
) -> Result<HsrpEvidence, HsrpMalformed> {
    // A zero UDP checksum is allowed by IPv4 but is never treated as authentication
    let body = udp.payload();
    let version = body.first().copied().ok_or(HsrpMalformed::Protocol)?;
    if version != 0 {
        return Ok(HsrpEvidence::UnsupportedVersion(version));
    }
    let decoded = l2_codecs::decode_hsrp_v1_frame(body).map_err(|_| HsrpMalformed::Protocol)?;
    let opcode = match decoded.opcode {
        0 => HsrpOpcode::Hello,
        1 => HsrpOpcode::Coup,
        2 => HsrpOpcode::Resign,
        _ => return Err(HsrpMalformed::Protocol),
    };
    let state = match decoded.state {
        0 => HsrpState::Initial,
        1 => HsrpState::Learn,
        2 => HsrpState::Listen,
        4 => HsrpState::Speak,
        8 => HsrpState::Standby,
        16 => HsrpState::Active,
        _ => return Err(HsrpMalformed::Protocol),
    };
    if opcode == HsrpOpcode::Hello && decoded.hold_time <= decoded.hello_time {
        return Err(HsrpMalformed::Protocol);
    }
    Ok(HsrpEvidence::Advertisement(HsrpAdvertisement {
        source_mac,
        source_ip: ip.src_addr(),
        virtual_ip: decoded.virtual_ip,
        opcode,
        state,
        group: decoded.group,
        priority: decoded.priority,
        hello_seconds: decoded.hello_time,
        hold_seconds: decoded.hold_time,
        udp_checksum_present: udp.checksum() != 0,
    }))
}
