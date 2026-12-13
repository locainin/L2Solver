//! Canonical ones-complement and protocol checksum calculation and verification

use std::net::{Ipv4Addr, Ipv6Addr};

const UDP_PROTOCOL: u8 = 17;
const ICMPV6_NEXT_HEADER: u8 = 58;
const VRRP_PROTOCOL: u8 = 112;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV4_MAX_HEADER_LEN: usize = 60;
const IPV4_CHECKSUM_OFFSET: usize = 10;
const UDP_HEADER_LEN: usize = 8;
const UDP_CHECKSUM_OFFSET: usize = 6;
const ICMPV6_MIN_LEN: usize = 4;
const ICMPV6_CHECKSUM_OFFSET: usize = 2;
const CDP_HEADER_LEN: usize = 4;
const CDP_CHECKSUM_OFFSET: usize = 2;
const VRRP_HEADER_LEN: usize = 8;
const VRRP_CHECKSUM_OFFSET: usize = 6;

/// Transport scope controlling how a `VRRPv3` checksum is calculated per RFC 9568
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VrrpChecksumScope {
    /// IPv4 `VRRPv3` hashes only the VRRP message without an IPv4 pseudo-header
    Ipv4,
    /// IPv6 `VRRPv3` includes the IPv6 pseudo-header with next header 112
    Ipv6 { src: Ipv6Addr, dst: Ipv6Addr },
}

/// Compute the RFC 1071 ones-complement checksum over arbitrary bytes
#[must_use]
pub fn ones_complement(data: &[u8]) -> u16 {
    !fold(sum_words(data))
}

/// Verify that a byte slice with an embedded RFC 1071 checksum sums to `0xffff`
#[must_use]
pub fn verify_ones_complement(data: &[u8]) -> bool {
    !data.is_empty() && fold(sum_words(data)) == 0xffff
}

/// Compute the IPv4 header checksum, ignoring any existing value in bytes `10..12`
///
/// Returns `None` when the slice is not a valid 4-byte-aligned IPv4 header length (`20..=60`)
#[must_use]
pub fn ipv4_header(header: &[u8]) -> Option<u16> {
    if !valid_ipv4_header_len(header.len()) {
        return None;
    }
    Some(!fold(sum_words_skipping(header, IPV4_CHECKSUM_OFFSET)?))
}

/// Verify the IPv4 header checksum over a complete IPv4 header slice
#[must_use]
pub fn verify_ipv4_header(header: &[u8]) -> bool {
    valid_ipv4_header_len(header.len()) && verify_ones_complement(header)
}

/// Compute an RFC 1071 checksum over an IPv4 pseudo-header and transport payload
///
/// Returns `None` when `payload.len()` does not fit in the 16-bit IPv4 pseudo-header length
#[must_use]
pub fn ipv4_pseudo_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload: &[u8],
) -> Option<u16> {
    let pseudo = ipv4_pseudo_sum(src, dst, protocol, payload.len())?;
    Some(!fold(pseudo + sum_words(payload)))
}

/// Compute an RFC 1071 checksum over an IPv6 pseudo-header and upper-layer payload
///
/// Returns `None` when `payload.len()` does not fit in the 32-bit IPv6 pseudo-header length
#[must_use]
pub fn ipv6_pseudo_checksum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> Option<u16> {
    let pseudo = ipv6_pseudo_sum(src, dst, next_header, payload.len())?;
    Some(!fold(pseudo + sum_words(payload)))
}

/// Compute the RFC 768 UDP/IPv4 checksum, ignoring bytes `6..8` and mapping `0x0000` to `0xffff`
///
/// Returns `None` when `udp_packet` is shorter than an 8-byte UDP header or exceeds `u16::MAX`
#[must_use]
pub fn udp_ipv4(src: Ipv4Addr, dst: Ipv4Addr, udp_packet: &[u8]) -> Option<u16> {
    if udp_packet.len() < UDP_HEADER_LEN {
        return None;
    }
    let pseudo = ipv4_pseudo_sum(src, dst, UDP_PROTOCOL, udp_packet.len())?;
    let body = sum_words_skipping(udp_packet, UDP_CHECKSUM_OFFSET)?;
    let checksum = !fold(pseudo + body);
    // RFC 768 transmits an all-zero UDP checksum result as 0xffff
    Some(if checksum == 0 { 0xffff } else { checksum })
}

/// Verify a present (non-zero) UDP/IPv4 checksum
#[must_use]
pub fn verify_udp_ipv4(src: Ipv4Addr, dst: Ipv4Addr, udp_packet: &[u8]) -> bool {
    let Some(checksum_field) = udp_packet.get(UDP_CHECKSUM_OFFSET..UDP_HEADER_LEN) else {
        return false;
    };
    if checksum_field == [0, 0] {
        return false;
    }
    ipv4_pseudo_sum(src, dst, UDP_PROTOCOL, udp_packet.len())
        .is_some_and(|pseudo| fold(pseudo + sum_words(udp_packet)) == 0xffff)
}

/// Compute the RFC 4443 `ICMPv6` checksum over an `ICMPv6` packet, ignoring bytes `2..4`
///
/// Returns `None` when `icmpv6_packet` is shorter than 4 bytes or exceeds `u32::MAX`
#[must_use]
pub fn icmpv6(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_packet: &[u8]) -> Option<u16> {
    if icmpv6_packet.len() < ICMPV6_MIN_LEN {
        return None;
    }
    let pseudo = ipv6_pseudo_sum(src, dst, ICMPV6_NEXT_HEADER, icmpv6_packet.len())?;
    let body = sum_words_skipping(icmpv6_packet, ICMPV6_CHECKSUM_OFFSET)?;
    Some(!fold(pseudo + body))
}

/// Verify an `ICMPv6` checksum over a complete `ICMPv6` packet
#[must_use]
pub fn verify_icmpv6(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_packet: &[u8]) -> bool {
    if icmpv6_packet.len() < ICMPV6_MIN_LEN {
        return false;
    }
    ipv6_pseudo_sum(src, dst, ICMPV6_NEXT_HEADER, icmpv6_packet.len())
        .is_some_and(|pseudo| fold(pseudo + sum_words(icmpv6_packet)) == 0xffff)
}

/// Compute the Cisco CDP checksum, ignoring bytes `2..4` and applying the odd-byte rule
///
/// Returns `None` when `packet` is shorter than the 4-byte CDP header
#[must_use]
pub fn cdp_checksum(packet: &[u8]) -> Option<u16> {
    if packet.len() < CDP_HEADER_LEN {
        return None;
    }
    let prefix = packet.get(..CDP_CHECKSUM_OFFSET)?;
    let suffix = packet.get(CDP_HEADER_LEN..)?;
    // Prefix is always 2 bytes, so suffix preserves the exact odd-byte parity of packet
    Some(!fold(add_folded(sum_words(prefix), sum_cdp_words(suffix))))
}

/// Verify a Cisco CDP packet checksum using the CDP odd-byte sign-extension rule
#[must_use]
pub fn verify_cdp_checksum(packet: &[u8]) -> bool {
    packet.len() >= CDP_HEADER_LEN && fold(sum_cdp_words(packet)) == 0xffff
}

/// Compute the RFC 3768 `VRRPv2` checksum over a VRRP message, ignoring bytes `6..8`
///
/// Returns `None` when `message` is shorter than the 8-byte VRRP header
#[must_use]
pub fn vrrp_v2_checksum(message: &[u8]) -> Option<u16> {
    if message.len() < VRRP_HEADER_LEN {
        return None;
    }
    Some(!fold(sum_words_skipping(message, VRRP_CHECKSUM_OFFSET)?))
}

/// Verify an RFC 3768 `VRRPv2` checksum over a complete VRRP message
#[must_use]
pub fn verify_vrrp_v2_checksum(message: &[u8]) -> bool {
    message.len() >= VRRP_HEADER_LEN && verify_ones_complement(message)
}

/// Compute the RFC 9568 `VRRPv3` checksum over a VRRP message, ignoring bytes `6..8`
///
/// Returns `None` when `message` is shorter than 8 bytes or exceeds the IPv6 length field
#[must_use]
pub fn vrrp_v3_checksum(message: &[u8], scope: VrrpChecksumScope) -> Option<u16> {
    if message.len() < VRRP_HEADER_LEN {
        return None;
    }
    let body = sum_words_skipping(message, VRRP_CHECKSUM_OFFSET)?;
    match scope {
        VrrpChecksumScope::Ipv4 => Some(!fold(body)),
        VrrpChecksumScope::Ipv6 { src, dst } => {
            let pseudo = ipv6_pseudo_sum(src, dst, VRRP_PROTOCOL, message.len())?;
            Some(!fold(pseudo + body))
        }
    }
}

/// Verify an RFC 9568 `VRRPv3` checksum over a complete VRRP message
#[must_use]
pub fn verify_vrrp_v3_checksum(message: &[u8], scope: VrrpChecksumScope) -> bool {
    if message.len() < VRRP_HEADER_LEN {
        return false;
    }
    match scope {
        VrrpChecksumScope::Ipv4 => verify_ones_complement(message),
        VrrpChecksumScope::Ipv6 { src, dst } => {
            ipv6_pseudo_sum(src, dst, VRRP_PROTOCOL, message.len())
                .is_some_and(|pseudo| fold(pseudo + sum_words(message)) == 0xffff)
        }
    }
}

const fn valid_ipv4_header_len(len: usize) -> bool {
    len >= IPV4_MIN_HEADER_LEN && len <= IPV4_MAX_HEADER_LEN && len.is_multiple_of(4)
}

fn ipv4_pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload_len: usize) -> Option<u32> {
    let length = u16::try_from(payload_len).ok()?;
    let mut pseudo = [0_u8; 12];
    pseudo.get_mut(..4)?.copy_from_slice(&src.octets());
    pseudo.get_mut(4..8)?.copy_from_slice(&dst.octets());
    pseudo.get_mut(8..10)?.copy_from_slice(&[0, protocol]);
    pseudo
        .get_mut(10..12)?
        .copy_from_slice(&length.to_be_bytes());
    Some(sum_words(&pseudo))
}

fn ipv6_pseudo_sum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) -> Option<u32> {
    let length = u32::try_from(payload_len).ok()?;
    let mut pseudo = [0_u8; 40];
    pseudo.get_mut(..16)?.copy_from_slice(&src.octets());
    pseudo.get_mut(16..32)?.copy_from_slice(&dst.octets());
    pseudo
        .get_mut(32..36)?
        .copy_from_slice(&length.to_be_bytes());
    pseudo
        .get_mut(36..40)?
        .copy_from_slice(&[0, 0, 0, next_header]);
    Some(sum_words(&pseudo))
}

const WORD_FOLD_CHUNK: usize = 32_768;

fn sum_words(data: &[u8]) -> u32 {
    let (pairs, remainder) = data.as_chunks::<2>();
    let mut sum = 0_u32;
    // Fold every 32,768 words so intermediate u32 sums stay below u32::MAX for any slice length
    for chunk in pairs.chunks(WORD_FOLD_CHUNK) {
        for pair in chunk {
            sum += u32::from(u16::from_be_bytes(*pair));
        }
        sum = fold_u32(sum);
    }
    if let [last] = remainder {
        sum = fold_u32(sum + (u32::from(*last) << 8));
    }
    sum
}

fn sum_words_skipping(data: &[u8], skip_offset: usize) -> Option<u32> {
    // Callers always pass an even checksum offset, preserving 16-bit word alignment
    let before = data.get(..skip_offset)?;
    let after = data.get(skip_offset + 2..)?;
    Some(add_folded(sum_words(before), sum_words(after)))
}

fn sum_cdp_words(data: &[u8]) -> u32 {
    let (pairs, remainder) = data.as_chunks::<2>();
    let mut sum = 0_u32;
    for chunk in pairs.chunks(WORD_FOLD_CHUNK) {
        for pair in chunk {
            sum += u32::from(u16::from_be_bytes(*pair));
        }
        sum = fold_u32(sum);
    }
    if let [last] = remainder {
        // The CDP odd-byte rule sign-extends the final octet before reduction
        let tail = if *last >= 0x80 {
            0xff00 | u32::from(*last - 1)
        } else {
            u32::from(*last)
        };
        sum = fold_u32(sum + tail);
    }
    sum
}

const fn add_folded(lhs: u32, rhs: u32) -> u32 {
    fold_u32(lhs + rhs)
}

const fn fold_u32(mut sum: u32) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

const fn fold(sum: u32) -> u16 {
    let [_, _, high, low] = fold_u32(sum).to_be_bytes();
    u16::from_be_bytes([high, low])
}
