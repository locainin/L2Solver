//! Canonical ones-complement and protocol checksum verification

use std::net::{Ipv4Addr, Ipv6Addr};

const UDP_PROTOCOL: u8 = 17;
const ICMPV6_NEXT_HEADER: u8 = 58;
const VRRP_PROTOCOL: u8 = 112;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV4_MAX_HEADER_LEN: usize = 60;
const UDP_HEADER_LEN: usize = 8;
const UDP_CHECKSUM_OFFSET: usize = 6;
const ICMPV6_MIN_LEN: usize = 4;
const CDP_HEADER_LEN: usize = 4;
const VRRP_HEADER_LEN: usize = 8;

/// Transport scope controlling how a `VRRPv3` checksum is verified per RFC 9568
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VrrpChecksumScope {
    /// IPv4 `VRRPv3` covers only the VRRP message without an IPv4 pseudo-header
    Ipv4,
    /// IPv6 `VRRPv3` includes the IPv6 pseudo-header with next header 112
    Ipv6 { src: Ipv6Addr, dst: Ipv6Addr },
}

/// Compute an RFC 1071 ones-complement checksum over a byte slice
#[must_use]
pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    !fold(sum_words(data))
}

/// Verify that a byte slice with an embedded RFC 1071 checksum sums to `0xffff`
#[must_use]
pub fn verify_ones_complement(data: &[u8]) -> bool {
    !data.is_empty() && fold(sum_words(data)) == 0xffff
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

/// Verify an `ICMPv6` checksum over a complete `ICMPv6` packet
#[must_use]
pub fn verify_icmpv6(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_packet: &[u8]) -> bool {
    if icmpv6_packet.len() < ICMPV6_MIN_LEN {
        return false;
    }
    ipv6_pseudo_sum(src, dst, ICMPV6_NEXT_HEADER, icmpv6_packet.len())
        .is_some_and(|pseudo| fold(pseudo + sum_words(icmpv6_packet)) == 0xffff)
}

/// Compute a Cisco CDP checksum using the CDP odd-byte sign-extension rule
#[must_use]
pub fn cdp_checksum(packet: &[u8]) -> u16 {
    !fold(sum_cdp_words(packet))
}

/// Verify a Cisco CDP packet checksum using the CDP odd-byte sign-extension rule
#[must_use]
pub fn verify_cdp_checksum(packet: &[u8]) -> bool {
    packet.len() >= CDP_HEADER_LEN && fold(sum_cdp_words(packet)) == 0xffff
}

/// Verify an RFC 3768 `VRRPv2` checksum over a complete VRRP message
#[must_use]
pub fn verify_vrrp_v2_checksum(message: &[u8]) -> bool {
    message.len() >= VRRP_HEADER_LEN && verify_ones_complement(message)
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

fn sum_even_words(pairs: &[[u8; 2]]) -> u32 {
    let mut sum = 0_u32;
    // Fold every 32,768 words so intermediate u32 sums stay below u32::MAX for any slice length
    for chunk in pairs.chunks(WORD_FOLD_CHUNK) {
        for pair in chunk {
            sum += u32::from(u16::from_be_bytes(*pair));
        }
        sum = fold_u32(sum);
    }
    sum
}

fn sum_words(data: &[u8]) -> u32 {
    let (pairs, remainder) = data.as_chunks::<2>();
    let mut sum = sum_even_words(pairs);
    if let [last] = remainder {
        sum = fold_u32(sum + (u32::from(*last) << 8));
    }
    sum
}

fn sum_cdp_words(data: &[u8]) -> u32 {
    let (pairs, remainder) = data.as_chunks::<2>();
    let mut sum = sum_even_words(pairs);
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
