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
// Fold after 32,768 32-byte blocks (1 MiB) so four u64 lanes stay below 2^50 for any slice length
const MAX_ACCUMULATE_BLOCKS: usize = 32_768;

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
    let [s0, s1, s2, s3] = src.octets();
    let [d0, d1, d2, d3] = dst.octets();
    let sum = u32::from(u16::from_be_bytes([s0, s1]))
        + u32::from(u16::from_be_bytes([s2, s3]))
        + u32::from(u16::from_be_bytes([d0, d1]))
        + u32::from(u16::from_be_bytes([d2, d3]))
        + u32::from(protocol)
        + u32::from(length);
    Some(fold_u32(sum))
}

fn ipv6_pseudo_sum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) -> Option<u32> {
    let length = u32::try_from(payload_len).ok()?;
    let mut sum = u32::from(next_header) + (length >> 16) + (length & 0xffff);
    for segment in src.segments() {
        sum += u32::from(segment);
    }
    for segment in dst.segments() {
        sum += u32::from(segment);
    }
    Some(fold_u32(sum))
}

fn sum_even_bytes(data: &[u8]) -> u32 {
    // RFC 1071 §2(B): one's-complement addition is endianness-invariant; sum native u32 lanes
    // into four independent u64 accumulators in bounded 1 MiB chunks so arbitrary slice lengths
    // cannot overflow u64, then swap once after folding down to 16 bits
    let (wide, tail) = data.as_chunks::<32>();
    let mut sum = 0_u64;
    for chunk in wide.chunks(MAX_ACCUMULATE_BLOCKS) {
        let (mut s0, mut s1, mut s2, mut s3) = (0_u64, 0_u64, 0_u64, 0_u64);
        for block in chunk {
            let [
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
                a7,
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                c0,
                c1,
                c2,
                c3,
                c4,
                c5,
                c6,
                c7,
                d0,
                d1,
                d2,
                d3,
                d4,
                d5,
                d6,
                d7,
            ] = *block;
            s0 += u64::from(u32::from_ne_bytes([a0, a1, a2, a3]))
                + u64::from(u32::from_ne_bytes([a4, a5, a6, a7]));
            s1 += u64::from(u32::from_ne_bytes([b0, b1, b2, b3]))
                + u64::from(u32::from_ne_bytes([b4, b5, b6, b7]));
            s2 += u64::from(u32::from_ne_bytes([c0, c1, c2, c3]))
                + u64::from(u32::from_ne_bytes([c4, c5, c6, c7]));
            s3 += u64::from(u32::from_ne_bytes([d0, d1, d2, d3]))
                + u64::from(u32::from_ne_bytes([d4, d5, d6, d7]));
        }
        sum = fold_u64(sum + (s0 + s1) + (s2 + s3));
    }
    let (words, rest) = tail.as_chunks::<4>();
    for word in words {
        sum += u64::from(u32::from_ne_bytes(*word));
    }
    let (pairs, _) = rest.as_chunks::<2>();
    for pair in pairs {
        sum += u64::from(u16::from_ne_bytes(*pair));
    }
    let [.., high, low] = fold_u64(sum).to_be_bytes();
    let native = u16::from_be_bytes([high, low]);
    u32::from(u16::from_be_bytes(native.to_ne_bytes()))
}

const fn fold_u64(mut sum: u64) -> u64 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

fn sum_words(data: &[u8]) -> u32 {
    let mut sum = sum_even_bytes(data);
    if data.len() & 1 != 0
        && let Some(&last) = data.last()
    {
        sum = fold_u32(sum + (u32::from(last) << 8));
    }
    sum
}

fn sum_cdp_words(data: &[u8]) -> u32 {
    let mut sum = sum_even_bytes(data);
    if data.len() & 1 != 0
        && let Some(&last) = data.last()
    {
        // The CDP odd-byte rule sign-extends the final octet before reduction
        let tail = if last >= 0x80 {
            0xff00 | u32::from(last - 1)
        } else {
            u32::from(last)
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
