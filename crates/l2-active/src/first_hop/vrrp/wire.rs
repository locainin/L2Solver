//! Bound a VRRPv3/IPv4 candidate and validate its advertised message

use std::num::NonZeroU8;

use l2_codecs::checksum::{VrrpChecksumScope, verify_vrrp_v3_checksum};
use l2_codecs::{FirstHopError, IpFamily, VRRP_HEADER_LEN, decode_vrrp};
use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::wire::Ipv4Packet;

use crate::validate_ipv4_target;

use super::{VrrpAdvertisement, VrrpEvidence, VrrpMalformed};

const DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x12];
const DESTINATION_IP: [u8; 4] = [224, 0, 0, 18];
const ETHERNET_HEADER: usize = 14;

pub(super) fn classify(bytes: &[u8], selected: Option<NonZeroU8>) -> Option<VrrpEvidence> {
    let frame = l2_core::decode(bytes).ok()?;
    // Restrict the scope before interpreting attacker-controlled protocol bytes
    if frame.field != FrameField::EtherType(0x0800)
        || !frame.vlan_tags.is_empty()
        || frame.destination != DESTINATION_MAC
        || frame.payload.get(9) != Some(&112)
        || frame.payload.get(16..20) != Some(&DESTINATION_IP)
    {
        return None;
    }
    // Parse IPv4 header bounds once for both VRID filtering and full decode
    let first = frame.payload.first().copied();
    let header_len = first.map_or(0, |byte| usize::from(byte & 0x0f) * 4);
    let total_len = frame
        .payload
        .get(2..4)
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map_or(0, |bytes| usize::from(u16::from_be_bytes(bytes)));
    if let Some(vrid) = selected {
        // The selected identifier must belong to the declared IP packet, not padding
        if header_len < 20
            || total_len < header_len + 2
            || frame.payload.get(header_len + 1) != Some(&vrid.get())
        {
            return None;
        }
    }
    Some(match decode(&frame, first, header_len, total_len) {
        Ok(evidence) => evidence,
        Err(reason) => VrrpEvidence::Malformed(reason),
    })
}

fn decode(
    frame: &EthernetFrame<'_>,
    first: Option<u8>,
    header_len: usize,
    total_len: usize,
) -> Result<VrrpEvidence, VrrpMalformed> {
    let source_mac = MacAddress::new(frame.source).map_err(|_| VrrpMalformed::SourceMac)?;
    let ip = ipv4(frame.payload, first, header_len, total_len)?;
    advertisement(&ip, header_len, source_mac)
}

fn ipv4(
    payload: &[u8],
    first: Option<u8>,
    header_len: usize,
    total_len: usize,
) -> Result<Ipv4Packet<&[u8]>, VrrpMalformed> {
    let version = first.ok_or(VrrpMalformed::Ipv4Header)? >> 4;
    if version != 4 || header_len < 20 || total_len < header_len || payload.len() < header_len {
        return Err(VrrpMalformed::Ipv4Header);
    }
    let frag_bits = payload
        .get(6..8)
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map(u16::from_be_bytes)
        .ok_or(VrrpMalformed::Ipv4Header)?;
    if frag_bits & 0x8000 != 0 {
        return Err(VrrpMalformed::Ipv4Header);
    }
    if frag_bits & 0x3fff != 0 {
        return Err(VrrpMalformed::Fragmented);
    }
    // Exclude Ethernet padding before passing the packet to the IPv4 decoder
    let packet = payload.get(..total_len).ok_or(VrrpMalformed::Truncated)?;
    let ip = Ipv4Packet::new_checked(packet).map_err(|_| VrrpMalformed::Ipv4Header)?;
    if !ip.verify_checksum() {
        return Err(VrrpMalformed::Ipv4Checksum);
    }
    if ip.hop_limit() != 255 {
        return Err(VrrpMalformed::Ttl);
    }
    validate_ipv4_target(ip.src_addr()).map_err(|_| VrrpMalformed::SourceIp)?;
    Ok(ip)
}

fn advertisement(
    ip: &Ipv4Packet<&[u8]>,
    header_len: usize,
    source_mac: MacAddress,
) -> Result<VrrpEvidence, VrrpMalformed> {
    let body = ip.payload();
    let version = body.first().copied().ok_or(VrrpMalformed::Truncated)? >> 4;
    // Other versions can carry data with different interpretation and sensitivity
    if version != 3 {
        return Ok(VrrpEvidence::UnsupportedVersion(version));
    }
    let decoded = decode_vrrp(body, IpFamily::V4).map_err(|err| match err {
        FirstHopError::Truncated => VrrpMalformed::Truncated,
        FirstHopError::Malformed | FirstHopError::Unsupported => VrrpMalformed::Header,
    })?;
    let vrid = NonZeroU8::new(decoded.virtual_router_id).ok_or(VrrpMalformed::Header)?;
    let &[_, _, _, _, byte4, byte5, _, _] = body
        .first_chunk::<VRRP_HEADER_LEN>()
        .ok_or(VrrpMalformed::Truncated)?;
    let max_adver_int = u16::from_be_bytes([byte4, byte5]) & 0x0fff;
    let count = usize::from(decoded.address_count);
    let message_len = VRRP_HEADER_LEN + count * 4;
    let message = body.get(..message_len).ok_or(VrrpMalformed::Truncated)?;
    // RFC 9568 checks the VRRP message alone, without an IPv4 pseudo-header
    if !verify_vrrp_v3_checksum(message, VrrpChecksumScope::Ipv4) {
        return Err(VrrpMalformed::Checksum);
    }
    // The candidate scope excludes VLAN tags, so the Ethernet header is fixed
    let addresses_start = ETHERNET_HEADER + header_len + VRRP_HEADER_LEN;
    let addresses_end = addresses_start + count * 4;
    Ok(VrrpEvidence::Advertisement(VrrpAdvertisement {
        source_ip: ip.src_addr(),
        source_mac,
        vrid,
        priority: decoded.priority,
        interval_centiseconds: max_adver_int,
        addresses: addresses_start..addresses_end,
        trailing_ip_bytes: body.len() - message_len,
    }))
}
