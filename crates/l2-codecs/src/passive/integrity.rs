//! Verify saved IP payloads only when the full checksum scope is available

use super::{NetworkAddress, ip_header_from_payload, transport};
use crate::checksum::{self, VrrpChecksumScope};

/// Return a structural checksum annotation for a complete IP packet
///
/// Missing UDP/IPv4 checksums, fragments, ambiguous layouts and short captures
/// return no verdict. Offload can produce mismatches in legitimate captures
#[must_use]
pub fn payload_checksum(protocol: u16, packet: &[u8]) -> Option<bool> {
    use NetworkAddress::{Ipv4, Ipv6};
    let header = ip_header_from_payload(protocol, packet)?;
    // Options and extension chains can replace the pseudo-header endpoints
    // Avoid false failures until the full routing scope is available
    let base_len = match header.source {
        Ipv4(_) => 20,
        Ipv6(_) => 40,
    };
    if header.fragmented || header.header_len != base_len {
        return None;
    }
    let bytes = packet.get(..header.total_len)?;
    let body = bytes.get(header.header_len..)?;
    let next = header.protocol;
    if matches!(next, 6 | 17)
        && !transport::parse(next, bytes, header.header_len)?
            .trailing_bytes
            .is_empty()
    {
        return None;
    }
    match (next, header.source, header.destination) {
        (17, Ipv4(src), Ipv4(dst)) if body.get(6..8)? != [0, 0] => {
            Some(checksum::verify_udp_ipv4(src.into(), dst.into(), body))
        }
        (6, Ipv4(src), Ipv4(dst)) => {
            Some(checksum::ipv4_pseudo_checksum(src.into(), dst.into(), next, body)? == 0)
        }
        (17, Ipv6(_), Ipv6(_)) if body.get(6..8)? == [0, 0] => Some(false),
        (6 | 17, Ipv6(src), Ipv6(dst)) => {
            Some(checksum::ipv6_pseudo_checksum(src.into(), dst.into(), next, body)? == 0)
        }
        (58, Ipv6(src), Ipv6(dst)) if body.len() >= 4 => {
            Some(checksum::verify_icmpv6(src.into(), dst.into(), body))
        }
        (112, Ipv4(_), Ipv4(_)) => {
            let version = crate::decode_vrrp(body, crate::IpFamily::V4).ok()?.version;
            Some(if version == 2 {
                checksum::verify_vrrp_v2_checksum(body)
            } else {
                checksum::verify_vrrp_v3_checksum(body, VrrpChecksumScope::Ipv4)
            })
        }
        (112, Ipv6(src), Ipv6(dst)) => {
            crate::decode_vrrp(body, crate::IpFamily::V6).ok()?;
            Some(checksum::verify_vrrp_v3_checksum(
                body,
                VrrpChecksumScope::Ipv6 {
                    src: src.into(),
                    dst: dst.into(),
                },
            ))
        }
        _ => None,
    }
}
