use super::{
    Fingerprint, MAX_IPV6_EXTENSION_HEADERS, Protocol,
    bytes::{read_u8, read_u16, take},
    first_hop, igmp, ip, udp,
};

const IPV6_HEADER_LEN: usize = 40;
const NEXT_HEADER_HOP_BY_HOP: u8 = 0;
const NEXT_HEADER_ROUTING: u8 = 43;
const NEXT_HEADER_FRAGMENT: u8 = 44;
const NEXT_HEADER_AH: u8 = 51;
const NEXT_HEADER_DESTINATION: u8 = 60;
const NEXT_HEADER_UDP: u8 = 17;
const NEXT_HEADER_ICMPV6: u8 = 58;
const NEXT_HEADER_VRRP: u8 = 112;

/// Outcome of walking bounded IPv6 extension headers
#[derive(Clone, Copy)]
pub struct ExtensionWalk {
    pub protocol: u8,
    pub offset: usize,
    pub fragmented: bool,
    pub fragment_header_offset: Option<usize>,
}

pub const fn is_extension_header(kind: u8) -> bool {
    matches!(
        kind,
        NEXT_HEADER_HOP_BY_HOP
            | NEXT_HEADER_ROUTING
            | NEXT_HEADER_FRAGMENT
            | NEXT_HEADER_AH
            | NEXT_HEADER_DESTINATION
    )
}

/// Walk supported IPv6 extension headers, skipping atomic Fragment Headers
///
/// Stops at the first non-extension header or the first real fragment header
pub fn walk_extensions(
    packet: &[u8],
    start_protocol: u8,
    start_offset: usize,
    limit: usize,
) -> Option<ExtensionWalk> {
    let mut protocol = start_protocol;
    let mut offset = start_offset;
    let mut count = 0;
    while is_extension_header(protocol) {
        if count == MAX_IPV6_EXTENSION_HEADERS {
            return None;
        }
        let (following, length, fragmented) = extension_span(packet, protocol, offset, limit)?;
        let header_offset = offset;
        protocol = following;
        offset = offset.checked_add(length)?;
        count += 1;
        // A fragment body may start halfway through another header
        if fragmented {
            return Some(ExtensionWalk {
                protocol,
                offset,
                fragmented: true,
                fragment_header_offset: Some(header_offset),
            });
        }
    }
    Some(ExtensionWalk {
        protocol,
        offset,
        fragmented: false,
        fragment_header_offset: None,
    })
}

/// Fingerprint IPv6 control protocols after a bounded extension-header walk
pub fn fingerprint(packet: &[u8]) -> Option<Fingerprint> {
    let header = ip::ipv6_header(packet)?;
    let declared_end = header.total_len;
    let available_end = packet.len().min(declared_end);
    let mut next_header = header.protocol;
    let mut offset = IPV6_HEADER_LEN;
    let mut extension_count = 0;
    let mut fragmented = false;
    let capture_truncated = declared_end > packet.len();

    // Walk only the declared payload and stop at the configured header ceiling
    loop {
        match next_header {
            NEXT_HEADER_ICMPV6 => {
                return icmpv6_fingerprint(
                    packet,
                    offset,
                    available_end,
                    capture_truncated,
                    fragmented,
                );
            }
            NEXT_HEADER_UDP => {
                return udp_fingerprint(
                    packet,
                    offset,
                    available_end,
                    declared_end,
                    capture_truncated,
                    fragmented,
                );
            }
            NEXT_HEADER_VRRP => {
                // VRRP address width follows the enclosing IPv6 family
                if fragmented {
                    return None;
                }
                let body_len = available_end.checked_sub(offset)?;
                return Some(first_hop::vrrp(
                    take(packet, offset, body_len)?,
                    super::IpFamily::V6,
                    capture_truncated,
                ));
            }
            kind if is_extension_header(kind) => {
                if extension_count >= MAX_IPV6_EXTENSION_HEADERS {
                    return None;
                }
                let (following, length, is_fragmented) =
                    extension_span(packet, kind, offset, available_end)?;
                // Later fragments begin inside the payload, not at a protocol header
                if kind == NEXT_HEADER_FRAGMENT
                    && read_u16(packet, offset.checked_add(2)?)? & 0xfff8 != 0
                {
                    return None;
                }
                next_header = following;
                fragmented |= is_fragmented;
                offset = offset.checked_add(length)?;
                extension_count += 1;
            }
            // Encrypted ESP and all other unknown headers have no safe passive fingerprint
            _ => return None,
        }
    }
}

pub fn extension_span(
    packet: &[u8],
    kind: u8,
    offset: usize,
    limit: usize,
) -> Option<(u8, usize, bool)> {
    let following = read_u8(packet, offset)?;
    let length_field = read_u8(packet, offset.checked_add(1)?)?;
    let length = match kind {
        NEXT_HEADER_FRAGMENT => 8,
        NEXT_HEADER_AH => {
            if length_field == 0 {
                return None;
            }
            usize::from(length_field).checked_add(2)?.checked_mul(4)?
        }
        _ => usize::from(length_field).checked_add(1)?.checked_mul(8)?,
    };
    // Bound the extension against the declared IPv6 payload before reading its flags
    let _ = packet.get(offset..limit)?.get(..length)?;
    if kind == NEXT_HEADER_FRAGMENT {
        let flags_and_offset = read_u16(packet, offset.checked_add(2)?)?;
        // RFC 8200 ignores reserved fields on reception; only offset and M require reassembly
        let has_fragmentation = flags_and_offset & 0xfff9 != 0;
        return Some((following, length, has_fragmentation));
    }
    Some((following, length, false))
}

fn icmpv6_fingerprint(
    packet: &[u8],
    offset: usize,
    limit: usize,
    capture_truncated: bool,
    fragmented: bool,
) -> Option<Fingerprint> {
    // Classify the message before applying type-specific minimum sizes
    let payload = take(packet, offset, limit.checked_sub(offset)?)?;
    let message_type = read_u8(payload, 0)?;
    let protocol = match message_type {
        134 => Protocol::Ipv6Ra,
        133 | 135 | 136 | 137 => Protocol::Ipv6Nd,
        130 | 131 | 132 | 143 => Protocol::Mld,
        _ => return None,
    };
    let Some(code) = read_u8(payload, 1) else {
        return Some(Fingerprint::truncated(protocol));
    };
    if code != 0 {
        return Some(Fingerprint::malformed(protocol));
    }

    let minimum = match message_type {
        133 | 143 => 8,
        134 => 16,
        130..=132 | 135 | 136 => 24,
        137 => 40,
        _ => return None,
    };
    if payload.len() < minimum {
        return Some(Fingerprint::truncated(protocol));
    }
    // MLD queries and v2 reports carry nested lengths that need bounded validation
    if matches!(message_type, 130 | 143) {
        let status = if message_type == 130 {
            igmp::mld_query_status(payload, capture_truncated || fragmented)
        } else {
            igmp::mld_report_status(payload)
        };
        if status != super::FingerprintStatus::Observed {
            return Some(Fingerprint { protocol, status });
        }
    }
    if fragmented || capture_truncated {
        return Some(Fingerprint::truncated(protocol));
    }
    Some(Fingerprint::observed(protocol))
}

fn udp_fingerprint(
    packet: &[u8],
    offset: usize,
    limit: usize,
    declared_end: usize,
    capture_truncated: bool,
    fragmented: bool,
) -> Option<Fingerprint> {
    // Reuse the shared UDP envelope checks with IPv6 address semantics
    let fingerprint = udp::fingerprint(
        packet,
        offset,
        limit,
        declared_end,
        capture_truncated,
        super::IpFamily::V6,
    )?;
    if fragmented && fingerprint.status == super::FingerprintStatus::Observed {
        return Some(Fingerprint::truncated(fingerprint.protocol));
    }
    if fingerprint.protocol == Protocol::Hsrp
        && fingerprint.status == super::FingerprintStatus::Observed
    {
        return Some(first_hop::hsrp(
            packet.get(offset + udp::UDP_HEADER_LEN..limit)?,
            super::IpFamily::V6,
        ));
    }
    Some(fingerprint)
}
