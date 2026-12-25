//! Passive first-hop redundancy headers with no retained authentication data

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::IpFamily;

mod glbp;

pub use glbp::{GlbpAuthPosture, GlbpError, GlbpGatewayState, GlbpHello, decode_glbp_hello};

/// Fixed wire size of an `HSRPv1` message
pub const HSRP_V1_LEN: usize = 20;
/// Fixed wire size of a VRRP header before the address list
pub const VRRP_HEADER_LEN: usize = 8;
const MAX_HSRP_TLVS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstHopError {
    Truncated,
    Malformed,
    Unsupported,
}

impl fmt::Display for FirstHopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated first-hop payload"),
            Self::Malformed => f.write_str("malformed first-hop payload"),
            Self::Unsupported => f.write_str("unsupported first-hop version or layout"),
        }
    }
}

impl std::error::Error for FirstHopError {}

/// Authentication posture observed in an HSRP header without retaining secrets
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HsrpAuthPosture {
    /// No authentication data or all-zero authentication field
    NoneOrEmpty,
    /// Default Cisco plaintext credential (`cisco`)
    DefaultCisco,
    /// Non-default plaintext authentication string
    Plaintext,
    /// MD5 authentication extension (`HSRPv1` or `HSRPv2`)
    Md5,
}

/// Authentication posture observed in a VRRP header without retaining secrets
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VrrpAuthPosture {
    /// No authentication (`VRRPv2` auth type 0 or `VRRPv3`)
    None,
    /// `VRRPv2` simple plaintext authentication (auth type 1)
    SimpleText,
    /// `VRRPv2` IP Authentication Header (auth type 2)
    IpAuthHeader,
}

/// State uses the wire numbering of the decoded HSRP version
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HsrpHeader {
    pub opcode: u8,
    pub state: u8,
    pub group: u16,
    pub family: IpFamily,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VrrpHeader {
    pub version: u8,
    pub virtual_router_id: u8,
    pub priority: u8,
    pub address_count: u8,
}

/// Decode the fixed `HSRPv1` header, ignoring any trailing extension
///
/// # Errors
/// Reports an incomplete header, unsupported wire version or invalid control fields
pub const fn decode_hsrp_v1(payload: &[u8]) -> Result<HsrpHeader, FirstHopError> {
    let Some(&[version, opcode, state, _, _, _, group, reserved, ..]) = payload.first_chunk::<20>()
    else {
        return Err(FirstHopError::Truncated);
    };
    // HSRPv1 carries zero in its version field
    if version != 0 {
        return Err(FirstHopError::Unsupported);
    }
    if opcode > 2 || !matches!(state, 0 | 1 | 2 | 4 | 8 | 16) || reserved != 0 {
        return Err(FirstHopError::Malformed);
    }
    Ok(HsrpHeader {
        opcode,
        state,
        group: group as u16,
        family: IpFamily::V4,
    })
}

/// Decode an `HSRPv2` Group State TLV followed by optional extensions
///
/// # Errors
/// Reports missing bytes, unsupported layouts or inconsistent fields and TLV lengths
pub fn decode_hsrp_v2(payload: &[u8]) -> Result<HsrpHeader, FirstHopError> {
    parse_hsrp_v2(payload).map(|(header, _)| header)
}

fn parse_hsrp_v2(payload: &[u8]) -> Result<(HsrpHeader, HsrpAuthPosture), FirstHopError> {
    let [kind, length, ..] = payload else {
        return Err(FirstHopError::Truncated);
    };
    if *kind != 1 {
        return Err(FirstHopError::Unsupported);
    }
    if *length != 40 {
        return Err(FirstHopError::Malformed);
    }
    // The length excludes the two TLV header bytes
    let Some((&[_, _, version, opcode, state, ip, high, low, ..], mut tail)) =
        payload.split_first_chunk::<42>()
    else {
        return Err(FirstHopError::Truncated);
    };
    let family = match (version, ip) {
        (2, 4) => IpFamily::V4,
        (2, 6) => IpFamily::V6,
        _ => return Err(FirstHopError::Unsupported),
    };
    let group = u16::from_be_bytes([high, low]);
    // Version two uses consecutive state values and a 12-bit group number
    if opcode > 2 || state > 6 || group > 4095 {
        return Err(FirstHopError::Malformed);
    }
    let mut auth_posture: Option<HsrpAuthPosture> = None;
    let mut tlv_count = 0_usize;
    while !tail.is_empty() {
        if tlv_count == MAX_HSRP_TLVS {
            return Err(FirstHopError::Malformed);
        }
        tlv_count += 1;
        let [kind, length, value_and_rest @ ..] = tail else {
            return Err(FirstHopError::Truncated);
        };
        let len = usize::from(*length);
        // Reject a second group, duplicate/mixed auth TLVs, and invalid extension sizes
        match (*kind, len) {
            (2, 4) => {
                if value_and_rest.len() < 4 {
                    return Err(FirstHopError::Truncated);
                }
            }
            (3, 8) => {
                if auth_posture.is_some() {
                    return Err(FirstHopError::Malformed);
                }
                let auth: [u8; 8] = value_and_rest
                    .get(..8)
                    .ok_or(FirstHopError::Truncated)?
                    .try_into()
                    .map_err(|_| FirstHopError::Malformed)?;
                auth_posture = Some(classify_hsrp_text_auth(auth));
            }
            (4, 28) => {
                if auth_posture.is_some() {
                    return Err(FirstHopError::Malformed);
                }
                if value_and_rest.len() < 28 {
                    return Err(FirstHopError::Truncated);
                }
                auth_posture = Some(HsrpAuthPosture::Md5);
            }
            (1..=4, _) => return Err(FirstHopError::Malformed),
            _ => return Err(FirstHopError::Unsupported),
        }
        tail = value_and_rest.get(len..).ok_or(FirstHopError::Truncated)?;
    }
    Ok((
        HsrpHeader {
            opcode,
            state,
            group,
            family,
        },
        auth_posture.unwrap_or(HsrpAuthPosture::NoneOrEmpty),
    ))
}

/// Decode a VRRP advertisement header and bound the address list by its enclosing IP family
/// Checksums and optional trailing data are outside the passive fingerprint
///
/// # Errors
/// Reports incomplete headers or addresses, unsupported version and family combinations,
/// or an invalid message type or address count
pub const fn decode_vrrp(payload: &[u8], family: IpFamily) -> Result<VrrpHeader, FirstHopError> {
    let Some((&[first, virtual_router_id, priority, address_count, ..], rest)) =
        payload.split_first_chunk::<8>()
    else {
        return Err(FirstHopError::Truncated);
    };
    let version = first >> 4;
    let width = match (version, family) {
        (2 | 3, IpFamily::V4) => 4,
        (3, IpFamily::V6) => 16,
        _ => return Err(FirstHopError::Unsupported),
    };
    if first & 0x0f != 1 || address_count == 0 {
        return Err(FirstHopError::Malformed);
    }
    // A one-byte count bounds the address list to 255 * 16 bytes
    if rest.len() < address_count as usize * width {
        return Err(FirstHopError::Truncated);
    }
    Ok(VrrpHeader {
        version,
        virtual_router_id,
        priority,
        address_count,
    })
}

/// Decoded `HSRPv1` fixed header without retained authentication octets
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HsrpV1Frame {
    pub opcode: u8,
    pub state: u8,
    pub hello_time: u8,
    pub hold_time: u8,
    pub priority: u8,
    pub group: u8,
    pub virtual_ip: Ipv4Addr,
}

/// Decoded `VRRPv2` or `VRRPv3` advertisement
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VrrpFrame {
    pub version: u8,
    pub virtual_router_id: u8,
    pub priority: u8,
    pub max_adver_int: u16,
    pub addresses: Vec<IpAddr>,
}

/// Decode a complete `HSRPv1` fixed header without retaining authentication octets
///
/// # Errors
/// Returns [`FirstHopError`] when the fixed header is truncated, unsupported, or malformed
pub const fn decode_hsrp_v1_frame(payload: &[u8]) -> Result<HsrpV1Frame, FirstHopError> {
    let header = match decode_hsrp_v1(payload) {
        Ok(header) => header,
        Err(error) => return Err(error),
    };
    let Some(fixed) = payload.first_chunk::<HSRP_V1_LEN>() else {
        return Err(FirstHopError::Truncated);
    };
    let [
        _,
        _,
        _,
        hello_time,
        hold_time,
        priority,
        group,
        ..,
        a,
        b,
        c,
        d,
    ] = *fixed;
    Ok(HsrpV1Frame {
        opcode: header.opcode,
        state: header.state,
        hello_time,
        hold_time,
        priority,
        group,
        virtual_ip: Ipv4Addr::new(a, b, c, d),
    })
}

/// Decode a VRRP advertisement including its interval and virtual IP address list
///
/// # Errors
/// Returns [`FirstHopError`] when the header or address list is truncated, unsupported, or malformed
pub fn decode_vrrp_frame(payload: &[u8], family: IpFamily) -> Result<VrrpFrame, FirstHopError> {
    let header = decode_vrrp(payload, family)?;
    let Some((&[_, _, _, _, byte4, byte5, _, _], rest)) =
        payload.split_first_chunk::<VRRP_HEADER_LEN>()
    else {
        return Err(FirstHopError::Truncated);
    };
    let max_adver_int = match header.version {
        2 => u16::from(byte5),
        3 => u16::from_be_bytes([byte4, byte5]) & 0x0fff,
        _ => return Err(FirstHopError::Unsupported),
    };
    let count = usize::from(header.address_count);
    let addresses = match family {
        IpFamily::V4 => rest
            .get(..count * 4)
            .ok_or(FirstHopError::Truncated)?
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(|octets| IpAddr::V4(Ipv4Addr::from(octets)))
            .collect(),
        IpFamily::V6 => rest
            .get(..count * 16)
            .ok_or(FirstHopError::Truncated)?
            .as_chunks::<16>()
            .0
            .iter()
            .copied()
            .map(|octets| IpAddr::V6(Ipv6Addr::from(octets)))
            .collect(),
    };
    Ok(VrrpFrame {
        version: header.version,
        virtual_router_id: header.virtual_router_id,
        priority: header.priority,
        max_adver_int,
        addresses,
    })
}

/// Classify `HSRPv1` authentication posture without copying or retaining secret bytes
#[must_use]
pub fn classify_hsrp_v1_auth(payload: &[u8]) -> Option<HsrpAuthPosture> {
    if decode_hsrp_v1(payload).is_err() {
        return None;
    }
    let (header, mut tail) = payload.split_at_checked(HSRP_V1_LEN)?;
    let auth: [u8; 8] = header.get(8..16)?.try_into().ok()?;
    let mut has_md5 = false;
    let mut tlv_count = 0_usize;
    while !tail.is_empty() {
        if tlv_count == MAX_HSRP_TLVS {
            return None;
        }
        tlv_count += 1;
        let [kind, length, rest @ ..] = tail else {
            return None;
        };
        let len = usize::from(*length);
        let value = rest.get(..len)?;
        if *kind == 4 {
            // Cisco/Scapy HSRPv1 MD5 extension carries algorithm=1 (MD5) with 26- or 28-byte body
            if has_md5 || !matches!(len, 26 | 28) || value.first() != Some(&1) {
                return None;
            }
            has_md5 = true;
        }
        tail = rest.get(len..)?;
    }
    if has_md5 {
        return Some(HsrpAuthPosture::Md5);
    }
    Some(classify_hsrp_text_auth(auth))
}

/// Classify `HSRPv2` authentication posture across optional TLVs without retaining secret bytes
#[must_use]
pub fn classify_hsrp_v2_auth(payload: &[u8]) -> Option<HsrpAuthPosture> {
    parse_hsrp_v2(payload).ok().map(|(_, posture)| posture)
}

/// Classify `VRRPv2`/`VRRPv3` authentication posture without retaining secret bytes
#[must_use]
pub const fn classify_vrrp_auth(payload: &[u8], family: IpFamily) -> Option<VrrpAuthPosture> {
    let Ok(header) = decode_vrrp(payload, family) else {
        return None;
    };
    if header.version == 3 {
        return Some(VrrpAuthPosture::None);
    }
    let Some(&[_, _, _, _, auth_type, ..]) = payload.first_chunk::<VRRP_HEADER_LEN>() else {
        return None;
    };
    match auth_type {
        0 => Some(VrrpAuthPosture::None),
        1 => Some(VrrpAuthPosture::SimpleText),
        2 => Some(VrrpAuthPosture::IpAuthHeader),
        _ => None,
    }
}

const fn classify_hsrp_text_auth(auth: [u8; 8]) -> HsrpAuthPosture {
    if matches!(auth, [0, 0, 0, 0, 0, 0, 0, 0]) {
        HsrpAuthPosture::NoneOrEmpty
    } else if matches!(auth, [b'c', b'i', b's', b'c', b'o', 0, 0, 0]) {
        HsrpAuthPosture::DefaultCisco
    } else {
        HsrpAuthPosture::Plaintext
    }
}
