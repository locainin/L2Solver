//! Canonical Cisco VTP v1/v2 decoder

use core::fmt;
use std::net::Ipv4Addr;

/// Maximum byte length of a VTP management domain name
pub const VTP_MAX_DOMAIN_BYTES: usize = 32;
/// Maximum VLAN records decoded in one VTP subset advertisement
pub const VTP_MAX_VLANS: usize = 64;
/// Maximum nested VLAN TLVs decoded across one VTP subset advertisement
pub const VTP_MAX_TLVS: usize = 128;

const COMMON_BYTES: usize = 36;
const SUMMARY_BYTES: usize = 72;
const SUBSET_HEADER_BYTES: usize = 40;
const REQUEST_BYTES: usize = 38;
const VLAN_HEADER_BYTES: usize = 12;
const CODE_SUMMARY: u8 = 1;
const CODE_SUBSET: u8 = 2;
const CODE_REQUEST: u8 = 3;

/// Errors returned while decoding a VTP payload
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtpError {
    /// The VTP version is outside the supported v1/v2 profile
    UnsupportedVersion(u8),
    /// The VTP message code is outside Summary (1), Subset (2), and Request (3)
    UnsupportedMessage(u8),
    /// The VLAN record or nested TLV count exceeded the local budget
    LimitExceeded,
    /// The header, domain length, VLAN record, or nested TLV failed structural checks
    Malformed,
}

impl fmt::Display for VtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported VTP version {version}"),
            Self::UnsupportedMessage(code) => write!(f, "unsupported VTP message code {code}"),
            Self::LimitExceeded => f.write_str("VTP record or TLV count exceeded limit"),
            Self::Malformed => f.write_str("malformed VTP payload"),
        }
    }
}

impl std::error::Error for VtpError {}

/// One VLAN record carried in a VTP subset advertisement
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpVlanRecord {
    pub id: u16,
    pub status: u8,
    pub vlan_type: u8,
    pub mtu: u16,
    pub said: u32,
    pub name: Vec<u8>,
    /// Nested VLAN information fields in their declared order
    pub tlvs: Vec<VtpVlanTlv>,
}

/// One bounded nested information field carried after a VTP VLAN name
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpVlanTlv {
    /// Information-field tag
    pub tag: u8,
    /// Declared 16-bit values, preserved in wire order
    pub values: Vec<u16>,
}

/// Supported VTP v1/v2 message variants
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VtpKind {
    /// Summary advertisement
    Summary {
        revision: u32,
        followers: u8,
        updater: Ipv4Addr,
        timestamp: [u8; 12],
        md5_digest: [u8; 16],
    },
    /// Subset advertisement carrying zero or more VLAN records
    Subset {
        revision: u32,
        sequence: u8,
        vlans: Vec<VtpVlanRecord>,
    },
    /// Advertisement request
    Request { start_value: u16 },
}

/// Decoded VTP v1/v2 message
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpFrame {
    pub version: u8,
    pub domain: Vec<u8>,
    pub kind: VtpKind,
}

/// Decode one VTP v1 or v2 payload beginning at its version byte
///
/// # Errors
/// Returns [`VtpError`] when the version or code is unsupported, limits are exceeded,
/// or any header, VLAN record, or nested TLV is malformed
pub fn decode_vtp(payload: &[u8]) -> Result<VtpFrame, VtpError> {
    let version = *payload.first().ok_or(VtpError::Malformed)?;
    if !matches!(version, 1 | 2) {
        return Err(VtpError::UnsupportedVersion(version));
    }
    let code = *payload.get(1).ok_or(VtpError::Malformed)?;
    if !matches!(code, CODE_SUMMARY..=CODE_REQUEST) {
        return Err(VtpError::UnsupportedMessage(code));
    }
    let domain_len = usize::from(*payload.get(3).ok_or(VtpError::Malformed)?);
    if domain_len > VTP_MAX_DOMAIN_BYTES || payload.len() < COMMON_BYTES {
        return Err(VtpError::Malformed);
    }
    let domain = payload.get(4..4 + domain_len).ok_or(VtpError::Malformed)?;
    let field = *payload.get(2).ok_or(VtpError::Malformed)?;
    let kind = decode_kind(code, field, payload)?;
    Ok(VtpFrame {
        version,
        domain: domain.to_vec(),
        kind,
    })
}

fn decode_kind(code: u8, field: u8, payload: &[u8]) -> Result<VtpKind, VtpError> {
    match code {
        CODE_SUMMARY => {
            if payload.len() < SUMMARY_BYTES {
                return Err(VtpError::Malformed);
            }
            let revision = be32(payload, 36)?;
            let updater = Ipv4Addr::from(read_array::<4>(payload, 40)?);
            let timestamp = read_array::<12>(payload, 44)?;
            let md5_digest = read_array::<16>(payload, 56)?;
            Ok(VtpKind::Summary {
                revision,
                followers: field,
                updater,
                timestamp,
                md5_digest,
            })
        }
        CODE_SUBSET => {
            if payload.len() < SUBSET_HEADER_BYTES || field == 0 {
                return Err(VtpError::Malformed);
            }
            let revision = be32(payload, 36)?;
            let records = payload
                .get(SUBSET_HEADER_BYTES..)
                .ok_or(VtpError::Malformed)?;
            Ok(VtpKind::Subset {
                revision,
                sequence: field,
                vlans: decode_vlan_records(records)?,
            })
        }
        CODE_REQUEST => {
            if payload.len() < REQUEST_BYTES {
                return Err(VtpError::Malformed);
            }
            Ok(VtpKind::Request {
                start_value: be16(payload, 36)?,
            })
        }
        _ => Err(VtpError::UnsupportedMessage(code)),
    }
}

fn decode_vlan_records(mut remaining: &[u8]) -> Result<Vec<VtpVlanRecord>, VtpError> {
    let mut result = Vec::new();
    let mut tlv_count = 0_usize;
    while !remaining.is_empty() {
        if result.len() == VTP_MAX_VLANS {
            return Err(VtpError::LimitExceeded);
        }
        let length = usize::from(*remaining.first().ok_or(VtpError::Malformed)?);
        if length < VLAN_HEADER_BYTES {
            return Err(VtpError::Malformed);
        }
        let (record, next) = remaining
            .split_at_checked(length)
            .ok_or(VtpError::Malformed)?;
        result.push(decode_vlan_record(record, &mut tlv_count)?);
        remaining = next;
    }
    Ok(result)
}

fn decode_vlan_record(record: &[u8], tlv_count: &mut usize) -> Result<VtpVlanRecord, VtpError> {
    let status = *record.get(1).ok_or(VtpError::Malformed)?;
    let vlan_type = *record.get(2).ok_or(VtpError::Malformed)?;
    let name_len = usize::from(*record.get(3).ok_or(VtpError::Malformed)?);
    let name_padded = align4(name_len);
    let name = record
        .get(VLAN_HEADER_BYTES..VLAN_HEADER_BYTES + name_len)
        .ok_or(VtpError::Malformed)?;
    let mut extensions = record
        .get(VLAN_HEADER_BYTES + name_padded..)
        .ok_or(VtpError::Malformed)?;
    let mut tlvs = Vec::new();
    // Nested VLAN TLV length counts 16-bit values rather than bytes
    while !extensions.is_empty() {
        if *tlv_count == VTP_MAX_TLVS {
            return Err(VtpError::LimitExceeded);
        }
        let ([tag, words], body) = extensions
            .split_first_chunk::<2>()
            .ok_or(VtpError::Malformed)?;
        let (encoded_values, next) = body
            .split_at_checked(usize::from(*words) * 2)
            .ok_or(VtpError::Malformed)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(usize::from(*words))
            .map_err(|_| VtpError::LimitExceeded)?;
        for value in encoded_values.as_chunks::<2>().0 {
            values.push(u16::from_be_bytes(*value));
        }
        tlvs.push(VtpVlanTlv { tag: *tag, values });
        *tlv_count += 1;
        extensions = next;
    }
    Ok(VtpVlanRecord {
        id: be16(record, 4)?,
        status,
        vlan_type,
        mtu: be16(record, 6)?,
        said: be32(record, 8)?,
        name: name.to_vec(),
        tlvs,
    })
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn read_array<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], VtpError> {
    input
        .get(offset..offset + N)
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or(VtpError::Malformed)
}

fn be16(input: &[u8], offset: usize) -> Result<u16, VtpError> {
    Ok(u16::from_be_bytes(read_array::<2>(input, offset)?))
}

fn be32(input: &[u8], offset: usize) -> Result<u32, VtpError> {
    Ok(u32::from_be_bytes(read_array::<4>(input, offset)?))
}
