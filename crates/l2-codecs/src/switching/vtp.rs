//! Canonical Cisco VTP v1/v2 decoder

use crate::passive::bytes::{read_u16, read_u32};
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

/// Zero-allocation borrowed VTP parse result for internal callers
pub struct BorrowedVtp<'a> {
    pub version: u8,
    pub code: u8,
    pub domain: &'a [u8],
    pub kind: BorrowedVtpKind<'a>,
}

pub enum BorrowedVtpKind<'a> {
    Summary {
        revision: u32,
        followers: u8,
        updater: Ipv4Addr,
        timestamp: [u8; 12],
        md5_digest: [u8; 16],
    },
    Subset {
        revision: u32,
        sequence: u8,
        records: &'a [u8],
        record_count: u64,
    },
    Request {
        start_value: u16,
        exact_len: bool,
    },
}

/// Validate one VTP v1/v2 payload without allocating owned byte buffers
pub fn parse_vtp(payload: &[u8]) -> Result<BorrowedVtp<'_>, VtpError> {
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
    let kind = match code {
        CODE_SUMMARY => {
            if payload.len() < SUMMARY_BYTES {
                return Err(VtpError::Malformed);
            }
            BorrowedVtpKind::Summary {
                revision: read_u32(payload, 36).ok_or(VtpError::Malformed)?,
                followers: field,
                updater: Ipv4Addr::from(read_array::<4>(payload, 40)?),
                timestamp: read_array::<12>(payload, 44)?,
                md5_digest: read_array::<16>(payload, 56)?,
            }
        }
        CODE_SUBSET => {
            if payload.len() < SUBSET_HEADER_BYTES || field == 0 {
                return Err(VtpError::Malformed);
            }
            let revision = read_u32(payload, 36).ok_or(VtpError::Malformed)?;
            let records = payload
                .get(SUBSET_HEADER_BYTES..)
                .ok_or(VtpError::Malformed)?;
            let mut record_count = 0_u64;
            visit_vlan_records(records, |_| {
                record_count += 1;
                Ok(())
            })?;
            BorrowedVtpKind::Subset {
                revision,
                sequence: field,
                records,
                record_count,
            }
        }
        CODE_REQUEST => {
            if payload.len() < REQUEST_BYTES {
                return Err(VtpError::Malformed);
            }
            BorrowedVtpKind::Request {
                start_value: read_u16(payload, 36).ok_or(VtpError::Malformed)?,
                exact_len: payload.len() == REQUEST_BYTES,
            }
        }
        _ => return Err(VtpError::UnsupportedMessage(code)),
    };
    Ok(BorrowedVtp {
        version,
        code,
        domain,
        kind,
    })
}

/// Decode one VTP v1 or v2 payload beginning at its version byte
///
/// # Errors
/// Returns [`VtpError`] when the version or code is unsupported, limits are exceeded,
/// or any header, VLAN record, or nested TLV is malformed
pub fn decode_vtp(payload: &[u8]) -> Result<VtpFrame, VtpError> {
    let parsed = parse_vtp(payload)?;
    let kind = match parsed.kind {
        BorrowedVtpKind::Summary {
            revision,
            followers,
            updater,
            timestamp,
            md5_digest,
        } => VtpKind::Summary {
            revision,
            followers,
            updater,
            timestamp,
            md5_digest,
        },
        BorrowedVtpKind::Subset {
            revision,
            sequence,
            records,
            record_count,
        } => {
            let mut vlans = Vec::with_capacity(usize::try_from(record_count).unwrap_or(0));
            visit_vlan_records(records, |borrowed| {
                vlans.push(borrowed.into_owned()?);
                Ok(())
            })?;
            VtpKind::Subset {
                revision,
                sequence,
                vlans,
            }
        }
        BorrowedVtpKind::Request { start_value, .. } => VtpKind::Request { start_value },
    };
    Ok(VtpFrame {
        version: parsed.version,
        domain: parsed.domain.to_vec(),
        kind,
    })
}

struct BorrowedVlanRecord<'a> {
    id: u16,
    status: u8,
    vlan_type: u8,
    mtu: u16,
    said: u32,
    name: &'a [u8],
    extensions: &'a [u8],
}

impl BorrowedVlanRecord<'_> {
    fn into_owned(self) -> Result<VtpVlanRecord, VtpError> {
        let mut tlvs = Vec::new();
        let mut extensions = self.extensions;
        while !extensions.is_empty() {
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
            extensions = next;
        }
        Ok(VtpVlanRecord {
            id: self.id,
            status: self.status,
            vlan_type: self.vlan_type,
            mtu: self.mtu,
            said: self.said,
            name: self.name.to_vec(),
            tlvs,
        })
    }
}

fn visit_vlan_records<'a>(
    mut remaining: &'a [u8],
    mut visit: impl FnMut(BorrowedVlanRecord<'a>) -> Result<(), VtpError>,
) -> Result<(), VtpError> {
    let mut vlan_count = 0_usize;
    let mut tlv_count = 0_usize;
    while !remaining.is_empty() {
        if vlan_count == VTP_MAX_VLANS {
            return Err(VtpError::LimitExceeded);
        }
        let length = usize::from(*remaining.first().ok_or(VtpError::Malformed)?);
        if length < VLAN_HEADER_BYTES {
            return Err(VtpError::Malformed);
        }
        let (record, next) = remaining
            .split_at_checked(length)
            .ok_or(VtpError::Malformed)?;
        visit(validate_vlan_record(record, &mut tlv_count)?)?;
        vlan_count += 1;
        remaining = next;
    }
    Ok(())
}

fn validate_vlan_record<'a>(
    record: &'a [u8],
    tlv_count: &mut usize,
) -> Result<BorrowedVlanRecord<'a>, VtpError> {
    let status = *record.get(1).ok_or(VtpError::Malformed)?;
    let vlan_type = *record.get(2).ok_or(VtpError::Malformed)?;
    let name_len = usize::from(*record.get(3).ok_or(VtpError::Malformed)?);
    let name = record
        .get(VLAN_HEADER_BYTES..VLAN_HEADER_BYTES + name_len)
        .ok_or(VtpError::Malformed)?;
    let extensions = record
        .get(VLAN_HEADER_BYTES + name_len.next_multiple_of(4)..)
        .ok_or(VtpError::Malformed)?;
    let mut cursor = extensions;
    // Nested VLAN TLV length counts 16-bit values rather than bytes
    while !cursor.is_empty() {
        if *tlv_count == VTP_MAX_TLVS {
            return Err(VtpError::LimitExceeded);
        }
        let ([_, words], body) = cursor.split_first_chunk::<2>().ok_or(VtpError::Malformed)?;
        let (_, next) = body
            .split_at_checked(usize::from(*words) * 2)
            .ok_or(VtpError::Malformed)?;
        *tlv_count += 1;
        cursor = next;
    }
    Ok(BorrowedVlanRecord {
        id: read_u16(record, 4).ok_or(VtpError::Malformed)?,
        status,
        vlan_type,
        mtu: read_u16(record, 6).ok_or(VtpError::Malformed)?,
        said: read_u32(record, 8).ok_or(VtpError::Malformed)?,
        name,
        extensions,
    })
}

fn read_array<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], VtpError> {
    input
        .get(offset..offset + N)
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or(VtpError::Malformed)
}
