//! Canonical Cisco DTP v1 decoder

use crate::passive::bytes::read_be16_tlv;
use core::fmt;

/// Maximum DTP TLVs accepted in one frame
pub const DTP_MAX_TLVS: usize = 64;
/// Maximum byte length of a DTP domain TLV value
pub const DTP_MAX_DOMAIN_BYTES: usize = 33;

const DTP_VERSION_1: u8 = 1;
const TLV_DOMAIN: u16 = 1;
const TLV_STATUS: u16 = 2;
const TLV_TRUNK_TYPE: u16 = 3;
const TLV_SENDER_ID: u16 = 4;

/// Errors returned while decoding a DTP payload
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DtpError {
    /// The version byte is outside the supported DTP v1 profile
    UnsupportedVersion(u8),
    /// The frame exceeded the bounded TLV count limit
    LimitExceeded,
    /// The header, TLV length, or known TLV fields violated structural checks
    Malformed,
}

impl fmt::Display for DtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported DTP version {version}"),
            Self::LimitExceeded => f.write_str("DTP TLV count exceeded limit"),
            Self::Malformed => f.write_str("malformed DTP payload"),
        }
    }
}

impl std::error::Error for DtpError {}

/// Decoded DTP v1 payload fields
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtpFrame {
    pub version: u8,
    pub domain: Option<Vec<u8>>,
    pub status: Option<u8>,
    pub trunk_type: Option<u8>,
    pub sender_id: Option<[u8; 6]>,
}

/// Zero-allocation borrowed DTP v1 parse result for internal callers
pub struct BorrowedDtp<'a> {
    pub version: u8,
    pub domain: Option<&'a [u8]>,
    pub status: Option<u8>,
    pub trunk_type: Option<u8>,
    pub sender_id: Option<[u8; 6]>,
    pub tlv_count: usize,
}

/// Parse one DTP v1 payload without allocating owned byte buffers
pub fn parse_dtp(payload: &[u8]) -> Result<BorrowedDtp<'_>, DtpError> {
    let Some((&version, mut remaining)) = payload.split_first() else {
        return Err(DtpError::Malformed);
    };
    if version != DTP_VERSION_1 {
        return Err(DtpError::UnsupportedVersion(version));
    }
    let mut frame = BorrowedDtp {
        version,
        domain: None,
        status: None,
        trunk_type: None,
        sender_id: None,
        tlv_count: 0,
    };
    while !remaining.is_empty() {
        if frame.tlv_count == DTP_MAX_TLVS {
            return Err(DtpError::LimitExceeded);
        }
        let (kind, value, next) = read_be16_tlv(remaining).ok_or(DtpError::Malformed)?;
        apply_tlv(kind, value, &mut frame)?;
        frame.tlv_count += 1;
        remaining = next;
    }
    if frame.tlv_count == 0 {
        return Err(DtpError::Malformed);
    }
    Ok(frame)
}

/// Decode one DTP v1 payload beginning at its version byte
///
/// # Errors
/// Returns [`DtpError`] when the version is unsupported, the TLV budget is exceeded,
/// or any header or known TLV is malformed
pub fn decode_dtp(payload: &[u8]) -> Result<DtpFrame, DtpError> {
    let parsed = parse_dtp(payload)?;
    Ok(DtpFrame {
        version: parsed.version,
        domain: parsed.domain.map(<[u8]>::to_vec),
        status: parsed.status,
        trunk_type: parsed.trunk_type,
        sender_id: parsed.sender_id,
    })
}

fn apply_tlv<'a>(kind: u16, value: &'a [u8], frame: &mut BorrowedDtp<'a>) -> Result<(), DtpError> {
    // Reject duplicate known TLVs so each claim remains unambiguous
    match kind {
        TLV_DOMAIN
            if frame.domain.is_none() && (1..=DTP_MAX_DOMAIN_BYTES).contains(&value.len()) =>
        {
            frame.domain = Some(value);
        }
        TLV_STATUS if frame.status.is_none() => {
            let [status] = value else {
                return Err(DtpError::Malformed);
            };
            frame.status = Some(*status);
        }
        TLV_TRUNK_TYPE if frame.trunk_type.is_none() => {
            let [trunk_type] = value else {
                return Err(DtpError::Malformed);
            };
            frame.trunk_type = Some(*trunk_type);
        }
        TLV_SENDER_ID if frame.sender_id.is_none() => {
            let id = <[u8; 6]>::try_from(value).map_err(|_| DtpError::Malformed)?;
            frame.sender_id = Some(id);
        }
        TLV_DOMAIN..=TLV_SENDER_ID => return Err(DtpError::Malformed),
        _ => {}
    }
    Ok(())
}
