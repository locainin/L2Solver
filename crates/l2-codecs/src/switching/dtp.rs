//! Canonical Cisco DTP v1 decoder

use core::fmt;

/// Maximum DTP TLVs accepted in one frame
pub const DTP_MAX_TLVS: usize = 64;
/// Maximum byte length of a DTP domain TLV value
pub const DTP_MAX_DOMAIN_BYTES: usize = 33;

const DTP_VERSION_1: u8 = 1;
const TLV_HEADER_BYTES: usize = 4;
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

/// Decode one DTP v1 payload beginning at its version byte
///
/// # Errors
/// Returns [`DtpError`] when the version is unsupported, the TLV budget is exceeded,
/// or any header or known TLV is malformed
pub fn decode_dtp(payload: &[u8]) -> Result<DtpFrame, DtpError> {
    let Some((&version, mut remaining)) = payload.split_first() else {
        return Err(DtpError::Malformed);
    };
    if version != DTP_VERSION_1 {
        return Err(DtpError::UnsupportedVersion(version));
    }
    let mut frame = DtpFrame {
        version,
        domain: None,
        status: None,
        trunk_type: None,
        sender_id: None,
    };
    let mut count = 0_usize;
    while !remaining.is_empty() {
        if count == DTP_MAX_TLVS {
            return Err(DtpError::LimitExceeded);
        }
        let (kind, value, next) = decode_tlv(remaining)?;
        apply_tlv(kind, value, &mut frame)?;
        count += 1;
        remaining = next;
    }
    if count == 0 {
        return Err(DtpError::Malformed);
    }
    Ok(frame)
}

fn decode_tlv(remaining: &[u8]) -> Result<(u16, &[u8], &[u8]), DtpError> {
    let Some((header, body)) = remaining.split_first_chunk::<TLV_HEADER_BYTES>() else {
        return Err(DtpError::Malformed);
    };
    let [type_hi, type_lo, length_hi, length_lo] = *header;
    let kind = u16::from_be_bytes([type_hi, type_lo]);
    let length = usize::from(u16::from_be_bytes([length_hi, length_lo]));
    let value_len = length
        .checked_sub(TLV_HEADER_BYTES)
        .ok_or(DtpError::Malformed)?;
    let (value, next) = body
        .split_at_checked(value_len)
        .ok_or(DtpError::Malformed)?;
    Ok((kind, value, next))
}

fn apply_tlv(kind: u16, value: &[u8], frame: &mut DtpFrame) -> Result<(), DtpError> {
    // Reject duplicate known TLVs so each claim remains unambiguous
    match kind {
        TLV_DOMAIN
            if frame.domain.is_none() && (1..=DTP_MAX_DOMAIN_BYTES).contains(&value.len()) =>
        {
            frame.domain = Some(value.to_vec());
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
