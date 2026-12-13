//! Canonical Cisco DTP v1 decoding, mutation, and encoding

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

/// Errors returned while encoding a DTP payload
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DtpEncodeError {
    /// Only DTP version 1 can be encoded
    UnsupportedVersion(u8),
    /// A DTP frame must carry at least one TLV
    EmptyFrame,
    /// The domain TLV length is zero or exceeds [`DTP_MAX_DOMAIN_BYTES`]
    InvalidDomainLength { length: usize, max: usize },
    /// The caller output slice is smaller than the encoded DTP payload
    BufferTooShort { needed: usize, available: usize },
}

impl fmt::Display for DtpEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported DTP version {version}"),
            Self::EmptyFrame => f.write_str("DTP frame must contain at least one TLV"),
            Self::InvalidDomainLength { length, max } => {
                write!(f, "DTP domain length {length} must be 1..={max}")
            }
            Self::BufferTooShort { needed, available } => {
                write!(
                    f,
                    "DTP output buffer is too short: need {needed} bytes, have {available}"
                )
            }
        }
    }
}

impl std::error::Error for DtpEncodeError {}

/// Decoded or constructible DTP v1 payload fields
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtpFrame {
    pub version: u8,
    pub domain: Option<Vec<u8>>,
    pub status: Option<u8>,
    pub trunk_type: Option<u8>,
    pub sender_id: Option<[u8; 6]>,
}

impl DtpFrame {
    /// Set or clear the DTP domain TLV bytes
    pub fn set_domain(&mut self, domain: Option<Vec<u8>>) {
        self.domain = domain;
    }

    /// Set or clear the one-byte trunk status TLV
    pub const fn set_status(&mut self, status: Option<u8>) {
        self.status = status;
    }

    /// Set or clear the one-byte trunk type TLV
    pub const fn set_trunk_type(&mut self, trunk_type: Option<u8>) {
        self.trunk_type = trunk_type;
    }

    /// Set or clear the six-byte neighbor/sender identifier TLV
    pub const fn set_sender_id(&mut self, sender_id: Option<[u8; 6]>) {
        self.sender_id = sender_id;
    }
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

/// Return the canonical encoded byte length of a DTP v1 payload
///
/// # Errors
/// Returns [`DtpEncodeError`] when the version, domain length, or TLV set is invalid
pub const fn dtp_encoded_len(frame: &DtpFrame) -> Result<usize, DtpEncodeError> {
    if frame.version != DTP_VERSION_1 {
        return Err(DtpEncodeError::UnsupportedVersion(frame.version));
    }
    let mut length = 1_usize;
    let mut tlv_count = 0_usize;
    if let Some(domain) = &frame.domain {
        if domain.is_empty() || domain.len() > DTP_MAX_DOMAIN_BYTES {
            return Err(DtpEncodeError::InvalidDomainLength {
                length: domain.len(),
                max: DTP_MAX_DOMAIN_BYTES,
            });
        }
        length += TLV_HEADER_BYTES + domain.len();
        tlv_count += 1;
    }
    if frame.status.is_some() {
        length += TLV_HEADER_BYTES + 1;
        tlv_count += 1;
    }
    if frame.trunk_type.is_some() {
        length += TLV_HEADER_BYTES + 1;
        tlv_count += 1;
    }
    if frame.sender_id.is_some() {
        length += TLV_HEADER_BYTES + 6;
        tlv_count += 1;
    }
    if tlv_count == 0 {
        return Err(DtpEncodeError::EmptyFrame);
    }
    Ok(length)
}

/// Encode a canonical DTP v1 payload into `destination`
///
/// # Errors
/// Returns [`DtpEncodeError`] when the frame is invalid or `destination` is too short
pub fn encode_dtp(frame: &DtpFrame, destination: &mut [u8]) -> Result<usize, DtpEncodeError> {
    let length = dtp_encoded_len(frame)?;
    let Some(output) = destination.get_mut(..length) else {
        return Err(DtpEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };
    let mut cursor = write_bytes(output, &[frame.version]);
    if let Some(domain) = &frame.domain {
        cursor = write_tlv(cursor, TLV_DOMAIN, domain);
    }
    if let Some(status) = frame.status {
        cursor = write_tlv(cursor, TLV_STATUS, &[status]);
    }
    if let Some(trunk_type) = frame.trunk_type {
        cursor = write_tlv(cursor, TLV_TRUNK_TYPE, &[trunk_type]);
    }
    if let Some(sender_id) = frame.sender_id {
        let _ = write_tlv(cursor, TLV_SENDER_ID, &sender_id);
    }
    Ok(length)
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

const fn write_tlv<'output>(
    output: &'output mut [u8],
    kind: u16,
    value: &[u8],
) -> &'output mut [u8] {
    let total = TLV_HEADER_BYTES + value.len();
    let [.., len_hi, len_lo] = total.to_be_bytes();
    let [kind_hi, kind_lo] = kind.to_be_bytes();
    let rest = write_bytes(output, &[kind_hi, kind_lo, len_hi, len_lo]);
    write_bytes(rest, value)
}

const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
