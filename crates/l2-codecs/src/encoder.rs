//! Canonical LLDP data-unit encoding

use crate::semantic::validate_semantics;
use crate::{EncodeError, LldpFrame, MAX_FRAME_LEN, MAX_TLVS, Validity};

const TLV_HEADER_LEN: usize = 2;
const END_TLV: [u8; TLV_HEADER_LEN] = [0, 0];
const MAX_TLV_VALUE_LEN: usize = 0x01ff;

/// Return the number of bytes needed for a canonical LLDP data unit
///
/// The End TLV and retained post-End padding are included in the result. The
/// model is checked before a caller can use the length for an allocation
///
/// # Errors
///
/// Returns [`EncodeError`] when semantic validity, TLV bounds, or the overall
/// LLDP data-unit budget is violated
pub fn lldp_encoded_len(frame: &LldpFrame<'_>) -> Result<usize, EncodeError> {
    if frame.tlvs.len() > MAX_TLVS {
        return Err(EncodeError::TooManyTlvs { max: MAX_TLVS });
    }

    let mut length = END_TLV.len();
    for tlv in &frame.tlvs {
        if tlv.kind == 0 || tlv.kind > 0x7f {
            return Err(EncodeError::InvalidTlvKind { kind: tlv.kind });
        }
        if tlv.value.len() > MAX_TLV_VALUE_LEN {
            return Err(EncodeError::TlvValueTooLong {
                kind: tlv.kind,
                length: tlv.value.len(),
                max: MAX_TLV_VALUE_LEN,
            });
        }
        length = length
            .checked_add(TLV_HEADER_LEN + tlv.value.len())
            .ok_or(EncodeError::LengthOverflow)?;
    }

    // Public TLV fields can change after decoding, so recheck the mandatory prefix
    if frame.validity != Validity::Valid || validate_semantics(&frame.tlvs) != Validity::Valid {
        return Err(EncodeError::InvalidSemantic);
    }
    length = length
        .checked_add(frame.padding.len())
        .ok_or(EncodeError::LengthOverflow)?;

    if length > MAX_FRAME_LEN {
        return Err(EncodeError::FrameTooLong {
            length,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(length)
}

/// Encode a canonical LLDP data unit into a caller-provided buffer
///
/// The complete model and destination size are checked before any output byte
/// is written. Unknown optional TLVs and post-End padding retain their order
/// and exact bytes
///
/// # Errors
///
/// Returns [`EncodeError`] when the model is invalid or the output buffer is
/// too short
pub fn encode_lldp(frame: &LldpFrame<'_>, destination: &mut [u8]) -> Result<usize, EncodeError> {
    let length = lldp_encoded_len(frame)?;
    let Some(mut remaining) = destination.get_mut(..length) else {
        return Err(EncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };

    // The first byte holds the seven-bit type and the high bit of the length
    for tlv in &frame.tlvs {
        let [.., high, low] = tlv.value.len().to_be_bytes();
        remaining = write_bytes(remaining, &[tlv.kind << 1 | high, low]);
        remaining = write_bytes(remaining, tlv.value);
    }
    write_bytes(remaining, &END_TLV).copy_from_slice(frame.padding);
    Ok(length)
}

// The preflight length counts each header, value and padding byte exactly once
const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
