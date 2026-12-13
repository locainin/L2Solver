//! Canonical CDP packet encoding with automatic Cisco checksum calculation

use crate::checksum::cdp_checksum;

use super::{CdpEncodeError, CdpFrame, MAX_CDP_BYTES};

const HEADER_BYTES: usize = 4;
const TLV_HEADER_BYTES: usize = 4;
const DEVICE_ID: u16 = 1;
const PORT_ID: u16 = 3;
const CAPABILITIES: u16 = 4;
const CAPABILITIES_VALUE_BYTES: usize = 4;
const MAX_TLV_VALUE_BYTES: usize = (u16::MAX as usize) - TLV_HEADER_BYTES;

/// Return the encoded length in bytes of a canonical CDP packet
///
/// # Errors
/// Returns [`CdpEncodeError`] when the version, identity TLVs, or packet size are invalid
pub const fn cdp_encoded_len(frame: &CdpFrame<'_>) -> Result<usize, CdpEncodeError> {
    if !matches!(frame.version, 1 | 2) {
        return Err(CdpEncodeError::UnsupportedVersion {
            version: frame.version,
        });
    }
    if frame.device.value.is_empty() {
        return Err(CdpEncodeError::EmptyIdentity { kind: DEVICE_ID });
    }
    if frame.device.value.len() > MAX_TLV_VALUE_BYTES {
        return Err(CdpEncodeError::TlvValueTooLong {
            kind: DEVICE_ID,
            length: frame.device.value.len(),
            max: MAX_TLV_VALUE_BYTES,
        });
    }
    if frame.port.value.is_empty() {
        return Err(CdpEncodeError::EmptyIdentity { kind: PORT_ID });
    }
    if frame.port.value.len() > MAX_TLV_VALUE_BYTES {
        return Err(CdpEncodeError::TlvValueTooLong {
            kind: PORT_ID,
            length: frame.port.value.len(),
            max: MAX_TLV_VALUE_BYTES,
        });
    }

    let caps_len = if frame.capabilities_raw.is_some() {
        TLV_HEADER_BYTES + CAPABILITIES_VALUE_BYTES
    } else {
        0
    };
    let length = HEADER_BYTES
        + TLV_HEADER_BYTES
        + frame.device.value.len()
        + TLV_HEADER_BYTES
        + frame.port.value.len()
        + caps_len;
    if length > MAX_CDP_BYTES {
        return Err(CdpEncodeError::FrameTooLong {
            length,
            max: MAX_CDP_BYTES,
        });
    }
    Ok(length)
}

/// Encode a canonical CDP packet with an automatically calculated CDP checksum
///
/// The model and output buffer size are checked before any byte is written
///
/// # Errors
/// Returns [`CdpEncodeError`] when the frame is invalid or `destination` is too short
pub fn encode_cdp(frame: &CdpFrame<'_>, destination: &mut [u8]) -> Result<usize, CdpEncodeError> {
    let length = cdp_encoded_len(frame)?;
    let Some(output) = destination.get_mut(..length) else {
        return Err(CdpEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };

    {
        let mut cursor = write_bytes(output, &[frame.version, frame.hold_seconds, 0, 0]);
        cursor = write_tlv(cursor, DEVICE_ID, frame.device.value);
        cursor = write_tlv(cursor, PORT_ID, frame.port.value);
        if let Some(capabilities) = frame.capabilities_raw {
            let _ = write_tlv(cursor, CAPABILITIES, &capabilities.to_be_bytes());
        }
    }

    // Recompute the Cisco CDP checksum over the complete encoded packet
    if let Some(checksum) = cdp_checksum(output)
        && let Some(slot) = output.get_mut(2..4)
    {
        slot.copy_from_slice(&checksum.to_be_bytes());
    }
    Ok(length)
}

const fn write_tlv<'output>(
    output: &'output mut [u8],
    kind: u16,
    value: &[u8],
) -> &'output mut [u8] {
    let total = TLV_HEADER_BYTES + value.len();
    let [.., len_high, len_low] = total.to_be_bytes();
    let [kind_high, kind_low] = kind.to_be_bytes();
    let rest = write_bytes(output, &[kind_high, kind_low, len_high, len_low]);
    write_bytes(rest, value)
}

const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
