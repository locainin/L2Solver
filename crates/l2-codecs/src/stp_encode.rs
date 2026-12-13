//! Canonical STP, TCN, and RSTP BPDU encoding

use crate::MAX_FRAME_LEN;
use crate::stp_error::StpEncodeError;
use crate::stp_model::{BridgeId, StpBpduType, StpFrame, StpLlcHeader, StpVersion};

const LLC_HEADER_LEN: usize = 3;
const TCN_BPDU_LEN: usize = 4;
const CONFIGURATION_BPDU_LEN: usize = 35;
const RSTP_BPDU_LEN: usize = CONFIGURATION_BPDU_LEN + 1;
const STP_VERSION_ID: u8 = 0;
const RSTP_VERSION_ID: u8 = 2;
const CONFIGURATION_TYPE_ID: u8 = 0;
const TCN_TYPE_ID: u8 = 0x80;
const RSTP_TYPE_ID: u8 = 2;

/// Return the encoded byte length for a canonical STP/RSTP BPDU
///
/// Includes any optional 802.2 LLC header and retained trailing padding
///
/// # Errors
/// Returns [`StpEncodeError`] when the frame fields or overall length are invalid
pub const fn stp_encoded_len(frame: &StpFrame<'_>) -> Result<usize, StpEncodeError> {
    if let Some(llc) = frame.llc
        && (llc.dsap != StpLlcHeader::STANDARD.dsap
            || llc.ssap != StpLlcHeader::STANDARD.ssap
            || llc.control != StpLlcHeader::STANDARD.control)
    {
        return Err(StpEncodeError::InvalidLlc {
            dsap: llc.dsap,
            ssap: llc.ssap,
            control: llc.control,
        });
    }
    if frame.protocol_identifier != 0 {
        return Err(StpEncodeError::InvalidProtocolIdentifier {
            value: frame.protocol_identifier,
        });
    }

    let bpdu_len = match (frame.version, frame.bpdu_type) {
        (StpVersion::Stp, StpBpduType::TopologyChange) => TCN_BPDU_LEN,
        (StpVersion::Stp, StpBpduType::Configuration) => {
            if !has_configuration_fields(frame) {
                return Err(StpEncodeError::MissingConfigurationFields);
            }
            CONFIGURATION_BPDU_LEN
        }
        (StpVersion::Rstp, StpBpduType::Rapid) => {
            if !has_configuration_fields(frame) {
                return Err(StpEncodeError::MissingConfigurationFields);
            }
            if let Some(length) = frame.version_1_length
                && length != 0
            {
                return Err(StpEncodeError::UnsupportedExtension { length });
            }
            RSTP_BPDU_LEN
        }
        _ => {
            return Err(StpEncodeError::InvalidLayout {
                version: frame.version_id,
                bpdu_type: frame.type_id,
            });
        }
    };

    let llc_len = if frame.llc.is_some() {
        LLC_HEADER_LEN
    } else {
        0
    };
    let Some(base_len) = llc_len.checked_add(bpdu_len) else {
        return Err(StpEncodeError::FrameTooLong {
            length: usize::MAX,
            max: MAX_FRAME_LEN,
        });
    };
    let Some(total_len) = base_len.checked_add(frame.padding.len()) else {
        return Err(StpEncodeError::FrameTooLong {
            length: usize::MAX,
            max: MAX_FRAME_LEN,
        });
    };
    if total_len > MAX_FRAME_LEN {
        return Err(StpEncodeError::FrameTooLong {
            length: total_len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(total_len)
}

/// Encode a canonical STP, TCN, or RSTP BPDU into a caller-provided buffer
///
/// The model and output buffer length are validated before any byte is written
///
/// # Errors
/// Returns [`StpEncodeError`] when the frame is invalid or `destination` is too short
pub fn encode_stp(frame: &StpFrame<'_>, destination: &mut [u8]) -> Result<usize, StpEncodeError> {
    let length = stp_encoded_len(frame)?;
    let Some(mut cursor) = destination.get_mut(..length) else {
        return Err(StpEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };

    if let Some(llc) = frame.llc {
        cursor = write_bytes(cursor, &[llc.dsap, llc.ssap, llc.control]);
    }
    let (version_id, type_id) = match (frame.version, frame.bpdu_type) {
        (StpVersion::Stp, StpBpduType::TopologyChange) => (STP_VERSION_ID, TCN_TYPE_ID),
        (StpVersion::Stp, StpBpduType::Configuration) => (STP_VERSION_ID, CONFIGURATION_TYPE_ID),
        (StpVersion::Rstp, StpBpduType::Rapid) => (RSTP_VERSION_ID, RSTP_TYPE_ID),
        _ => {
            return Err(StpEncodeError::InvalidLayout {
                version: frame.version_id,
                bpdu_type: frame.type_id,
            });
        }
    };
    let [proto_high, proto_low] = frame.protocol_identifier.to_be_bytes();
    cursor = write_bytes(cursor, &[proto_high, proto_low, version_id, type_id]);

    if frame.bpdu_type != StpBpduType::TopologyChange {
        cursor = write_configuration_body(cursor, frame)?;
        if frame.version == StpVersion::Rstp {
            cursor = write_bytes(cursor, &[frame.version_1_length.unwrap_or(0)]);
        }
    }
    cursor.copy_from_slice(frame.padding);
    Ok(length)
}

const fn write_configuration_body<'output>(
    output: &'output mut [u8],
    frame: &StpFrame<'_>,
) -> Result<&'output mut [u8], StpEncodeError> {
    let (Some(root), Some(cost), Some(bridge), Some(port), Some(timers)) = (
        frame.root,
        frame.cost,
        frame.bridge,
        frame.port,
        frame.timers,
    ) else {
        return Err(StpEncodeError::MissingConfigurationFields);
    };
    let mut cursor = write_bytes(output, &[frame.flags.raw]);
    cursor = write_bridge_id(cursor, root);
    cursor = write_bytes(cursor, &cost.to_be_bytes());
    cursor = write_bridge_id(cursor, bridge);
    cursor = write_bytes(cursor, &port.raw.to_be_bytes());
    cursor = write_bytes(cursor, &timers.message_age.to_be_bytes());
    cursor = write_bytes(cursor, &timers.max_age.to_be_bytes());
    cursor = write_bytes(cursor, &timers.hello_time.to_be_bytes());
    Ok(write_bytes(cursor, &timers.forward_delay.to_be_bytes()))
}

const fn write_bridge_id(output: &mut [u8], id: BridgeId) -> &mut [u8] {
    let cursor = write_bytes(output, &id.wire_priority_and_extension().to_be_bytes());
    write_bytes(cursor, &id.mac)
}

const fn has_configuration_fields(frame: &StpFrame<'_>) -> bool {
    frame.root.is_some()
        && frame.cost.is_some()
        && frame.bridge.is_some()
        && frame.port.is_some()
        && frame.timers.is_some()
}

const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
