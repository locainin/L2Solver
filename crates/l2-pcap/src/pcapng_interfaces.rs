//! Interface Description Block decoding for PCAPNG

use l2_capture::{InterfaceId, LinkType, TimestampResolution};

use crate::{
    Error,
    header::ByteOrder,
    pcapng_blocks::{
        BLOCK_TRAILER_LENGTH, INTERFACE_DESCRIPTION_BLOCK, INTERFACE_DESCRIPTION_MIN_LENGTH,
        invalid_block_length, read_i64, read_u16, read_u32,
    },
    pcapng_model::{InterfaceDescription, PcapNgOption},
    pcapng_options::{OptionScope, is_known_option, visit_options},
};

/// Decode one Interface Description Block and retain unknown options
pub fn parse_interface(
    bytes: &[u8],
    order: ByteOrder,
    id: InterfaceId,
) -> Result<InterfaceDescription, Error> {
    if bytes.len() < INTERFACE_DESCRIPTION_MIN_LENGTH {
        return Err(invalid_block_length(
            INTERFACE_DESCRIPTION_BLOCK,
            bytes.len(),
        ));
    }

    let link_type = LinkType::from_raw(read_u16(bytes, 8, order)?);
    let snaplen = read_u32(bytes, 12, order)?;
    let body_end = bytes
        .len()
        .checked_sub(BLOCK_TRAILER_LENGTH)
        .ok_or_else(|| invalid_block_length(INTERFACE_DESCRIPTION_BLOCK, bytes.len()))?;
    let mut description = InterfaceDescription {
        id,
        link_type,
        snaplen,
        timestamp_resolution: TimestampResolution::MICROSECOND,
        timestamp_offset_seconds: 0,
        fcs_length: None,
        linux_interface: None,
        unknown_options: Vec::new(),
    };
    visit_options(
        INTERFACE_DESCRIPTION_BLOCK,
        bytes.get(16..body_end).ok_or(Error::InvalidHeaderLayout)?,
        OptionScope::Interface,
        order,
        |code, value| apply_option(&mut description, code, value, order),
    )?;
    Ok(description)
}

fn apply_option(
    description: &mut InterfaceDescription,
    code: u16,
    value: &[u8],
    order: ByteOrder,
) -> Result<(), Error> {
    match code {
        3 => {
            description.linux_interface = crate::pcapng_linux_identity::decode(value)?;
        }
        9 => {
            let raw = single_byte(code, value)?;
            description.timestamp_resolution = if raw & 0x80 == 0 {
                TimestampResolution::decimal(raw & 0x7f)
            } else {
                TimestampResolution::binary(raw & 0x7f)
            }
            .map_err(Error::from)?;
        }
        13 => {
            let bits = single_byte(code, value)?;
            description.fcs_length = if bits == 0 {
                Some(0)
            } else if bits % 8 == 0 {
                Some(bits / 8)
            } else {
                return Err(Error::UnsupportedFcsLength { bits });
            };
        }
        14 => {
            description.timestamp_offset_seconds = read_i64(value, 0, order)?;
        }
        code if !is_known_option(code, OptionScope::Interface) => {
            description.unknown_options.push(PcapNgOption {
                code,
                value: value.to_vec(),
            });
        }
        _ => {
            // Known options without canonical metadata were already validated
        }
    }
    Ok(())
}

fn single_byte(code: u16, value: &[u8]) -> Result<u8, Error> {
    value.first().copied().ok_or(Error::InvalidOptionLength {
        block_type: INTERFACE_DESCRIPTION_BLOCK,
        code,
        length: value.len(),
        expected: Some(1),
        minimum: None,
    })
}
