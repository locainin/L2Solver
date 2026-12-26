use super::config::{InterfaceConfig, RegisteredInterface};
use crate::{
    WriterError,
    pcapng_blocks::{
        BYTE_ORDER_MAGIC, ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, SECTION_HEADER_BLOCK,
    },
};
use l2_capture::{CapturedFrame, Direction, FcsStatus};

const OPTION_END: u16 = 0;
const OPTION_IF_DESCRIPTION: u16 = 3;
const OPTION_IF_TSRESOL: u16 = 9;
const OPTION_IF_FCSLEN: u16 = 13;
const OPTION_IF_TSOFFSET: u16 = 14;
const OPTION_EPB_FLAGS: u16 = 2;
const EPB_FCS_MAX_BYTES: u8 = 15;
const EPB_FIXED_BODY_LENGTH: usize = 20;
const IDB_FIXED_LENGTH: usize = 20;

pub(super) fn validate_packet(
    frame: &CapturedFrame,
    registered: RegisteredInterface,
) -> Result<(u64, Option<u32>), WriterError> {
    let source = frame.metadata().interface();
    if source != registered.source {
        return Err(WriterError::UnknownInterface { source });
    }
    if frame.metadata().link_type() != registered.config.link_type() {
        return Err(WriterError::LinkTypeConfigurationMismatch);
    }
    let captured = u32::try_from(frame.captured_len()).map_err(|_| WriterError::LengthOverflow)?;
    if registered.config.snaplen() != 0 && captured > registered.config.snaplen() {
        return Err(WriterError::CapturedLengthExceedsSnaplen {
            captured,
            snaplen: registered.config.snaplen(),
        });
    }
    if frame.metadata().vlan().is_some() {
        return Err(WriterError::UnsupportedVlanMetadata);
    }
    if frame.metadata().linux_interface() != registered.config.linux_interface() {
        return Err(WriterError::LinuxInterfaceIdentityMismatch);
    }
    let timestamp = frame
        .metadata()
        .timestamp()
        .ok_or(WriterError::MissingTimestamp)?;
    if timestamp.resolution() != registered.config.timestamp_resolution()
        || timestamp.offset_seconds() != registered.config.timestamp_offset_seconds()
    {
        return Err(WriterError::TimestampConfigurationMismatch);
    }
    let flags = packet_flags(
        frame.metadata().direction(),
        frame.metadata().fcs(),
        registered.config.fcs(),
    )?;
    Ok((timestamp.ticks(), flags))
}

pub(super) fn section_header(
    report: Option<crate::CollectionReport>,
) -> Result<Vec<u8>, WriterError> {
    let mut output = Vec::with_capacity(28);
    let start = start_block(&mut output, SECTION_HEADER_BLOCK);
    put_u32(&mut output, BYTE_ORDER_MAGIC);
    put_u16(&mut output, 1);
    put_u16(&mut output, 0);
    output.extend_from_slice(&(-1_i64).to_le_bytes());
    if let Some(report) = report {
        let declaration = crate::pcapng_collection::encode(report);
        put_option(&mut output, 1, declaration.as_bytes())?;
        put_option(&mut output, OPTION_END, &[])?;
    }
    finish_block(&mut output, start)?;
    Ok(output)
}

pub(super) fn interface_block_len(config: InterfaceConfig) -> Result<usize, WriterError> {
    let mut length = IDB_FIXED_LENGTH;
    if let Some(identity) = config.linux_interface() {
        let value_len = crate::pcapng_linux_identity::encoded_len(identity);
        let _ = u16::try_from(value_len).map_err(|_| WriterError::LengthOverflow)?;
        length = length
            .checked_add(option_wire_len(value_len)?)
            .ok_or(WriterError::LengthOverflow)?;
    }
    // if_tsresol (1B -> 8B) + opt_endofopt (0B -> 4B)
    length = length
        .checked_add(option_wire_len(1)? + 4)
        .ok_or(WriterError::LengthOverflow)?;
    if config.timestamp_offset_seconds() != 0 {
        length = length
            .checked_add(option_wire_len(8)?)
            .ok_or(WriterError::LengthOverflow)?;
    }
    match config.fcs() {
        FcsStatus::Unknown => {}
        FcsStatus::Absent => {
            length = length
                .checked_add(option_wire_len(1)?)
                .ok_or(WriterError::LengthOverflow)?;
        }
        FcsStatus::Present { length: fcs_len } => {
            fcs_len
                .get()
                .checked_mul(8)
                .ok_or(WriterError::LengthOverflow)?;
            length = length
                .checked_add(option_wire_len(1)?)
                .ok_or(WriterError::LengthOverflow)?;
        }
    }
    let _ = u32::try_from(length).map_err(|_| WriterError::LengthOverflow)?;
    Ok(length)
}

pub(super) fn append_interface_block(
    output: &mut Vec<u8>,
    config: InterfaceConfig,
) -> Result<(), WriterError> {
    output.reserve(interface_block_len(config)?);
    let start = start_block(output, INTERFACE_DESCRIPTION_BLOCK);
    put_u16(output, config.link_type().raw());
    put_u16(output, 0);
    put_u32(output, config.snaplen());

    if let Some(identity) = config.linux_interface() {
        // The standard description option keeps this readable by other tools
        let description = crate::pcapng_linux_identity::encode(identity);
        put_option(output, OPTION_IF_DESCRIPTION, description.as_bytes())?;
    }

    let resolution = if config.timestamp_resolution().radix() == 2 {
        0x80 | config.timestamp_resolution().exponent()
    } else {
        config.timestamp_resolution().exponent()
    };
    put_option(output, OPTION_IF_TSRESOL, &[resolution])?;
    if config.timestamp_offset_seconds() != 0 {
        put_option(
            output,
            OPTION_IF_TSOFFSET,
            &config.timestamp_offset_seconds().to_le_bytes(),
        )?;
    }
    match config.fcs() {
        FcsStatus::Unknown => {}
        FcsStatus::Absent => put_option(output, OPTION_IF_FCSLEN, &[0])?,
        FcsStatus::Present { length } => {
            let bits = length
                .get()
                .checked_mul(8)
                .ok_or(WriterError::LengthOverflow)?;
            put_option(output, OPTION_IF_FCSLEN, &[bits])?;
        }
    }
    put_option(output, OPTION_END, &[])?;
    finish_block(output, start)
}

pub(super) fn packet_block_len(captured_len: usize, has_flags: bool) -> Result<usize, WriterError> {
    let padded = padded_length(captured_len)?;
    let option_length = if has_flags { 12 } else { 0 };
    let total = 12_usize
        .checked_add(EPB_FIXED_BODY_LENGTH)
        .and_then(|length| length.checked_add(padded))
        .and_then(|length| length.checked_add(option_length))
        .ok_or(WriterError::LengthOverflow)?;
    let _ = u32::try_from(total).map_err(|_| WriterError::LengthOverflow)?;
    Ok(total)
}

pub(super) fn append_packet_block(
    output: &mut Vec<u8>,
    interface: u32,
    timestamp: u64,
    bytes: &[u8],
    original_len: u32,
    flags: Option<u32>,
) -> Result<(), WriterError> {
    let padded = padded_length(bytes.len())?;
    let total_usize = packet_block_len(bytes.len(), flags.is_some())?;
    let total = u32::try_from(total_usize).map_err(|_| WriterError::LengthOverflow)?;
    let captured_len = u32::try_from(bytes.len()).map_err(|_| WriterError::LengthOverflow)?;
    let timestamp_high = u32::try_from(timestamp >> 32).map_err(|_| WriterError::LengthOverflow)?;
    let timestamp_low =
        u32::try_from(timestamp & u64::from(u32::MAX)).map_err(|_| WriterError::LengthOverflow)?;

    output.reserve(total_usize);
    let block_start = output.len();
    put_u32(output, ENHANCED_PACKET_BLOCK);
    put_u32(output, total);
    put_u32(output, interface);
    put_u32(output, timestamp_high);
    put_u32(output, timestamp_low);
    put_u32(output, captured_len);
    put_u32(output, original_len);
    output.extend_from_slice(bytes);
    output.resize(block_start + 8 + EPB_FIXED_BODY_LENGTH + padded, 0);
    if let Some(flags) = flags {
        put_option(output, OPTION_EPB_FLAGS, &flags.to_le_bytes())?;
        put_option(output, OPTION_END, &[])?;
    }
    put_u32(output, total);
    Ok(())
}

fn packet_flags(
    direction: Direction,
    packet_fcs: FcsStatus,
    interface_fcs: FcsStatus,
) -> Result<Option<u32>, WriterError> {
    if direction == Direction::Unknown && packet_fcs == interface_fcs {
        return Ok(None);
    }
    let direction_bits = match direction {
        Direction::Unknown => 0,
        Direction::Inbound => 1,
        Direction::Outbound => 2,
    };
    let fcs_length = match packet_fcs {
        FcsStatus::Unknown => 0,
        FcsStatus::Present { length } if length.get() <= EPB_FCS_MAX_BYTES => length.get(),
        FcsStatus::Absent | FcsStatus::Present { .. } => {
            return Err(WriterError::UnrepresentablePacketFlags);
        }
    };
    Ok(Some(direction_bits | (u32::from(fcs_length) << 5)))
}

fn start_block(output: &mut Vec<u8>, block_type: u32) -> usize {
    let start = output.len();
    put_u32(output, block_type);
    put_u32(output, 0);
    start
}

fn finish_block(output: &mut Vec<u8>, start: usize) -> Result<(), WriterError> {
    let total = output
        .len()
        .checked_sub(start)
        .and_then(|length| length.checked_add(4))
        .ok_or(WriterError::LengthOverflow)?;
    let total = u32::try_from(total).map_err(|_| WriterError::LengthOverflow)?;
    let total_bytes = total.to_le_bytes();
    let header_len = output
        .get_mut(start + 4..start + 8)
        .ok_or(WriterError::LengthOverflow)?;
    header_len.copy_from_slice(&total_bytes);
    output.extend_from_slice(&total_bytes);
    Ok(())
}

fn option_wire_len(value_len: usize) -> Result<usize, WriterError> {
    4_usize
        .checked_add(padded_length(value_len)?)
        .ok_or(WriterError::LengthOverflow)
}

fn put_option(output: &mut Vec<u8>, code: u16, value: &[u8]) -> Result<(), WriterError> {
    put_u16(output, code);
    put_u16(
        output,
        u16::try_from(value.len()).map_err(|_| WriterError::LengthOverflow)?,
    );
    output.extend_from_slice(value);
    let padded = padded_length(value.len())?;
    output.resize(
        output
            .len()
            .checked_add(padded.saturating_sub(value.len()))
            .ok_or(WriterError::LengthOverflow)?,
        0,
    );
    Ok(())
}

fn padded_length(length: usize) -> Result<usize, WriterError> {
    length
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or(WriterError::LengthOverflow)
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}
