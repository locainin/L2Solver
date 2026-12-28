//! Packet-block decoding for the bounded PCAPNG reader

use l2_capture::{
    CaptureLocator, CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus,
    FrameError, MAX_FRAME_LENGTH, TimestampSource,
};

use crate::{
    Error,
    header::ByteOrder,
    pcapng_blocks::{
        BLOCK_TRAILER_LENGTH, ENHANCED_PACKET_BLOCK, ENHANCED_PACKET_MIN_LENGTH, PACKET_BLOCK,
        PACKET_BLOCK_MIN_LENGTH, SIMPLE_PACKET_BLOCK, SIMPLE_PACKET_MIN_LENGTH,
        invalid_block_length, read_u16, read_u32, read_u64,
    },
    pcapng_model::InterfaceDescription,
    pcapng_options::{OptionScope, padded_length, visit_options},
};

const PACKET_DATA_START: usize = 28;
const SIMPLE_PACKET_DATA_START: usize = 12;

#[derive(Clone, Copy)]
struct PacketFields {
    block_type: u32,
    timestamp_ticks: u64,
    captured_length: u32,
    original_length: u32,
}

pub struct DecodedPacketBlock {
    pub frame: CapturedFrame,
    pub drops_count: u16,
}

pub struct DecodedPacket {
    pub frame: CapturedFrame,
    pub drops_count: Option<u64>,
}

/// Decode one Enhanced Packet Block against the interfaces in the active section
pub fn decode_enhanced_packet(
    bytes: &[u8],
    order: ByteOrder,
    section: u32,
    interfaces: &[InterfaceDescription],
    block_offset: u64,
    packet_bytes: &mut Vec<u8>,
) -> Result<DecodedPacket, Error> {
    if bytes.len() < ENHANCED_PACKET_MIN_LENGTH {
        return Err(invalid_block_length(ENHANCED_PACKET_BLOCK, bytes.len()));
    }
    let interface_index = read_u32(bytes, 8, order)?;
    let interface = interface(interfaces, section, interface_index)?;
    let fields = read_timestamped_fields(ENHANCED_PACKET_BLOCK, bytes, order)?;
    decode_packet(bytes, order, interface, block_offset, fields, packet_bytes)
}

/// Decode one obsolete Packet Block using the active section's interface table
pub fn decode_packet_block(
    bytes: &[u8],
    order: ByteOrder,
    section: u32,
    interfaces: &[InterfaceDescription],
    block_offset: u64,
    packet_bytes: &mut Vec<u8>,
) -> Result<DecodedPacketBlock, Error> {
    if bytes.len() < PACKET_BLOCK_MIN_LENGTH {
        return Err(invalid_block_length(PACKET_BLOCK, bytes.len()));
    }
    let interface_index = u32::from(read_u16(bytes, 8, order)?);
    let drops_count = read_u16(bytes, 10, order)?;
    let interface = interface(interfaces, section, interface_index)?;
    let fields = read_timestamped_fields(PACKET_BLOCK, bytes, order)?;
    let decoded = decode_packet(bytes, order, interface, block_offset, fields, packet_bytes)?;
    Ok(DecodedPacketBlock {
        frame: decoded.frame,
        drops_count,
    })
}

fn read_timestamped_fields(
    block_type: u32,
    bytes: &[u8],
    order: ByteOrder,
) -> Result<PacketFields, Error> {
    let timestamp_high = read_u32(bytes, 12, order)?;
    let timestamp_low = read_u32(bytes, 16, order)?;
    // High word precedes low word in both section byte orders
    let timestamp_ticks = (u64::from(timestamp_high) << 32) | u64::from(timestamp_low);
    Ok(PacketFields {
        block_type,
        timestamp_ticks,
        captured_length: read_u32(bytes, 20, order)?,
        original_length: read_u32(bytes, 24, order)?,
    })
}

fn interface(
    interfaces: &[InterfaceDescription],
    section: u32,
    interface_index: u32,
) -> Result<&InterfaceDescription, Error> {
    interfaces
        .get(
            usize::try_from(interface_index).map_err(|_| Error::UnknownInterface {
                section,
                index: interface_index,
            })?,
        )
        .ok_or(Error::UnknownInterface {
            section,
            index: interface_index,
        })
}

#[inline]
fn decode_packet(
    bytes: &[u8],
    order: ByteOrder,
    interface: &InterfaceDescription,
    block_offset: u64,
    packet: PacketFields,
    packet_bytes: &mut Vec<u8>,
) -> Result<DecodedPacket, Error> {
    validate_packet_lengths(
        packet.captured_length,
        packet.original_length,
        interface.snaplen,
    )?;
    let captured_length =
        usize::try_from(packet.captured_length).map_err(|_| Error::LengthOverflow {
            length: packet.captured_length,
        })?;
    let (data_end, body_end) = packet_bounds(packet.block_type, bytes, captured_length)?;
    let mut raw_flags: Option<u32> = None;
    let mut drops_count: Option<u64> = None;
    if data_end != body_end {
        let option_scope = if packet.block_type == PACKET_BLOCK {
            OptionScope::PacketBlock
        } else {
            OptionScope::EnhancedPacket
        };
        visit_options(
            packet.block_type,
            bytes
                .get(data_end..body_end)
                .ok_or(Error::InvalidHeaderLayout)?,
            option_scope,
            order,
            |code, value| {
                if code == 2 {
                    raw_flags = Some(read_u32(value, 0, order)?);
                } else if code == 4 && packet.block_type == ENHANCED_PACKET_BLOCK {
                    // Option 4 carries epb_dropcount only on enhanced packets
                    drops_count = Some(read_u64(value, 0, order)?);
                }
                Ok(())
            },
        )?;
    }
    let (direction, fcs) = match raw_flags {
        Some(flags) => decode_packet_flags(flags)?,
        None => (
            Direction::Unknown,
            interface.fcs_status().map_err(Error::from)?,
        ),
    };
    let timestamp = CaptureTimestamp::new(
        packet.timestamp_ticks,
        interface.timestamp_resolution,
        interface.timestamp_offset_seconds,
        TimestampSource::CaptureFile,
    );
    let frame = build_captured_frame(
        bytes,
        packet_bytes,
        PACKET_DATA_START,
        captured_length,
        interface,
        packet.original_length,
        block_offset,
        packet.block_type,
        Some(timestamp),
        direction,
        fcs,
    )?;
    Ok(DecodedPacket { frame, drops_count })
}

fn packet_bounds(
    block_type: u32,
    bytes: &[u8],
    captured_length: usize,
) -> Result<(usize, usize), Error> {
    let data_end = PACKET_DATA_START
        .checked_add(padded_length(captured_length)?)
        .ok_or_else(|| invalid_block_length(block_type, bytes.len()))?;
    let body_end = bytes
        .len()
        .checked_sub(BLOCK_TRAILER_LENGTH)
        .ok_or_else(|| invalid_block_length(block_type, bytes.len()))?;
    if data_end > body_end {
        return Err(invalid_block_length(block_type, bytes.len()));
    }
    Ok((data_end, body_end))
}

/// Decode one Simple Packet Block using its section's implicit interface
pub fn decode_simple_packet(
    bytes: &[u8],
    order: ByteOrder,
    interfaces: &[InterfaceDescription],
    block_offset: u64,
    packet_bytes: &mut Vec<u8>,
) -> Result<CapturedFrame, Error> {
    if bytes.len() < SIMPLE_PACKET_MIN_LENGTH {
        return Err(invalid_block_length(SIMPLE_PACKET_BLOCK, bytes.len()));
    }
    let Some(interface) = interfaces.first() else {
        return Err(Error::SimplePacketWithoutInterface);
    };
    let original_length = read_u32(bytes, 8, order)?;
    let captured_length = if interface.snaplen == 0 {
        original_length
    } else {
        original_length.min(interface.snaplen)
    };
    validate_packet_lengths(captured_length, original_length, interface.snaplen)?;
    let captured_length = usize::try_from(captured_length).map_err(|_| Error::LengthOverflow {
        length: captured_length,
    })?;
    let data_end = SIMPLE_PACKET_DATA_START
        .checked_add(padded_length(captured_length)?)
        .ok_or_else(|| invalid_block_length(SIMPLE_PACKET_BLOCK, bytes.len()))?;
    let body_end = bytes
        .len()
        .checked_sub(BLOCK_TRAILER_LENGTH)
        .ok_or_else(|| invalid_block_length(SIMPLE_PACKET_BLOCK, bytes.len()))?;
    if data_end != body_end {
        return Err(invalid_block_length(SIMPLE_PACKET_BLOCK, bytes.len()));
    }
    build_captured_frame(
        bytes,
        packet_bytes,
        SIMPLE_PACKET_DATA_START,
        captured_length,
        interface,
        original_length,
        block_offset,
        SIMPLE_PACKET_BLOCK,
        None,
        Direction::Unknown,
        interface.fcs_status().map_err(Error::from)?,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper unifies EPB, PB, and SPB frame metadata construction"
)]
#[inline]
fn build_captured_frame(
    bytes: &[u8],
    packet_bytes: &mut Vec<u8>,
    data_start: usize,
    captured_length: usize,
    interface: &InterfaceDescription,
    original_length: u32,
    block_offset: u64,
    block_type: u32,
    timestamp: Option<CaptureTimestamp>,
    direction: Direction,
    fcs: FcsStatus,
) -> Result<CapturedFrame, Error> {
    let data_end = data_start
        .checked_add(captured_length)
        .ok_or(Error::InvalidHeaderLayout)?;
    let payload = bytes
        .get(data_start..data_end)
        .ok_or(Error::InvalidHeaderLayout)?;
    packet_bytes.clear();
    packet_bytes.extend_from_slice(payload);
    let data_offset = block_offset
        .checked_add(u64::try_from(data_start).map_err(|_| Error::InvalidHeaderLayout)?)
        .ok_or(Error::InvalidHeaderLayout)?;
    let metadata = CaptureMetadata::new(
        interface.id,
        original_length,
        Some(CaptureLocator::PcapNg {
            block_offset,
            data_offset,
            block_type,
        }),
        timestamp,
        direction,
        None,
        fcs,
    )
    .with_link_type(interface.link_type);
    let metadata = match interface.linux_interface() {
        Some(identity) => metadata.with_linux_interface(identity),
        None => metadata,
    };
    CapturedFrame::new(std::mem::take(packet_bytes), metadata).map_err(Error::from)
}

fn validate_packet_lengths(
    captured_length: u32,
    original_length: u32,
    snaplen: u32,
) -> Result<(), Error> {
    if captured_length > u32::try_from(MAX_FRAME_LENGTH).unwrap_or(u32::MAX) {
        return Err(Error::Frame(FrameError::FrameTooLong {
            length: usize::try_from(captured_length).unwrap_or(usize::MAX),
            max: MAX_FRAME_LENGTH,
        }));
    }
    if snaplen != 0 && captured_length > snaplen {
        return Err(Error::InvalidCapturedLength {
            captured: captured_length,
            snaplen,
        });
    }
    if original_length < captured_length {
        return Err(Error::InvalidOriginalLength {
            captured: captured_length,
            original: original_length,
        });
    }
    Ok(())
}

fn decode_packet_flags(flags: u32) -> Result<(Direction, FcsStatus), Error> {
    // Reject reserved bits 9..=15 (0xfe00) and undefined reception types 5..=7
    if flags & 0x0000_fe00 != 0 || ((flags >> 2) & 0x07) > 4 {
        return Err(Error::InvalidPacketFlags { flags });
    }
    let direction = match flags & 0x03 {
        0 => Direction::Unknown,
        1 => Direction::Inbound,
        2 => Direction::Outbound,
        _ => return Err(Error::InvalidPacketFlags { flags }),
    };
    let fcs_length =
        u8::try_from((flags >> 5) & 0x0f).map_err(|_| Error::InvalidPacketFlags { flags })?;
    // An EPB flags option overrides interface FCS; zero means unavailable
    let fcs = if fcs_length == 0 {
        FcsStatus::Unknown
    } else {
        FcsStatus::present(fcs_length).map_err(Error::from)?
    };
    Ok((direction, fcs))
}
