//! PCAPNG block framing and section validation

use std::io::Read;

use crate::{
    Error, MAX_BLOCK_LENGTH,
    header::{ByteOrder, decode_u16, decode_u32, field},
    pcapng_options::{OptionScope, visit_options},
    reader::{read_exact_counted, read_optional_header},
};

pub const SECTION_HEADER_BLOCK: u32 = 0x0a0d_0d0a;
pub const INTERFACE_DESCRIPTION_BLOCK: u32 = 1;
pub const PACKET_BLOCK: u32 = 2;
pub const SIMPLE_PACKET_BLOCK: u32 = 3;
pub const INTERFACE_STATISTICS_BLOCK: u32 = 5;
pub const ENHANCED_PACKET_BLOCK: u32 = 6;
pub const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
pub const GENERAL_HEADER_LENGTH: usize = 8;
pub const SECTION_PREFIX_LENGTH: usize = 12;
pub const SECTION_HEADER_MIN_LENGTH: usize = 28;
pub const INTERFACE_DESCRIPTION_MIN_LENGTH: usize = 20;
pub const PACKET_BLOCK_MIN_LENGTH: usize = 32;
pub const ENHANCED_PACKET_MIN_LENGTH: usize = 32;
pub const SIMPLE_PACKET_MIN_LENGTH: usize = 16;
pub const BLOCK_TRAILER_LENGTH: usize = 4;

#[derive(Clone, Copy)]
pub struct Block {
    pub kind: u32,
    pub order: ByteOrder,
    pub length: usize,
}

pub fn invalid_block_length(block_type: u32, length: usize) -> Error {
    Error::InvalidBlockLength {
        block_type,
        length: u32::try_from(length).unwrap_or(u32::MAX),
    }
}

/// Validate the fixed section header and its option list before use
pub fn parse_section_header(
    bytes: &[u8],
    order: ByteOrder,
) -> Result<(Option<u64>, Option<crate::CollectionReport>), Error> {
    if bytes.len() < SECTION_HEADER_MIN_LENGTH {
        return Err(invalid_block_length(SECTION_HEADER_BLOCK, bytes.len()));
    }
    let byte_order_magic = read_u32(bytes, 8, order)?;
    if byte_order_magic != BYTE_ORDER_MAGIC {
        return Err(Error::InvalidByteOrderMagic {
            magic: byte_order_magic,
        });
    }
    let major = read_u16(bytes, 12, order)?;
    let minor = read_u16(bytes, 14, order)?;
    if major != 1 || !matches!(minor, 0 | 2) {
        return Err(Error::UnsupportedPcapNgVersion { major, minor });
    }
    let section_length = read_i64(bytes, 16, order)?;
    let remaining = if section_length == -1 {
        None
    } else if section_length < 0 || section_length % 4 != 0 {
        return Err(Error::InvalidSectionLength {
            length: section_length,
        });
    } else {
        Some(section_length.unsigned_abs())
    };
    let body_end = bytes
        .len()
        .checked_sub(BLOCK_TRAILER_LENGTH)
        .ok_or_else(|| invalid_block_length(SECTION_HEADER_BLOCK, bytes.len()))?;
    let mut report = None;
    visit_options(
        SECTION_HEADER_BLOCK,
        bytes.get(24..body_end).ok_or(Error::InvalidHeaderLayout)?,
        OptionScope::Section,
        order,
        |code, value| {
            if code == 1
                && let Some(parsed) = crate::pcapng_collection::decode(value)?
                && report.replace(parsed).is_some()
            {
                return Err(Error::InvalidCollectionReport);
            }
            Ok(())
        },
    )?;
    Ok((remaining, report))
}

pub fn read_u16(bytes: &[u8], offset: usize, order: ByteOrder) -> Result<u16, Error> {
    Ok(decode_u16(field::<2>(bytes, offset)?, order))
}

pub fn read_u32(bytes: &[u8], offset: usize, order: ByteOrder) -> Result<u32, Error> {
    Ok(decode_u32(field::<4>(bytes, offset)?, order))
}

pub fn read_i64(bytes: &[u8], offset: usize, order: ByteOrder) -> Result<i64, Error> {
    let value = field::<8>(bytes, offset)?;
    Ok(match order {
        ByteOrder::Little => i64::from_le_bytes(value),
        ByteOrder::Big => i64::from_be_bytes(value),
    })
}

pub fn read_u64(bytes: &[u8], offset: usize, order: ByteOrder) -> Result<u64, Error> {
    let value = field::<8>(bytes, offset)?;
    Ok(match order {
        ByteOrder::Little => u64::from_le_bytes(value),
        ByteOrder::Big => u64::from_be_bytes(value),
    })
}

/// Header information decoded before a block body is allocated
#[derive(Clone, Copy)]
struct BlockHeader {
    header: [u8; GENERAL_HEADER_LENGTH],
    order: ByteOrder,
    prefix_length: usize,
    declared_length: u32,
    block_type: u32,
}

const BLOCK_BUFFER_RETAIN_LIMIT: usize = 256 * 1024;

/// Read one complete block into a reusable buffer while checking its size before allocation
pub fn read_block_into<R: Read>(
    reader: &mut R,
    input_bytes: &mut u64,
    current_order: Option<ByteOrder>,
    max_input_bytes: u64,
    record_limit: Option<(u32, u32)>,
    section_remaining: Option<u64>,
    bytes: &mut Vec<u8>,
) -> Result<Option<Block>, Error> {
    let Some(block_header) = read_block_header(
        reader,
        input_bytes,
        current_order,
        max_input_bytes,
        section_remaining,
    )?
    else {
        return Ok(None);
    };
    let BlockHeader {
        header,
        order,
        prefix_length,
        declared_length,
        block_type,
    } = block_header;
    if let Some((records_read, limit)) = record_limit
        && matches!(
            block_type,
            PACKET_BLOCK | ENHANCED_PACKET_BLOCK | SIMPLE_PACKET_BLOCK
        )
        && records_read >= limit
    {
        return Err(Error::RecordLimitExceeded { limit });
    }
    let declared_length_usize =
        usize::try_from(declared_length).map_err(|_| Error::LengthOverflow {
            length: declared_length,
        })?;
    let remaining = declared_length_usize - prefix_length;
    let attempted = input_bytes
        .checked_add(u64::try_from(remaining).unwrap_or(u64::MAX))
        .ok_or(Error::InputLimitExceeded {
            attempted: u64::MAX,
            limit: max_input_bytes,
        })?;
    if attempted > max_input_bytes {
        return Err(Error::InputLimitExceeded {
            attempted,
            limit: max_input_bytes,
        });
    }

    prepare_block_buffer(bytes, header, order, prefix_length, declared_length_usize)?;
    let body = bytes
        .get_mut(prefix_length..declared_length_usize)
        .ok_or(Error::InvalidHeaderLayout)?;
    read_exact_counted(
        reader,
        body,
        input_bytes,
        "PCAPNG block body",
        max_input_bytes,
    )?;
    let trailing = read_u32(bytes, declared_length_usize - BLOCK_TRAILER_LENGTH, order)?;
    if trailing != declared_length {
        return Err(Error::BlockLengthMismatch {
            block_type,
            declared: declared_length,
            trailing,
        });
    }
    Ok(Some(Block {
        kind: block_type,
        order,
        length: declared_length_usize,
    }))
}

fn prepare_block_buffer(
    bytes: &mut Vec<u8>,
    header: [u8; GENERAL_HEADER_LENGTH],
    order: ByteOrder,
    prefix_length: usize,
    declared_length: usize,
) -> Result<(), Error> {
    // Retain initialized length up to the cap to avoid zero-filling every block
    if bytes.capacity() > BLOCK_BUFFER_RETAIN_LIMIT && declared_length <= BLOCK_BUFFER_RETAIN_LIMIT
    {
        bytes.truncate(BLOCK_BUFFER_RETAIN_LIMIT);
        bytes.shrink_to(BLOCK_BUFFER_RETAIN_LIMIT);
    }
    if bytes.len() < declared_length {
        bytes.resize(declared_length, 0);
    }
    bytes
        .get_mut(..GENERAL_HEADER_LENGTH)
        .ok_or(Error::InvalidHeaderLayout)?
        .copy_from_slice(&header);
    if prefix_length == SECTION_PREFIX_LENGTH {
        // The magic was read separately to identify the section byte order
        let magic = match order {
            ByteOrder::Little => BYTE_ORDER_MAGIC.to_le_bytes(),
            ByteOrder::Big => BYTE_ORDER_MAGIC.to_be_bytes(),
        };
        bytes
            .get_mut(GENERAL_HEADER_LENGTH..SECTION_PREFIX_LENGTH)
            .ok_or(Error::InvalidHeaderLayout)?
            .copy_from_slice(&magic);
    }
    Ok(())
}

fn read_block_header<R: Read>(
    reader: &mut R,
    input_bytes: &mut u64,
    current_order: Option<ByteOrder>,
    max_input_bytes: u64,
    section_remaining: Option<u64>,
) -> Result<Option<BlockHeader>, Error> {
    // No valid block fits in a nonempty remainder smaller than a block header and trailer
    if let Some(remaining @ 1..12) = section_remaining {
        return Err(Error::SectionEndedEarly { remaining });
    }
    let Some(header) =
        read_optional_header(reader, input_bytes, max_input_bytes, "PCAPNG block header")?
    else {
        if let Some(remaining @ 1..) = section_remaining {
            return Err(Error::SectionEndedEarly { remaining });
        }
        return Ok(None);
    };
    let is_section_header = header[..4] == SECTION_HEADER_BLOCK.to_be_bytes();
    // A finite section ends only at its declared boundary
    match (section_remaining, is_section_header) {
        (Some(remaining @ 1..), true) => return Err(Error::SectionEndedEarly { remaining }),
        (Some(0), false) => return Err(Error::SectionHeaderExpected),
        _ => {}
    }
    let (order, prefix_length) = if is_section_header {
        let mut magic = [0; 4];
        read_exact_counted(
            reader,
            &mut magic,
            input_bytes,
            "PCAPNG byte-order magic",
            max_input_bytes,
        )?;
        let order = match magic {
            [0x4d, 0x3c, 0x2b, 0x1a] => ByteOrder::Little,
            [0x1a, 0x2b, 0x3c, 0x4d] => ByteOrder::Big,
            _ => {
                return Err(Error::InvalidByteOrderMagic {
                    magic: u32::from_be_bytes(magic),
                });
            }
        };
        (order, SECTION_PREFIX_LENGTH)
    } else {
        let order = current_order.ok_or(Error::SectionHeaderRequired)?;
        (order, GENERAL_HEADER_LENGTH)
    };
    let declared_length = read_u32(&header, 4, order)?;
    let block_type = if is_section_header {
        SECTION_HEADER_BLOCK
    } else {
        read_u32(&header, 0, order)?
    };
    validate_block_length(block_type, declared_length)?;
    // Check the section limit before allocating or reading the block body
    if let Some(remaining) = section_remaining
        && !is_section_header
        && u64::from(declared_length) > remaining
    {
        return Err(Error::BlockExceedsSection {
            block_type,
            length: declared_length,
            remaining,
        });
    }
    Ok(Some(BlockHeader {
        header,
        order,
        prefix_length,
        declared_length,
        block_type,
    }))
}

fn validate_block_length(block_type: u32, length: u32) -> Result<(), Error> {
    if length < 12 {
        return Err(Error::InvalidBlockLength { block_type, length });
    }
    if !length.is_multiple_of(4) {
        return Err(Error::BlockLengthNotAligned { block_type, length });
    }
    let length_usize = usize::try_from(length).unwrap_or(usize::MAX);
    // Reject impossibly short section headers before the magic word is mistaken for a trailer
    if block_type == SECTION_HEADER_BLOCK && length_usize < SECTION_HEADER_MIN_LENGTH {
        return Err(Error::InvalidBlockLength { block_type, length });
    }
    if length_usize > MAX_BLOCK_LENGTH {
        return Err(Error::BlockLengthExceeded {
            block_type,
            length,
            limit: MAX_BLOCK_LENGTH,
        });
    }
    Ok(())
}
