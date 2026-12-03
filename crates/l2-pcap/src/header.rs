//! Classic PCAP global and per-record header decoding

use crate::{Error, FcsStatus, LinkType};

pub const GLOBAL_HEADER_LENGTH: usize = 24;
pub const RECORD_HEADER_LENGTH: usize = 16;

// The P bit separates the R bit from the remaining reserved bits
const RESERVED_LINK_BITS: u32 = 0x0bff_0000;
const FCS_LENGTH_PRESENT: u32 = 0x0400_0000;

#[derive(Clone, Copy)]
pub enum ByteOrder {
    Little,
    Big,
}

#[derive(Clone, Copy)]
pub struct GlobalHeader {
    pub byte_order: ByteOrder,
    pub nanosecond_timestamps: bool,
    pub link_type: LinkType,
    pub fcs: FcsStatus,
    pub snaplen: u32,
}

pub fn field<const LENGTH: usize>(bytes: &[u8], offset: usize) -> Result<[u8; LENGTH], Error> {
    let Some(source) = bytes
        .get(offset..)
        .and_then(|remaining| remaining.get(..LENGTH))
    else {
        return Err(Error::InvalidHeaderLayout);
    };
    let mut value = [0; LENGTH];
    value.copy_from_slice(source);
    Ok(value)
}

pub const fn decode_u16(bytes: [u8; 2], byte_order: ByteOrder) -> u16 {
    match byte_order {
        ByteOrder::Little => u16::from_le_bytes(bytes),
        ByteOrder::Big => u16::from_be_bytes(bytes),
    }
}

pub const fn decode_u32(bytes: [u8; 4], byte_order: ByteOrder) -> u32 {
    match byte_order {
        ByteOrder::Little => u32::from_le_bytes(bytes),
        ByteOrder::Big => u32::from_be_bytes(bytes),
    }
}

pub fn parse_global_header(bytes: &[u8; GLOBAL_HEADER_LENGTH]) -> Result<GlobalHeader, Error> {
    let magic = field::<4>(bytes, 0)?;
    let (byte_order, nanosecond_timestamps) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (ByteOrder::Little, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (ByteOrder::Big, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (ByteOrder::Little, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (ByteOrder::Big, true),
        [0x0a, 0x0d, 0x0d, 0x0a] => return Err(Error::UnsupportedFormat { name: "PCAPNG" }),
        _ => return Err(Error::UnsupportedMagic { magic }),
    };

    let major = decode_u16(field::<2>(bytes, 4)?, byte_order);
    let minor = decode_u16(field::<2>(bytes, 6)?, byte_order);
    if major != 2 || minor != 4 {
        return Err(Error::UnsupportedVersion { major, minor });
    }

    // Reserved words are deliberately ignored as required by the savefile specification
    let snaplen = decode_u32(field::<4>(bytes, 16)?, byte_order);
    if snaplen == 0 {
        return Err(Error::InvalidSnaplen { snaplen });
    }

    let network = decode_u32(field::<4>(bytes, 20)?, byte_order);
    if network & RESERVED_LINK_BITS != 0 {
        return Err(Error::UnsupportedLinkMetadata { value: network });
    }
    let [fcs_byte, _, link_high, link_low] = network.to_be_bytes();
    let link_type = LinkType::from_raw(u16::from_be_bytes([link_high, link_low]));
    let fcs = if network & FCS_LENGTH_PRESENT == 0 {
        FcsStatus::Unknown
    } else {
        // The length nibble counts 16-bit words rather than bytes
        let length = (fcs_byte >> 4) * 2;
        if length == 0 {
            FcsStatus::Absent
        } else {
            FcsStatus::present(length)?
        }
    };

    Ok(GlobalHeader {
        byte_order,
        nanosecond_timestamps,
        link_type,
        fcs,
        snaplen,
    })
}
