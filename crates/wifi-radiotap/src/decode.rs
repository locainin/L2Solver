use crate::{
    Channel, DecodeError, MAX_PRESENCE_WORDS, RadiotapFields, RadiotapFlags, RadiotapFrame,
};

const MIN_HEADER_LENGTH: usize = 8;
const FIELD_BITS_MASK: u32 = 0x0fff_ffff;
const TLV_BIT: u32 = 1 << 28;
const RADIOTAP_NAMESPACE_BIT: u32 = 1 << 29;
const VENDOR_NAMESPACE_BIT: u32 = 1 << 30;
const EXT_BIT: u32 = 1 << 31;

/// Decode a radiotap envelope and retain the exact following 802.11 bytes
///
/// # Errors
///
/// Returns [`DecodeError`] when the envelope is truncated, declares an invalid
/// header length, exceeds the presence-word budget, or has an invalid layout
pub fn decode(input: &[u8]) -> Result<RadiotapFrame<'_>, DecodeError> {
    // The fixed prefix must exist before any declared length is trusted
    require(input, 4, "header prefix")?;
    let version = read_u8(input, 0, "version")?;
    if version != 0 {
        return Err(DecodeError::UnsupportedVersion(version));
    }
    let declared = usize::from(read_u16(input, 2, "header length")?);
    if declared < MIN_HEADER_LENGTH {
        return Err(DecodeError::InvalidHeaderLength {
            declared,
            minimum: MIN_HEADER_LENGTH,
        });
    }
    require(input, declared, "declared header")?;

    // Bounding to the declared header once prevents field reads from crossing into the 802.11 payload
    let (header, wifi) = input
        .split_at_checked(declared)
        .ok_or_else(|| DecodeError::truncated("header", declared, input.len()))?;

    let (presence, count, fields_offset) = presence_words(header)?;
    let parsed = parse_fields(header, &presence, count, fields_offset)?;
    Ok(RadiotapFrame::new(
        header,
        wifi,
        parsed.fields,
        parsed.unsupported.is_none(),
        parsed.unsupported,
    ))
}

fn presence_words(header: &[u8]) -> Result<([u32; MAX_PRESENCE_WORDS], usize, usize), DecodeError> {
    let mut words = [0_u32; MAX_PRESENCE_WORDS];
    let mut count = 0_usize;
    let mut offset = 4_usize;
    loop {
        // A hard word limit prevents unbounded extension chains
        if count == MAX_PRESENCE_WORDS {
            return Err(DecodeError::PresenceWordLimit {
                maximum: MAX_PRESENCE_WORDS,
            });
        }
        let word = read_u32(header, offset, "presence word")?;
        let slot = words.get_mut(count).ok_or(DecodeError::PresenceWordLimit {
            maximum: MAX_PRESENCE_WORDS,
        })?;
        *slot = word;
        count += 1;
        offset = offset
            .checked_add(4)
            .ok_or(DecodeError::InvalidFieldLayout { field: 31 })?;
        if word & EXT_BIT == 0 {
            return Ok((words, count, offset));
        }
    }
}

struct ParsedFields {
    fields: RadiotapFields,
    unsupported: Option<u16>,
}

#[derive(Clone, Copy)]
enum Namespace {
    Standard { bit_base: u16 },
    Vendor,
}

fn parse_fields(
    header: &[u8],
    words: &[u32; MAX_PRESENCE_WORDS],
    count: usize,
    mut offset: usize,
) -> Result<ParsedFields, DecodeError> {
    let mut fields = RadiotapFields::new();
    let mut namespace = Namespace::Standard { bit_base: 0 };

    for &word in words.iter().take(count) {
        if let Namespace::Standard { bit_base } = namespace {
            let (updated, next_offset, unsupported) =
                parse_standard_bits(header, offset, word & FIELD_BITS_MASK, bit_base, fields)?;
            fields = updated;
            offset = next_offset;
            if unsupported.is_some() {
                return Ok(ParsedFields {
                    fields,
                    unsupported,
                });
            }
            if word & TLV_BIT != 0 {
                if bit_base != 0 {
                    let field = bit_base
                        .checked_add(28)
                        .ok_or(DecodeError::InvalidFieldLayout { field: u16::MAX })?;
                    return Ok(ParsedFields {
                        fields,
                        unsupported: Some(field),
                    });
                }
                fields = parse_tlvs(header, offset, fields)?;
                return Ok(ParsedFields {
                    fields,
                    unsupported: None,
                });
            }
        }
        // Bits 29 and 30 select the namespace for the next presence word
        let (next_namespace, next_offset) = advance_namespace(header, offset, word, namespace)?;
        namespace = next_namespace;
        offset = next_offset;
    }

    Ok(ParsedFields {
        fields,
        unsupported: None,
    })
}

fn parse_standard_bits(
    header: &[u8],
    mut offset: usize,
    mut mask: u32,
    bit_base: u16,
    mut fields: RadiotapFields,
) -> Result<(RadiotapFields, usize, Option<u16>), DecodeError> {
    // Visit only set bits in ascending order via trailing_zeros
    while mask != 0 {
        let local_bit = u16::try_from(mask.trailing_zeros())
            .map_err(|_| DecodeError::InvalidFieldLayout { field: u16::MAX })?;
        mask &= mask - 1;
        let field = bit_base
            .checked_add(local_bit)
            .ok_or(DecodeError::InvalidFieldLayout { field: u16::MAX })?;
        let Some((alignment, size)) = layout(field) else {
            // An unknown size makes every following field offset uncertain
            return Ok((fields, offset, Some(field)));
        };
        // Radiotap alignment is relative to the start of this header
        offset = align(offset, alignment, field)?;
        let end = offset
            .checked_add(size)
            .ok_or(DecodeError::InvalidFieldLayout { field })?;
        require(header, end, "field")?;
        fields = apply_field(fields, header, offset, field)?;
        offset = end;
    }
    Ok((fields, offset, None))
}

fn advance_namespace(
    header: &[u8],
    offset: usize,
    word: u32,
    current: Namespace,
) -> Result<(Namespace, usize), DecodeError> {
    let to_radiotap = word & RADIOTAP_NAMESPACE_BIT != 0;
    let to_vendor = word & VENDOR_NAMESPACE_BIT != 0;
    if to_radiotap && to_vendor {
        return Err(DecodeError::InvalidFieldLayout { field: 30 });
    }
    if to_vendor {
        // Vendor namespace header: 2-byte aligned [OUI(3), subns(1), skip_length(2)] + vendor data
        let aligned_offset = align(offset, 2, 30)?;
        let data_start = aligned_offset
            .checked_add(6)
            .ok_or(DecodeError::InvalidFieldLayout { field: 30 })?;
        require(header, data_start, "vendor namespace header")?;
        let skip_length = usize::from(read_u16(header, aligned_offset + 4, "vendor skip length")?);
        let next_offset = data_start
            .checked_add(skip_length)
            .ok_or(DecodeError::InvalidFieldLayout { field: 30 })?;
        require(header, next_offset, "vendor namespace payload")?;
        return Ok((Namespace::Vendor, next_offset));
    }
    if to_radiotap {
        return Ok((Namespace::Standard { bit_base: 0 }, offset));
    }
    let next = match current {
        Namespace::Standard { bit_base } => Namespace::Standard {
            bit_base: bit_base
                .checked_add(32)
                .ok_or(DecodeError::InvalidFieldLayout { field: u16::MAX })?,
        },
        Namespace::Vendor => Namespace::Vendor,
    };
    Ok((next, offset))
}

fn parse_tlvs(
    header: &[u8],
    offset: usize,
    mut fields: RadiotapFields,
) -> Result<RadiotapFields, DecodeError> {
    // Radiotap TLVs begin on a 4-byte boundary and continue to the end of the header
    let mut cursor = align(offset, 4, 28)?;
    while cursor < header.len() {
        let value_start = cursor
            .checked_add(4)
            .ok_or(DecodeError::InvalidFieldLayout { field: 28 })?;
        require(header, value_start, "TLV header")?;
        let tlv_type = read_u16(header, cursor, "TLV type")?;
        let tlv_length = usize::from(read_u16(header, cursor + 2, "TLV length")?);
        let value_end = value_start
            .checked_add(tlv_length)
            .ok_or(DecodeError::InvalidFieldLayout { field: 28 })?;
        require(header, value_end, "TLV value")?;
        // Apply known standard fields when a TLV matches their exact fixed size
        if layout(tlv_type).is_some_and(|(_, size)| size == tlv_length) {
            fields = apply_field(fields, header, value_start, tlv_type)?;
        }
        if value_end == header.len() {
            break;
        }
        cursor = align(value_end, 4, 28)?;
        require(header, cursor, "TLV padding")?;
    }
    Ok(fields)
}

const fn layout(field: u16) -> Option<(usize, usize)> {
    match field {
        0 => Some((8, 8)),
        1 | 2 | 5 | 6 | 10 | 11 | 12 | 13 | 16 | 17 | 26 => Some((1, 1)),
        3 | 27 => Some((2, 4)),
        4 | 7 | 8 | 9 | 14 | 15 => Some((2, 2)),
        19 => Some((1, 3)),
        20 => Some((4, 8)),
        21 | 23 | 24 => Some((2, 12)),
        22 => Some((8, 12)),
        25 => Some((2, 6)),
        _ => None,
    }
}

fn apply_field(
    fields: RadiotapFields,
    header: &[u8],
    offset: usize,
    field: u16,
) -> Result<RadiotapFields, DecodeError> {
    // Keep the primary (first-namespace) value when multi-antenna words repeat signal/antenna
    match field {
        0 if fields.tsft().is_none() => Ok(fields.with_tsft(read_u64(header, offset, "TSFT")?)),
        1 if fields.flags().is_none() => {
            Ok(fields.with_flags(RadiotapFlags::new(read_u8(header, offset, "flags")?)))
        }
        2 if fields.rate_500kbps().is_none() => {
            Ok(fields.with_rate_500kbps(read_u8(header, offset, "rate")?))
        }
        3 if fields.channel().is_none() => Ok(fields.with_channel(Channel::new(
            read_u16(header, offset, "channel frequency")?,
            read_u16(header, offset + 2, "channel flags")?,
        ))),
        5 if fields.signal_dbm().is_none() => {
            Ok(fields.with_signal_dbm(read_i8(header, offset, "signal")?))
        }
        6 if fields.noise_dbm().is_none() => {
            Ok(fields.with_noise_dbm(read_i8(header, offset, "noise")?))
        }
        11 if fields.antenna().is_none() => {
            Ok(fields.with_antenna(read_u8(header, offset, "antenna")?))
        }
        14 if fields.rx_flags().is_none() => {
            Ok(fields.with_rx_flags(read_u16(header, offset, "RX flags")?))
        }
        15 if fields.tx_flags().is_none() => {
            Ok(fields.with_tx_flags(read_u16(header, offset, "TX flags")?))
        }
        26 if fields.zero_length_psdu().is_none() => {
            Ok(fields.with_zero_length_psdu(read_u8(header, offset, "zero-length PSDU")?))
        }
        _ => Ok(fields),
    }
}

fn align(offset: usize, alignment: usize, field: u16) -> Result<usize, DecodeError> {
    let remainder = offset % alignment;
    let padding = if remainder == 0 {
        0
    } else {
        alignment - remainder
    };
    offset
        .checked_add(padding)
        .ok_or(DecodeError::InvalidFieldLayout { field })
}

const fn require(bytes: &[u8], needed: usize, context: &'static str) -> Result<(), DecodeError> {
    if bytes.len() < needed {
        return Err(DecodeError::truncated(context, needed, bytes.len()));
    }
    Ok(())
}

fn read_u8(bytes: &[u8], offset: usize, context: &'static str) -> Result<u8, DecodeError> {
    bytes
        .get(offset)
        .copied()
        .ok_or_else(|| DecodeError::truncated(context, offset.saturating_add(1), bytes.len()))
}

fn read_i8(bytes: &[u8], offset: usize, context: &'static str) -> Result<i8, DecodeError> {
    Ok(i8::from_ne_bytes([read_u8(bytes, offset, context)?]))
}

fn read_u16(bytes: &[u8], offset: usize, context: &'static str) -> Result<u16, DecodeError> {
    Ok(u16::from_le_bytes(read_array(bytes, offset, context)?))
}

fn read_u32(bytes: &[u8], offset: usize, context: &'static str) -> Result<u32, DecodeError> {
    Ok(u32::from_le_bytes(read_array(bytes, offset, context)?))
}

fn read_u64(bytes: &[u8], offset: usize, context: &'static str) -> Result<u64, DecodeError> {
    Ok(u64::from_le_bytes(read_array(bytes, offset, context)?))
}

fn read_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<[u8; N], DecodeError> {
    let end = offset
        .checked_add(N)
        .ok_or(DecodeError::InvalidFieldLayout { field: u16::MAX })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| DecodeError::truncated(context, end, bytes.len()))?;
    slice
        .try_into()
        .map_err(|_| DecodeError::InvalidFieldLayout { field: u16::MAX })
}
