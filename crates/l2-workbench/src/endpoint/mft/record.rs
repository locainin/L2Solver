use super::model::{MftFileName, MftRecord, MftTimestampSet};
use crate::endpoint::common::{
    EndpointImportError, decode_utf16, error, read_bytes, read_u8, read_u16, read_u32, read_u64,
    source_range,
};

const UPDATE_SEQUENCE_OFFSET: usize = 4;
const UPDATE_SEQUENCE_COUNT_OFFSET: usize = 6;
pub(super) const FILE_RECORD_HEADER_SIZE: usize = 48;
pub(super) const NTFS_SECTOR_SIZE: usize = 512;
const ATTRIBUTE_STANDARD_INFORMATION: u32 = 0x10;
const ATTRIBUTE_FILE_NAME: u32 = 0x30;
const ATTRIBUTE_END: u32 = u32::MAX;

pub(super) fn apply_fixups_in_place(record: &mut [u8]) -> Result<(), EndpointImportError> {
    if read_bytes(record, 0, 4)? != b"FILE" {
        return Err(error("MFT record signature is invalid"));
    }
    let array_offset = usize::from(read_u16(record, UPDATE_SEQUENCE_OFFSET)?);
    let count = usize::from(read_u16(record, UPDATE_SEQUENCE_COUNT_OFFSET)?);
    let first_attribute = usize::from(read_u16(record, 20)?);
    validate_fixup_shape(record.len(), array_offset, count, first_attribute)?;
    let sequence = read_u16(record, array_offset)?;
    for sector_index in 1..count {
        let trailer = sector_index
            .checked_mul(NTFS_SECTOR_SIZE)
            .and_then(|value| value.checked_sub(2))
            .ok_or_else(|| error("MFT update sequence trailer offset overflows"))?;
        if read_u16(record, trailer)? != sequence {
            return Err(error("MFT update sequence trailer does not match"));
        }
        let replacement_offset = array_offset
            .checked_add(
                sector_index
                    .checked_mul(2)
                    .ok_or_else(|| error("MFT update sequence replacement offset overflows"))?,
            )
            .ok_or_else(|| error("MFT update sequence replacement offset overflows"))?;
        let replacement: [u8; 2] = read_bytes(record, replacement_offset, 2)?
            .try_into()
            .map_err(|_| error("MFT update sequence replacement is truncated"))?;
        let target = record
            .get_mut(trailer..trailer + 2)
            .ok_or_else(|| error("MFT update sequence target exceeds record"))?;
        target.copy_from_slice(&replacement);
    }
    Ok(())
}

fn validate_fixup_shape(
    record_size: usize,
    array_offset: usize,
    count: usize,
    first_attribute: usize,
) -> Result<(), EndpointImportError> {
    let array_length = count
        .checked_mul(2)
        .ok_or_else(|| error("MFT update sequence array length overflows"))?;
    let array_end = array_offset
        .checked_add(array_length)
        .ok_or_else(|| error("MFT update sequence array range overflows"))?;
    if count != record_size / NTFS_SECTOR_SIZE + 1
        || array_offset < FILE_RECORD_HEADER_SIZE
        || array_end > record_size
        || array_end > first_attribute
    {
        return Err(error("MFT update sequence array is invalid"));
    }
    Ok(())
}

pub(super) fn parse_record(
    record: &[u8],
    offset: usize,
    source: &str,
) -> Result<MftRecord, EndpointImportError> {
    validate_record_header(record)?;
    let record_number = read_u32(record, 44)?;
    let sequence = u64::from(read_u16(record, 16)?);
    let file_reference = sequence
        .checked_shl(48)
        .and_then(|prefix| prefix.checked_add(u64::from(record_number)))
        .ok_or_else(|| error("MFT file reference number overflows"))?;
    let mut parsed = ParsedAttributes::default();
    parse_attributes(record, source, offset, &mut parsed)?;
    let differs = timestamps_differ(parsed.standard_information.as_ref(), &parsed.file_names);
    Ok(MftRecord {
        record_number,
        file_reference,
        base_file_reference: read_u64(record, 32)?,
        flags: read_u16(record, 22)?,
        standard_information: parsed.standard_information,
        file_names: parsed.file_names,
        timestamps_differ_from_file_name: differs,
        source_range: source_range(source, offset, record.len())?,
        standard_information_range: parsed.standard_information_range,
    })
}

fn validate_record_header(record: &[u8]) -> Result<(), EndpointImportError> {
    if read_bytes(record, 0, 4)? != b"FILE" {
        return Err(error("MFT record signature is invalid"));
    }
    let first_attribute = usize::from(read_u16(record, 20)?);
    let bytes_in_use = usize::try_from(read_u32(record, 24)?)
        .map_err(|_| error("MFT bytes-in-use value exceeds the platform limit"))?;
    let bytes_allocated = usize::try_from(read_u32(record, 28)?)
        .map_err(|_| error("MFT allocated size exceeds the platform limit"))?;
    if bytes_allocated != record.len()
        || first_attribute < FILE_RECORD_HEADER_SIZE
        || !first_attribute.is_multiple_of(8)
        || bytes_in_use > record.len()
        || first_attribute
            .checked_add(4)
            .is_none_or(|end| end > bytes_in_use)
    {
        return Err(error("MFT record header sizes are inconsistent"));
    }
    Ok(())
}

#[derive(Default)]
struct ParsedAttributes {
    standard_information: Option<MftTimestampSet>,
    standard_information_range: Option<crate::evidence::SourceRange>,
    file_names: Vec<MftFileName>,
}

fn parse_attributes(
    record: &[u8],
    source: &str,
    record_offset: usize,
    parsed: &mut ParsedAttributes,
) -> Result<(), EndpointImportError> {
    let mut cursor = usize::from(read_u16(record, 20)?);
    let end = usize::try_from(read_u32(record, 24)?)
        .map_err(|_| error("MFT bytes-in-use value exceeds the platform limit"))?;
    // Bound all attribute reads to bytes_in_use so slack bytes cannot be parsed as attributes
    let active = read_bytes(record, 0, end)?;
    let mut terminated = false;
    while cursor < end {
        let attribute_type = read_u32(active, cursor)?;
        if attribute_type == ATTRIBUTE_END {
            terminated = true;
            break;
        }
        let length = usize::try_from(read_u32(active, cursor + 4)?)
            .map_err(|_| error("MFT attribute length exceeds the platform limit"))?;
        validate_attribute(active, cursor, length)?;
        parse_known_attribute(
            active,
            source,
            record_offset,
            cursor,
            length,
            attribute_type,
            parsed,
        )?;
        cursor = cursor
            .checked_add(length)
            .ok_or_else(|| error("MFT attribute offset overflows"))?;
    }
    if !terminated {
        return Err(error("MFT attribute end marker is missing"));
    }
    Ok(())
}

fn validate_attribute(
    record: &[u8],
    offset: usize,
    length: usize,
) -> Result<(), EndpointImportError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| error("MFT attribute range overflows"))?;
    if length < 16 || end > record.len() {
        return Err(error("MFT attribute range or length is invalid"));
    }
    // Attribute name length is a single byte (UTF-16 code units); name_offset starts at +10
    let name_length = usize::from(read_u8(record, offset + 9)?);
    if name_length > 0 {
        let name_offset = usize::from(read_u16(record, offset + 10)?);
        let name_bytes = name_length
            .checked_mul(2)
            .ok_or_else(|| error("MFT attribute name length overflows"))?;
        let name_end = name_offset
            .checked_add(name_bytes)
            .ok_or_else(|| error("MFT attribute name range overflows"))?;
        if name_offset < 16 || name_end > length {
            return Err(error("MFT attribute name range is invalid"));
        }
    }
    Ok(())
}

fn parse_known_attribute(
    record: &[u8],
    source: &str,
    record_offset: usize,
    offset: usize,
    length: usize,
    attribute_type: u32,
    parsed: &mut ParsedAttributes,
) -> Result<(), EndpointImportError> {
    if !matches!(
        attribute_type,
        ATTRIBUTE_STANDARD_INFORMATION | ATTRIBUTE_FILE_NAME
    ) {
        return Ok(());
    }
    if length < 24 {
        return Err(error("MFT resident attribute header is truncated"));
    }
    if read_bytes(record, offset + 8, 1)? != [0] {
        return Err(error("nonresident MFT timestamp attribute is unsupported"));
    }
    let value_length = usize::try_from(read_u32(record, offset + 16)?)
        .map_err(|_| error("MFT resident value length exceeds the platform limit"))?;
    let value_offset = usize::from(read_u16(record, offset + 20)?);
    let value = resident_value(record, offset, length, value_offset, value_length)?;
    if attribute_type == ATTRIBUTE_STANDARD_INFORMATION {
        store_standard_information(source, record_offset, offset, length, value, parsed)
    } else {
        parse_filename_attribute(source, record_offset, offset, length, value, parsed)
    }
}

fn resident_value(
    record: &[u8],
    attribute_offset: usize,
    attribute_length: usize,
    value_offset: usize,
    value_length: usize,
) -> Result<&[u8], EndpointImportError> {
    if value_offset < 24 {
        return Err(error("MFT resident attribute value offset is invalid"));
    }
    let relative_end = value_offset
        .checked_add(value_length)
        .ok_or_else(|| error("MFT resident attribute value range overflows"))?;
    if relative_end > attribute_length {
        return Err(error("MFT resident attribute value exceeds its attribute"));
    }
    read_bytes(record, attribute_offset + value_offset, value_length)
}

fn store_standard_information(
    source: &str,
    record_offset: usize,
    offset: usize,
    length: usize,
    value: &[u8],
    parsed: &mut ParsedAttributes,
) -> Result<(), EndpointImportError> {
    if value.len() < 32 || parsed.standard_information.is_some() {
        return Err(error(
            "MFT standard-information value is duplicated or truncated",
        ));
    }
    parsed.standard_information = Some(read_timestamps(value, 0)?);
    parsed.standard_information_range = Some(source_range(source, record_offset + offset, length)?);
    Ok(())
}

fn parse_filename_attribute(
    source: &str,
    record_offset: usize,
    offset: usize,
    length: usize,
    value: &[u8],
    parsed: &mut ParsedAttributes,
) -> Result<(), EndpointImportError> {
    if value.len() < 66 {
        return Err(error("MFT file-name value is truncated"));
    }
    let name_length = usize::from(read_u8(value, 64)?);
    let namespace = read_u8(value, 65)?;
    let name_bytes = name_length
        .checked_mul(2)
        .ok_or_else(|| error("MFT filename length overflows"))?;
    let encoded_name = read_bytes(value, 66, name_bytes)?;
    let name = decode_utf16(encoded_name, "MFT filename")?;
    parsed.file_names.push(MftFileName {
        parent_file_reference: read_u64(value, 0)?,
        name,
        namespace,
        timestamps: read_timestamps(value, 8)?,
        source_range: source_range(source, record_offset + offset, length)?,
    });
    Ok(())
}

fn read_timestamps(bytes: &[u8], offset: usize) -> Result<MftTimestampSet, EndpointImportError> {
    Ok(MftTimestampSet {
        creation: read_u64(bytes, offset)?,
        modified: read_u64(bytes, offset + 8)?,
        record_changed: read_u64(bytes, offset + 16)?,
        accessed: read_u64(bytes, offset + 24)?,
    })
}

fn timestamps_differ(
    standard_information: Option<&MftTimestampSet>,
    file_names: &[MftFileName],
) -> bool {
    standard_information.is_some_and(|standard| {
        file_names.iter().any(|file_name| {
            standard.creation != file_name.timestamps.creation
                || standard.modified != file_name.timestamps.modified
                || standard.record_changed != file_name.timestamps.record_changed
                || standard.accessed != file_name.timestamps.accessed
        })
    })
}

#[cfg(test)]
#[path = "../../../tests/endpoint/unit_extracted/mft.rs"]
mod tests;
