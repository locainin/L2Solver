//! End-of-central-directory (EOCD) and ZIP64 record discovery and parsing

use super::super::view::View;
use memchr::memmem::Finder;
use std::{
    io::{Read, Seek},
    sync::LazyLock,
};

const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
// Reuse the searcher's preprocessing across all candidate frames
static EOCD_FINDER: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(EOCD_SIGNATURE));
const ZIP64_EOCD_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";
pub(super) const EOCD_FIXED_SIZE: usize = 22;
pub(super) const ZIP64_LOCATOR_SIZE: usize = 20;
const ZIP64_EOCD_MIN_SIZE: u64 = 44;
pub(super) const MAX_EOCD_COMMENT_SIZE: usize = 65_535;
pub(super) const ZIP64_SCAN_BLOCK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::artifact) struct ParsedEocd {
    pub(super) eocd_offset: usize,
    pub(super) fields: EocdFields,
    pub(super) entry_count: u64,
    pub(super) directory_size: u64,
    pub(super) directory_offset: u64,
    pub(super) zip64_record_offset: Option<usize>,
    pub(super) zip64_checked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::artifact) enum EocdSelection {
    None,
    Unique(ParsedEocd),
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EocdFields {
    pub(super) entries_on_disk: u16,
    pub(super) total_entries: u16,
    pub(super) directory_size: u32,
    pub(super) directory_offset: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Zip64Record {
    pub(super) record_offset: usize,
    pub(super) entry_count: u64,
    pub(super) directory_size: u64,
    pub(super) directory_offset: u64,
}

pub(super) fn find_eocd(bytes: &View<impl Read + Seek>, source: Option<&[u8]>) -> EocdSelection {
    // Frame screening already holds the entire slice. Only a seekable input
    // needs to allocate a tail buffer and charge it to the reader's budget
    let scan_start = bytes
        .len()
        .saturating_sub(EOCD_FIXED_SIZE + MAX_EOCD_COMMENT_SIZE);
    let range = scan_start..bytes.len();
    let owned;
    let tail = if let Some(slice) = source {
        slice.get(range)
    } else {
        owned = bytes.get(range);
        owned.as_deref()
    };
    let Some(scan) = tail.filter(|tail| tail.len() >= EOCD_FIXED_SIZE) else {
        return EocdSelection::None;
    };

    let mut selected = None;
    for relative_offset in EOCD_FINDER.find_iter(scan) {
        let Some(parsed) = parse_eocd_from_scan(bytes, scan, scan_start, relative_offset) else {
            continue;
        };
        if selected.is_some() {
            return EocdSelection::Ambiguous;
        }
        selected = Some(parsed);
    }
    selected.map_or(EocdSelection::None, EocdSelection::Unique)
}

fn parse_eocd_from_scan(
    bytes: &View<impl Read + Seek>,
    scan: &[u8],
    scan_start: usize,
    relative_offset: usize,
) -> Option<ParsedEocd> {
    let offset = scan_start.checked_add(relative_offset)?;
    let header_end = relative_offset.checked_add(EOCD_FIXED_SIZE)?;
    let header = scan.get(relative_offset..header_end)?;
    let comment_size = usize::from(slice_u16_le(header, 20)?);
    let record_end = offset
        .checked_add(EOCD_FIXED_SIZE)
        .and_then(|end| end.checked_add(comment_size))?;
    if record_end != bytes.len() {
        return None;
    }
    let disk_number = slice_u16_le(header, 4)?;
    let directory_disk = slice_u16_le(header, 6)?;
    if disk_number != 0 || directory_disk != 0 {
        return None;
    }
    let fields = EocdFields {
        entries_on_disk: slice_u16_le(header, 8)?,
        total_entries: slice_u16_le(header, 10)?,
        directory_size: slice_u32_le(header, 12)?,
        directory_offset: slice_u32_le(header, 16)?,
    };
    let has_zip64_markers = fields.entries_on_disk == u16::MAX
        || fields.total_entries == u16::MAX
        || fields.directory_size == u32::MAX
        || fields.directory_offset == u32::MAX;
    let (entry_count, directory_size, directory_offset, zip64_record_offset, zip64_checked) =
        if has_zip64_markers {
            let zip64 = find_zip64_eocd_record(bytes, Some((scan, scan_start)), offset)?;
            if (fields.entries_on_disk != u16::MAX
                && u64::from(fields.entries_on_disk) != zip64.entry_count)
                || (fields.total_entries != u16::MAX
                    && u64::from(fields.total_entries) != zip64.entry_count)
            {
                return None;
            }
            let directory_size = if fields.directory_size == u32::MAX {
                zip64.directory_size
            } else {
                u64::from(fields.directory_size)
            };
            let directory_offset = if fields.directory_offset == u32::MAX {
                zip64.directory_offset
            } else {
                u64::from(fields.directory_offset)
            };
            (
                zip64.entry_count,
                directory_size,
                directory_offset,
                Some(zip64.record_offset),
                true,
            )
        } else {
            if fields.entries_on_disk != fields.total_entries {
                return None;
            }
            (
                u64::from(fields.total_entries),
                u64::from(fields.directory_size),
                u64::from(fields.directory_offset),
                None,
                false,
            )
        };
    if directory_offset
        .checked_add(directory_size)
        .is_none_or(|end| end > u64::try_from(offset).unwrap_or(u64::MAX))
    {
        return None;
    }
    Some(ParsedEocd {
        eocd_offset: offset,
        fields,
        entry_count,
        directory_size,
        directory_offset,
        zip64_record_offset,
        zip64_checked,
    })
}

pub(super) fn find_zip64_eocd_record(
    bytes: &View<impl Read + Seek>,
    cached: Option<(&[u8], usize)>,
    eocd_offset: usize,
) -> Option<Zip64Record> {
    let locator_offset = eocd_offset.checked_sub(ZIP64_LOCATOR_SIZE)?;
    let locator = read_array_cached::<ZIP64_LOCATOR_SIZE>(bytes, cached, locator_offset)?;
    if locator.get(..4) != Some(ZIP64_LOCATOR_SIGNATURE.as_slice()) {
        return None;
    }
    let disk_number = slice_u32_le(&locator, 4)?;
    let disk_count = slice_u32_le(&locator, 16)?;
    if disk_number != 0 || disk_count != 1 {
        return None;
    }
    let direct = usize::try_from(slice_u64_le(&locator, 8)?).ok();
    if let Some(record_offset) = direct
        && let Some(record) = parse_zip64_record(bytes, cached, record_offset, locator_offset)
    {
        return Some(record);
    }
    let mut end = locator_offset;
    while end > 0 {
        let start = end.saturating_sub(ZIP64_SCAN_BLOCK_BYTES);
        let scan = bytes.get(start..end)?;
        for relative in memchr::memmem::rfind_iter(&scan, ZIP64_EOCD_SIGNATURE) {
            let offset = start.checked_add(relative)?;
            if let Some(record) =
                parse_zip64_record(bytes, Some((&scan, start)), offset, locator_offset)
            {
                return Some(record);
            }
        }
        if start == 0 {
            break;
        }
        end = start.checked_add(ZIP64_EOCD_SIGNATURE.len() - 1)?;
    }
    None
}

fn parse_zip64_record(
    bytes: &View<impl Read + Seek>,
    cached: Option<(&[u8], usize)>,
    record_offset: usize,
    locator_offset: usize,
) -> Option<Zip64Record> {
    let header = read_array_cached::<56>(bytes, cached, record_offset)?;
    if header.get(..4) != Some(ZIP64_EOCD_SIGNATURE.as_slice()) {
        return None;
    }
    let record_size = slice_u64_le(&header, 4)?;
    if record_size < ZIP64_EOCD_MIN_SIZE {
        return None;
    }
    let record_size = usize::try_from(record_size).ok()?;
    let record_end = record_offset.checked_add(12)?.checked_add(record_size)?;
    if record_end != locator_offset {
        return None;
    }
    let disk_number = slice_u32_le(&header, 16)?;
    let directory_disk = slice_u32_le(&header, 20)?;
    let entries_on_disk = slice_u64_le(&header, 24)?;
    let entry_count = slice_u64_le(&header, 32)?;
    if disk_number != 0 || directory_disk != 0 || entries_on_disk != entry_count {
        return None;
    }
    Some(Zip64Record {
        record_offset,
        entry_count,
        directory_size: slice_u64_le(&header, 40)?,
        directory_offset: slice_u64_le(&header, 48)?,
    })
}

fn read_array_cached<const N: usize>(
    bytes: &View<impl Read + Seek>,
    cached: Option<(&[u8], usize)>,
    offset: usize,
) -> Option<[u8; N]> {
    if let Some((slice, base)) = cached
        && let Some(relative) = offset.checked_sub(base)
        && let Some(end) = relative.checked_add(N)
        && let Some(chunk) = slice.get(relative..end)
    {
        return chunk.try_into().ok();
    }
    bytes.array::<N>(offset)
}

pub(super) fn slice_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let chunk: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(chunk))
}

pub(super) fn slice_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let chunk: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(chunk))
}

pub(super) fn slice_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let chunk: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(chunk))
}

pub(super) fn read_u16(bytes: &View<impl Read + Seek>, offset: usize) -> Option<u16> {
    bytes.array(offset).map(u16::from_le_bytes)
}

pub(super) fn read_u32(bytes: &View<impl Read + Seek>, offset: usize) -> Option<u32> {
    bytes.array(offset).map(u32::from_le_bytes)
}

pub(super) fn read_u64(bytes: &View<impl Read + Seek>, offset: usize) -> Option<u64> {
    bytes.array(offset).map(u64::from_le_bytes)
}
