//! Central directory validation, reader patching, and archive preparation

mod ordinal;
use super::super::model::{ZipArtifactEntryMetadata, ZipArtifactError, ZipEntryDataFailure};
use super::super::view::{Patch, Reader, View};
use super::eocd::{
    EocdFields, ParsedEocd, find_zip64_eocd_record, read_u16, read_u32, slice_u16_le, slice_u32_le,
};
use super::members::{archive_entry_metadata, flag_overlaps, member_layout};
use ordinal::Directory;
use std::io::{Read, Seek};
use zip::ZipArchive;
use zip::read::{ArchiveOffset, Config};

const CENTRAL_FILE_HEADER_SIGNATURE: u32 = 0x0201_4b50;
const CENTRAL_DIGITAL_SIGNATURE: u32 = 0x0505_4b50;
const CENTRAL_ARCHIVE_EXTRA_SIGNATURE: u32 = 0x0806_4b50;
const CENTRAL_FILE_HEADER_SIZE: usize = 46;

pub(super) struct PreparedArchive<'a, R> {
    pub(super) archive: Directory<'a, R>,
    pub(super) metadata_entries: Vec<ZipArtifactEntryMetadata>,
    pub(super) member_failures: Vec<Option<ZipEntryDataFailure>>,
}

#[derive(Clone, Copy)]
pub(super) struct DirectoryLayout {
    pub(super) start: u64,
    pub(super) size: u64,
    pub(super) relative_offset: u64,
    pub(super) eocd_offset: usize,
    pub(super) eocd_fields: EocdFields,
    pub(super) zip64_record_offset: Option<usize>,
}

pub(super) fn prepare_archive<R: Read + Seek>(
    bytes: &View<R>,
    entry_count: usize,
    directory: DirectoryLayout,
) -> Result<PreparedArchive<'_, R>, ZipArtifactError> {
    let patches = normalized_reader_patches(bytes, directory)?;
    // The checked directory already fixes the archive prefix, avoiding a full-source search
    let archive_offset = directory
        .start
        .checked_sub(directory.relative_offset)
        .ok_or(ZipArtifactError::InvalidArchive)?;
    let config = Config {
        archive_offset: ArchiveOffset::Known(archive_offset),
    };
    let mut archive = ZipArchive::with_config(config, Reader::new(bytes, patches))
        .map_err(|_| ZipArtifactError::InvalidArchive)?;
    // On the name-indexed path use the library's structural check up front
    // An ordinal view instead checks all member ranges together below
    if archive.len() == entry_count
        && archive
            .has_overlapping_entries()
            .map_err(|_| ZipArtifactError::InvalidArchive)?
    {
        return Err(ZipArtifactError::InvalidArchive);
    }
    let mut archive = Directory::new(bytes, archive, directory, entry_count)?;
    let directory_start = directory.start;
    let mut metadata_entries = Vec::new();
    metadata_entries
        .try_reserve_exact(entry_count)
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    for index in 0..entry_count {
        let mut metadata = archive_entry_metadata(archive.select(index)?, index)?;
        if let Some(name) = archive.original_name(index)? {
            metadata.raw_name = name;
        }
        metadata_entries.push(metadata);
    }
    let mut member_failures = Vec::new();
    member_failures
        .try_reserve_exact(entry_count)
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    member_failures.resize(entry_count, None);
    let mut member_ranges = Vec::new();
    member_ranges
        .try_reserve_exact(entry_count)
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    for (index, metadata) in metadata_entries.iter().enumerate() {
        let Some(layout) = member_layout(bytes, metadata, directory_start) else {
            *member_failures
                .get_mut(index)
                .ok_or(ZipArtifactError::InvalidArchive)? =
                Some(ZipEntryDataFailure::InvalidEntryHeader);
            continue;
        };
        if let Some(failure) = layout.failure {
            let slot = member_failures
                .get_mut(index)
                .ok_or(ZipArtifactError::InvalidArchive)?;
            *slot = Some(failure);
        }
        member_ranges.push((layout.range, index, layout.has_descriptor, layout.data_end));
    }
    flag_overlaps(&mut member_ranges, &mut member_failures);
    Ok(PreparedArchive {
        archive,
        metadata_entries,
        member_failures,
    })
}

pub(super) fn declared_directory_layout(
    bytes: &View<impl Read + Seek>,
    parsed: ParsedEocd,
    entry_count: usize,
) -> Result<DirectoryLayout, ZipArtifactError> {
    let eocd_offset = parsed.eocd_offset;
    let size = parsed.directory_size;
    let relative_offset = parsed.directory_offset;
    let optional_zip64 = if parsed.zip64_checked {
        parsed.zip64_record_offset
    } else {
        find_zip64_eocd_record(bytes, None, eocd_offset).map(|record| record.record_offset)
    };
    if size == 0 {
        let end = optional_zip64.unwrap_or(eocd_offset);
        let start = u64::try_from(end).map_err(|_| ZipArtifactError::InvalidArchive)?;
        validate_central_directory(bytes, start, size, entry_count)?;
        return Ok(DirectoryLayout {
            start,
            size,
            relative_offset,
            eocd_offset,
            eocd_fields: parsed.fields,
            zip64_record_offset: optional_zip64,
        });
    }
    let candidate_ends = [
        (eocd_offset, None),
        (optional_zip64.unwrap_or(eocd_offset), optional_zip64),
    ];
    let mut selected = None;
    for (candidate_index, (end, zip64_record_offset)) in candidate_ends.into_iter().enumerate() {
        if candidate_index == 1 && zip64_record_offset.is_none() {
            continue;
        }
        let Some(start) = u64::try_from(end)
            .ok()
            .and_then(|end| end.checked_sub(size))
        else {
            continue;
        };
        if validate_central_directory(bytes, start, size, entry_count).is_err() {
            continue;
        }
        if selected.is_some() {
            return Err(ZipArtifactError::InvalidArchive);
        }
        selected = Some(DirectoryLayout {
            start,
            size,
            relative_offset,
            eocd_offset,
            eocd_fields: parsed.fields,
            zip64_record_offset,
        });
    }
    selected.ok_or(ZipArtifactError::InvalidArchive)
}

fn validate_central_directory(
    bytes: &View<impl Read + Seek>,
    directory_start: u64,
    directory_size: u64,
    expected_entries: usize,
) -> Result<(), ZipArtifactError> {
    let start = usize::try_from(directory_start).map_err(|_| ZipArtifactError::InvalidArchive)?;
    let size = usize::try_from(directory_size).map_err(|_| ZipArtifactError::InvalidArchive)?;
    let end = start
        .checked_add(size)
        .filter(|end| *end <= bytes.len())
        .ok_or(ZipArtifactError::InvalidArchive)?;
    let mut cursor = start;
    let mut observed_entries = 0_usize;

    // Walk record boundaries so signature-like bytes inside names and comments cannot affect the count
    while cursor < end {
        let (signature, record_size) = if end - cursor >= 34 {
            // Read signature and central file header length fields in one view access
            let header = bytes
                .array::<34>(cursor)
                .ok_or(ZipArtifactError::InvalidArchive)?;
            let signature = slice_u32_le(&header, 0).ok_or(ZipArtifactError::InvalidArchive)?;
            let record_size = match signature {
                CENTRAL_FILE_HEADER_SIGNATURE => {
                    observed_entries = observed_entries
                        .checked_add(1)
                        .ok_or(ZipArtifactError::InvalidArchive)?;
                    central_file_header_size_from_slice(&header)?
                }
                CENTRAL_DIGITAL_SIGNATURE => {
                    let payload = usize::from(
                        slice_u16_le(&header, 4).ok_or(ZipArtifactError::InvalidArchive)?,
                    );
                    6_usize
                        .checked_add(payload)
                        .ok_or(ZipArtifactError::InvalidArchive)?
                }
                CENTRAL_ARCHIVE_EXTRA_SIGNATURE => {
                    // The archive-extra record is optional, singular, and precedes all member headers
                    if cursor != start {
                        return Err(ZipArtifactError::InvalidArchive);
                    }
                    let payload = usize::try_from(
                        slice_u32_le(&header, 4).ok_or(ZipArtifactError::InvalidArchive)?,
                    )
                    .map_err(|_| ZipArtifactError::InvalidArchive)?;
                    8_usize
                        .checked_add(payload)
                        .ok_or(ZipArtifactError::InvalidArchive)?
                }
                _ => return Err(ZipArtifactError::InvalidArchive),
            };
            (signature, record_size)
        } else {
            let signature = read_u32(bytes, cursor).ok_or(ZipArtifactError::InvalidArchive)?;
            let record_size = match signature {
                CENTRAL_DIGITAL_SIGNATURE => {
                    central_variable_record_size(bytes, cursor, 6, 4, false)?
                }
                CENTRAL_ARCHIVE_EXTRA_SIGNATURE => {
                    if cursor != start {
                        return Err(ZipArtifactError::InvalidArchive);
                    }
                    central_variable_record_size(bytes, cursor, 8, 4, true)?
                }
                _ => return Err(ZipArtifactError::InvalidArchive),
            };
            (signature, record_size)
        };
        let next = cursor
            .checked_add(record_size)
            .filter(|next| *next <= end)
            .ok_or(ZipArtifactError::InvalidArchive)?;
        if signature == CENTRAL_DIGITAL_SIGNATURE && next != end {
            return Err(ZipArtifactError::InvalidArchive);
        }
        cursor = next;
    }

    if cursor != end || observed_entries != expected_entries {
        return Err(ZipArtifactError::InvalidArchive);
    }
    Ok(())
}

fn central_file_header_size_from_slice(header: &[u8; 34]) -> Result<usize, ZipArtifactError> {
    let name_length =
        usize::from(slice_u16_le(header, 28).ok_or(ZipArtifactError::InvalidArchive)?);
    let extra_length =
        usize::from(slice_u16_le(header, 30).ok_or(ZipArtifactError::InvalidArchive)?);
    let comment_length =
        usize::from(slice_u16_le(header, 32).ok_or(ZipArtifactError::InvalidArchive)?);
    CENTRAL_FILE_HEADER_SIZE
        .checked_add(name_length)
        .and_then(|size| size.checked_add(extra_length))
        .and_then(|size| size.checked_add(comment_length))
        .ok_or(ZipArtifactError::InvalidArchive)
}

fn central_variable_record_size(
    bytes: &View<impl Read + Seek>,
    offset: usize,
    fixed_size: usize,
    length_offset: usize,
    wide_length: bool,
) -> Result<usize, ZipArtifactError> {
    let field_offset = offset
        .checked_add(length_offset)
        .ok_or(ZipArtifactError::InvalidArchive)?;
    let payload_size = if wide_length {
        read_u32(bytes, field_offset).map(|length| usize::try_from(length).ok())
    } else {
        read_u16(bytes, field_offset).map(|length| Some(usize::from(length)))
    }
    .flatten()
    .ok_or(ZipArtifactError::InvalidArchive)?;
    fixed_size
        .checked_add(payload_size)
        .ok_or(ZipArtifactError::InvalidArchive)
}

fn normalized_reader_patches(
    bytes: &View<impl Read + Seek>,
    directory: DirectoryLayout,
) -> Result<Vec<Patch>, ZipArtifactError> {
    let start = usize::try_from(directory.start).map_err(|_| ZipArtifactError::InvalidArchive)?;
    if read_u32(bytes, start) != Some(CENTRAL_ARCHIVE_EXTRA_SIGNATURE) {
        return Ok(Vec::new());
    }
    let extra_size = u64::try_from(central_variable_record_size(bytes, start, 8, 4, true)?)
        .map_err(|_| ZipArtifactError::InvalidArchive)?;
    let size = directory
        .size
        .checked_sub(extra_size)
        .ok_or(ZipArtifactError::InvalidArchive)?;
    let offset = directory
        .relative_offset
        .checked_add(extra_size)
        .ok_or(ZipArtifactError::InvalidArchive)?;
    let fields = directory.eocd_fields;
    let mut patches = Vec::new();
    patches
        .try_reserve_exact(4)
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    if fields.directory_size != u32::MAX {
        patches.push(Patch {
            offset: directory.eocd_offset + 12,
            bytes: u32::try_from(size)
                .map_err(|_| ZipArtifactError::InvalidArchive)?
                .to_le_bytes()
                .to_vec(),
        });
    }
    if fields.directory_offset != u32::MAX {
        patches.push(Patch {
            offset: directory.eocd_offset + 16,
            bytes: u32::try_from(offset)
                .map_err(|_| ZipArtifactError::InvalidArchive)?
                .to_le_bytes()
                .to_vec(),
        });
    }
    if let Some(record_offset) = directory.zip64_record_offset {
        patches.push(Patch {
            offset: record_offset + 40,
            bytes: size.to_le_bytes().to_vec(),
        });
        patches.push(Patch {
            offset: record_offset + 48,
            bytes: offset.to_le_bytes().to_vec(),
        });
    }
    Ok(patches)
}
