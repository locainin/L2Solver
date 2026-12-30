//! Member layout checks, data-descriptor validation, and bounded member extraction

use super::super::model::{
    ZipArtifactEntry, ZipArtifactEntryMetadata, ZipArtifactError, ZipArtifactLimits,
    ZipArtifactOmissionReason, ZipArtifactReport, ZipEntryDataFailure, ZipReadError,
};
use super::super::view::View;
use super::api::record_omission;
use super::eocd::{read_u16, read_u32, read_u64, slice_u16_le, slice_u32_le};
use crc32fast::hash as crc32;
use flate2::read::DeflateDecoder;
use std::io::{Read, Seek};
use zip::{ZipArchive, ZipReadOptions};

const STORED_METHOD: u16 = 0;
const DEFLATE_METHOD: u16 = 8;
const BZIP2_METHOD: u16 = 12;
const LZMA_METHOD: u16 = 14;

// Only one decoder is active. Charge its peak scratch separately from output
// LZMA needs at most the expanded length in history and 6 MiB of probabilities
const fn decoder_workspace(method: u16, expanded: u64) -> u64 {
    match method {
        DEFLATE_METHOD => 32 * 1024,
        BZIP2_METHOD => 5 << 20,
        LZMA_METHOD => expanded.saturating_add(7 << 20),
        _ => 0,
    }
}

pub(super) struct MemberLayout {
    pub(super) range: std::ops::Range<u64>,
    pub(super) failure: Option<ZipEntryDataFailure>,
    pub(super) has_descriptor: bool,
    pub(super) data_end: u64,
}

pub(super) fn planned_member_outputs(
    entries: &[ZipArtifactEntryMetadata],
    limits: ZipArtifactLimits,
    mut remaining: Option<usize>,
) -> Result<(usize, u64), ZipReadError> {
    let mut total = 0_usize;
    let mut scratch = 0;
    for metadata in entries {
        if omission_reason(metadata, limits, total, remaining).is_some() {
            continue;
        }
        let bytes = usize::try_from(metadata.expanded_size)
            .map_err(|_| ZipReadError::Format(ZipArtifactError::InvalidArchive))?;
        total += bytes;
        scratch = scratch.max(decoder_workspace(
            metadata.compression_method,
            metadata.expanded_size,
        ));
        if let Some(remaining) = &mut remaining {
            *remaining -= bytes;
        }
    }
    Ok((total, scratch))
}

pub(super) fn inspect_member(
    selected: (&mut ZipArchive<impl Read + Seek>, usize),
    metadata: ZipArtifactEntryMetadata,
    structural_failure: Option<ZipEntryDataFailure>,
    limits: ZipArtifactLimits,
    report: &mut ZipArtifactReport,
    operation_budget_remaining: &mut Option<&mut usize>,
) -> Result<(), ZipArtifactError> {
    let operation_remaining = operation_budget_remaining.as_deref().copied();
    if let Some(reason) = omission_reason(
        &metadata,
        limits,
        report.expanded_work_byte_count,
        operation_remaining,
    ) {
        record_omission(report, reason, 1)?;
        report.entries.push(ZipArtifactEntry {
            metadata,
            content: None,
            omission: Some(reason),
        });
        return Ok(());
    }

    let work_bytes =
        usize::try_from(metadata.expanded_size).map_err(|_| ZipArtifactError::InvalidArchive)?;
    // Charge before extraction so a failed member stays charged
    report.expanded_work_byte_count += work_bytes;
    if let Some(remaining) = operation_budget_remaining.as_deref_mut() {
        *remaining -= work_bytes;
    }
    let (content, omission) = match extract_entry(selected, &metadata, structural_failure) {
        Ok(expanded) => {
            report.expanded_byte_count += expanded.len();
            report.extracted_entry_count += 1;
            (Some(expanded), None)
        }
        Err(failure) => {
            // Member data errors stay local so later directory entries can still be read
            let reason = ZipArtifactOmissionReason::EntryDataFailure {
                index: metadata.index,
                failure,
            };
            record_omission(report, reason, 1)?;
            (None, Some(reason))
        }
    };
    report.entries.push(ZipArtifactEntry {
        metadata,
        content,
        omission,
    });
    Ok(())
}

pub(super) fn member_layout(
    bytes: &View<impl Read + Seek>,
    metadata: &ZipArtifactEntryMetadata,
    directory_start: u64,
) -> Option<MemberLayout> {
    let header_start = usize::try_from(metadata.local_header_offset).ok()?;
    let header_end = header_start.checked_add(30)?;
    // Read the complete 30-byte fixed local header in one view access
    let header = bytes.array::<30>(header_start)?;
    if header.get(..4) != Some(b"PK\x03\x04".as_slice()) {
        return None;
    }
    let flags = slice_u16_le(&header, 6)?;
    let local_compressed_size = slice_u32_le(&header, 18)?;
    let local_expanded_size = slice_u32_le(&header, 22)?;
    let name_length = usize::from(slice_u16_le(&header, 26)?);
    let extra_length = usize::from(slice_u16_le(&header, 28)?);
    let extra_start = header_end.checked_add(name_length)?;
    let data_start = extra_start.checked_add(extra_length)?;
    let data_end = data_start.checked_add(usize::try_from(metadata.compressed_size).ok()?)?;
    let data_end_u64 = u64::try_from(data_end).ok()?;
    if data_end_u64 > directory_start {
        return None;
    }
    let has_descriptor = flags & (1 << 3) != 0;
    let mut end = data_end;
    let mut failure = None;

    if has_descriptor {
        let zip64 = local_compressed_size == u32::MAX
            || local_expanded_size == u32::MAX
            || metadata.compressed_size > u64::from(u32::MAX)
            || metadata.expanded_size > u64::from(u32::MAX)
            || local_extra_has_zip64(bytes, extra_start, extra_length);
        let (descriptor_end, descriptor_failure) =
            descriptor_boundary(bytes, data_end, metadata, zip64);
        end = descriptor_end;
        failure = descriptor_failure;
        if u64::try_from(end).ok()? > directory_start {
            end = usize::try_from(directory_start).ok()?;
            failure = Some(ZipEntryDataFailure::DataDescriptorMismatch);
        }
    }

    Some(MemberLayout {
        range: u64::try_from(header_start).ok()?..u64::try_from(end).ok()?,
        failure,
        has_descriptor,
        data_end: data_end_u64,
    })
}

fn local_extra_has_zip64(bytes: &View<impl Read + Seek>, mut offset: usize, length: usize) -> bool {
    let Some(extra_end) = offset.checked_add(length) else {
        return false;
    };
    while offset < extra_end {
        let Some(field_id) = read_u16(bytes, offset) else {
            return false;
        };
        let Some(field_length) = read_u16(bytes, offset.saturating_add(2)).map(usize::from) else {
            return false;
        };
        if field_id == 0x0001 {
            return true;
        }
        let Some(next) = offset
            .checked_add(4)
            .and_then(|field| field.checked_add(field_length))
        else {
            return false;
        };
        if next > extra_end {
            return false;
        }
        offset = next;
    }
    false
}

fn descriptor_boundary(
    bytes: &View<impl Read + Seek>,
    offset: usize,
    metadata: &ZipArtifactEntryMetadata,
    zip64: bool,
) -> (usize, Option<ZipEntryDataFailure>) {
    let has_signature = read_u32(bytes, offset) == Some(0x0807_4b50);
    let unsigned_match = descriptor_matches(bytes, offset, metadata, zip64, false);
    let signed_match = if has_signature {
        descriptor_matches(bytes, offset, metadata, zip64, true)
    } else {
        None
    };
    let (length, failure) = match (unsigned_match, signed_match) {
        (Some(unsigned_end), None) => (unsigned_end.saturating_sub(offset), None),
        (None, Some(signed_end)) => (signed_end.saturating_sub(offset), None),
        (Some(unsigned_end), Some(signed_end)) => (
            unsigned_end.max(signed_end).saturating_sub(offset),
            Some(ZipEntryDataFailure::DataDescriptorMismatch),
        ),
        (None, None) => {
            let length = match (zip64, has_signature) {
                (false, false) => 12,
                (false, true) => 16,
                (true, false) => 20,
                (true, true) => 24,
            };
            (length, Some(ZipEntryDataFailure::DataDescriptorMismatch))
        }
    };
    let end = offset
        .checked_add(length)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    (end, failure)
}

fn descriptor_matches(
    bytes: &View<impl Read + Seek>,
    offset: usize,
    metadata: &ZipArtifactEntryMetadata,
    zip64: bool,
    signed: bool,
) -> Option<usize> {
    if signed && read_u32(bytes, offset)? != 0x0807_4b50 {
        return None;
    }
    let fields = offset.checked_add(if signed { 4 } else { 0 })?;
    let crc32 = read_u32(bytes, fields)?;
    if crc32 != metadata.crc32 {
        return None;
    }
    let size_fields = fields.checked_add(4)?;
    let (compressed_size, expanded_size, length) = if zip64 {
        (
            read_u64(bytes, size_fields)?,
            read_u64(bytes, size_fields.checked_add(8)?)?,
            if signed { 24 } else { 20 },
        )
    } else {
        (
            u64::from(read_u32(bytes, size_fields)?),
            u64::from(read_u32(bytes, size_fields.checked_add(4)?)?),
            if signed { 16 } else { 12 },
        )
    };
    if compressed_size != metadata.compressed_size || expanded_size != metadata.expanded_size {
        return None;
    }
    offset.checked_add(length)
}

pub(super) fn flag_overlaps(
    ranges: &mut [(std::ops::Range<u64>, usize, bool, u64)],
    failures: &mut [Option<ZipEntryDataFailure>],
) {
    ranges.sort_unstable_by_key(|(range, _, _, _)| (range.start, range.end));
    for left_index in 0..ranges.len() {
        let Some((left_range, left_entry, left_has_descriptor, left_data_end)) =
            ranges.get(left_index)
        else {
            continue;
        };
        for (right_range, right_entry, right_has_descriptor, _) in ranges
            .iter()
            .skip(left_index.saturating_add(1))
            .take_while(|(range, _, _, _)| range.start < left_range.end)
        {
            // Check across ordinal views, including aliasing empty file headers
            if right_range.start < *left_data_end {
                for ordinal in [*left_entry, *right_entry] {
                    if let Some(slot) = failures.get_mut(ordinal) {
                        slot.get_or_insert(ZipEntryDataFailure::OverlappingEntry);
                    }
                }
                continue;
            }
            let descriptor_involved = *left_has_descriptor || *right_has_descriptor;
            let left_starts_before_right_ends = left_range.start < right_range.end;
            let right_starts_before_left_ends = right_range.start < left_range.end;
            if descriptor_involved && left_starts_before_right_ends && right_starts_before_left_ends
            {
                if *left_has_descriptor && let Some(failure) = failures.get_mut(*left_entry) {
                    failure.get_or_insert(ZipEntryDataFailure::DataDescriptorOverlap);
                }
                if *right_has_descriptor && let Some(failure) = failures.get_mut(*right_entry) {
                    failure.get_or_insert(ZipEntryDataFailure::DataDescriptorOverlap);
                }
            }
        }
    }
}

pub(super) fn archive_entry_metadata(
    selected: (&mut ZipArchive<impl Read + Seek>, usize),
    index: usize,
) -> Result<ZipArtifactEntryMetadata, ZipArtifactError> {
    let (archive, slot) = selected;
    let file = archive
        .by_index_data(slot)
        .map_err(|_| ZipArtifactError::InvalidArchive)?;
    // Keep the path as raw metadata and never use it to create a filesystem location
    let mut raw_name = Vec::new();
    raw_name
        .try_reserve_exact(file.name_raw().len())
        .map_err(|_| ZipArtifactError::AllocationFailure)?;
    raw_name.extend_from_slice(file.name_raw());
    Ok(ZipArtifactEntryMetadata {
        index,
        raw_name,
        is_directory: file.is_dir(),
        compression_method: file.compression().into_compression().as_u16(),
        encrypted: file.encrypted(),
        compressed_size: file.compressed_size(),
        expanded_size: file.size(),
        crc32: file.crc32(),
        local_header_offset: file.header_start(),
        unix_mode: file.unix_mode(),
    })
}

const fn is_supported_method(method: u16) -> bool {
    matches!(
        method,
        STORED_METHOD | DEFLATE_METHOD | BZIP2_METHOD | LZMA_METHOD
    )
}

fn omission_reason(
    metadata: &ZipArtifactEntryMetadata,
    limits: ZipArtifactLimits,
    expanded_work_so_far: usize,
    operation_remaining: Option<usize>,
) -> Option<ZipArtifactOmissionReason> {
    if metadata.encrypted {
        return Some(ZipArtifactOmissionReason::Encrypted);
    }
    // Preserve the feature omission reason before considering the byte budgets
    if !is_supported_method(metadata.compression_method) {
        return Some(ZipArtifactOmissionReason::UnsupportedCompression {
            method: metadata.compression_method,
        });
    }
    if metadata.expanded_size > usize_as_u64(limits.max_entry_expanded_bytes) {
        return Some(ZipArtifactOmissionReason::EntryExpandedByteLimit);
    }
    let remaining_total = limits.max_total_expanded_bytes - expanded_work_so_far;
    if operation_remaining.is_some_and(|remaining| {
        remaining <= remaining_total && metadata.expanded_size > usize_as_u64(remaining)
    }) {
        return Some(ZipArtifactOmissionReason::OperationExpandedByteLimit);
    }
    if metadata.expanded_size > usize_as_u64(remaining_total) {
        return Some(ZipArtifactOmissionReason::TotalExpandedByteLimit);
    }
    None
}

fn extract_entry(
    selected: (&mut ZipArchive<impl Read + Seek>, usize),
    metadata: &ZipArtifactEntryMetadata,
    structural_failure: Option<ZipEntryDataFailure>,
) -> Result<Vec<u8>, ZipEntryDataFailure> {
    let (archive, index) = selected;
    let expanded_size =
        usize::try_from(metadata.expanded_size).map_err(|_| ZipEntryDataFailure::SizeMismatch)?;

    // Validate this member independently so one inconsistent header does not hide later evidence
    let validated = archive
        .by_index_with_options(
            index,
            ZipReadOptions::new().enforce_header_consistency(true),
        )
        .map_err(|_| ZipEntryDataFailure::InvalidEntryHeader)?;
    drop(validated);
    if let Some(failure) = structural_failure {
        return Err(failure);
    }

    let bytes = match metadata.compression_method {
        STORED_METHOD => {
            if metadata.compressed_size != metadata.expanded_size {
                return Err(ZipEntryDataFailure::SizeMismatch);
            }
            let mut file = archive
                .by_index_raw(index)
                .map_err(|_| ZipEntryDataFailure::InvalidEntryHeader)?;
            read_exact_expanded(&mut file, expanded_size)?
        }
        DEFLATE_METHOD => {
            let file = archive
                .by_index_raw(index)
                .map_err(|_| ZipEntryDataFailure::InvalidEntryHeader)?;
            let mut decoder = DeflateDecoder::new(file);
            // Decoder read errors identify a malformed compressed stream
            let expanded =
                read_exact_expanded(&mut decoder, expanded_size).map_err(compressed_failure)?;
            // A valid deflate stream must consume the complete compressed member
            if decoder.total_in() != metadata.compressed_size {
                return Err(ZipEntryDataFailure::SizeMismatch);
            }
            expanded
        }
        BZIP2_METHOD => {
            let file = archive
                .by_index_raw(index)
                .map_err(|_| ZipEntryDataFailure::InvalidEntryHeader)?;
            let mut decoder = bzip2::read::BzDecoder::new(file);
            let expanded =
                read_exact_expanded(&mut decoder, expanded_size).map_err(compressed_failure)?;
            if decoder.total_in() != metadata.compressed_size {
                return Err(ZipEntryDataFailure::SizeMismatch);
            }
            expanded
        }
        LZMA_METHOD => {
            let file = archive
                .by_index_raw(index)
                .map_err(|_| ZipEntryDataFailure::InvalidEntryHeader)?;
            let end_marker = file.flags().as_u16() & 2 != 0;
            read_lzma(file, expanded_size, end_marker)?
        }
        _ => return Err(ZipEntryDataFailure::InvalidEntryHeader),
    };

    if crc32(&bytes) != metadata.crc32 {
        return Err(ZipEntryDataFailure::CrcMismatch);
    }
    Ok(bytes)
}

const fn compressed_failure(error: ZipEntryDataFailure) -> ZipEntryDataFailure {
    match error {
        ZipEntryDataFailure::ReadFailure => ZipEntryDataFailure::DecompressionFailure,
        other => other,
    }
}

fn read_lzma(
    mut file: impl Read,
    size: usize,
    end_marker: bool,
) -> Result<Vec<u8>, ZipEntryDataFailure> {
    use ZipEntryDataFailure::{DecompressionFailure, SizeMismatch};
    // ZIP method 14 stores version, properties length, coder byte and dictionary
    // The member has no preset history so a larger dictionary cannot be used
    let mut header = [0; 9];
    file.read_exact(&mut header)
        .map_err(|_| DecompressionFailure)?;
    let [_, _, 5, 0, props, a, b, c, d] = header else {
        return Err(DecompressionFailure);
    };
    let dict = u32::from_le_bytes([a, b, c, d]).min(u32::try_from(size).map_err(|_| SizeMismatch)?);
    // With bit 1 set the decoder must observe the explicit end marker, even
    // for empty members. The output reader always enforces the declared size
    let limit = if end_marker {
        u64::MAX
    } else {
        u64::try_from(size).map_err(|_| SizeMismatch)?
    };
    let mut decoder = lzma_rust2::LzmaReader::new_with_props(file, limit, props, dict, None)
        .map_err(|_| DecompressionFailure)?;
    let expanded = read_exact_expanded(&mut decoder, size).map_err(compressed_failure)?;
    let (mut file, buffered) = decoder.into_parts();
    if !buffered.is_empty() || file.read(&mut [0]).map_err(|_| DecompressionFailure)? != 0 {
        return Err(SizeMismatch);
    }
    Ok(expanded)
}

fn read_exact_expanded<R: Read>(
    reader: &mut R,
    expanded_size: usize,
) -> Result<Vec<u8>, ZipEntryDataFailure> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(expanded_size)
        .map_err(|_| ZipEntryDataFailure::AllocationFailure)?;
    let mut remaining = expanded_size;
    let mut buffer = [0_u8; 8_192];

    while remaining > 0 {
        let request = remaining.min(buffer.len());
        let chunk = buffer
            .get_mut(..request)
            .ok_or(ZipEntryDataFailure::SizeMismatch)?;
        let count = reader
            .read(chunk)
            .map_err(|_| ZipEntryDataFailure::ReadFailure)?;
        if count == 0 {
            return Err(ZipEntryDataFailure::SizeMismatch);
        }
        let bytes = buffer
            .get(..count)
            .ok_or(ZipEntryDataFailure::SizeMismatch)?;
        output.extend_from_slice(bytes);
        remaining -= count;
    }

    // Probe once after the declared output length to detect understated size metadata
    let mut trailing_byte = [0_u8; 1];
    if reader
        .read(&mut trailing_byte)
        .map_err(|_| ZipEntryDataFailure::ReadFailure)?
        > 0
    {
        return Err(ZipEntryDataFailure::SizeMismatch);
    }
    Ok(output)
}

fn usize_as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
