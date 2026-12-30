//! Public slice and seekable-reader entrypoints for bounded ZIP inspection

use super::super::admission::ZipAdmission;
use super::super::model::{
    ZipArtifactError, ZipArtifactLimits, ZipArtifactOmission, ZipArtifactOmissionReason,
    ZipArtifactReport, ZipMemoryError, ZipReadError, ZipReaderBudget, ZipReaderLimits,
};
use super::super::view::{View, ViewFailure};
use super::directory::{PreparedArchive, declared_directory_layout, prepare_archive};
use super::eocd::{
    EOCD_FIXED_SIZE, EocdSelection, MAX_EOCD_COMMENT_SIZE, ZIP64_LOCATOR_SIZE,
    ZIP64_SCAN_BLOCK_BYTES, find_eocd,
};
use super::members::{inspect_member, planned_member_outputs};
use crate::job::{MemoryError, MemoryLease};
use std::io::{Cursor, Read, Seek};

/// Inspect one ZIP archive using the default bounded limits
///
/// # Errors
/// Returns an error if archive structure or operational limits are invalid
pub fn inspect_zip(bytes: &[u8]) -> Result<ZipArtifactReport, ZipArtifactError> {
    inspect_zip_with_limits(bytes, ZipArtifactLimits::default())
}

/// Inspect one top-level ZIP archive using caller-selected bounded limits
///
/// # Errors
/// Returns an error if limits or archive structure are invalid
pub fn inspect_zip_with_limits(
    bytes: &[u8],
    limits: ZipArtifactLimits,
) -> Result<ZipArtifactReport, ZipArtifactError> {
    inspect_zip_at_depth(bytes, limits, 0)
}

/// Report whether the bytes contain a ZIP end record ending at the object boundary
///
/// This recognizes archives with a prepended executable or other self-extracting
/// stub without treating an unrelated embedded `PK` marker as a complete archive.
#[must_use]
pub fn has_zip_end_record(bytes: &[u8]) -> bool {
    let view = View::new(Cursor::new(bytes), bytes.len(), usize::MAX);
    !matches!(find_eocd(&view, Some(bytes)), EocdSelection::None)
}

pub(in crate::artifact) fn find_zip_eocd_for_slice(
    bytes: &[u8],
    memory: Option<&MemoryLease>,
) -> Result<EocdSelection, MemoryError> {
    let _scratch = if let Some(lease) = memory {
        let charge = u64::try_from(scan_scratch_bytes(bytes.len()))
            .map_err(|_| MemoryError::ObservationOverflow)?;
        // Preserve the existing read-window allowance even for borrowed tails
        Some(lease.try_sibling(charge)?)
    } else {
        None
    };
    let view = View::new(Cursor::new(bytes), bytes.len(), usize::MAX);
    Ok(find_eocd(&view, Some(bytes)))
}

#[cfg(test)]
pub(in crate::artifact) fn has_zip_end_record_with_memory(
    bytes: &[u8],
    memory: &MemoryLease,
) -> Result<bool, MemoryError> {
    Ok(!matches!(
        find_zip_eocd_for_slice(bytes, Some(memory))?,
        EocdSelection::None
    ))
}

/// Inspect a ZIP archive at a known nested depth
///
/// # Errors
/// Returns an error if limits or archive structure are invalid
pub fn inspect_zip_at_depth(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
) -> Result<ZipArtifactReport, ZipArtifactError> {
    inspect_zip_at_depth_inner(bytes, limits, depth, None)
}

/// Inspect a ZIP archive while consuming a shared operation-wide expansion budget
///
/// The declared expanded size is charged before extraction, so failed CRC or
/// decompression checks cannot make the same work available to another archive
/// in the operation
///
/// # Errors
/// Returns an error if archive structure or operational limits are invalid
pub fn inspect_zip_at_depth_with_operation_budget(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
    operation_budget_remaining: &mut usize,
) -> Result<ZipArtifactReport, ZipArtifactError> {
    inspect_zip_at_depth_inner(bytes, limits, depth, Some(operation_budget_remaining))
}

/// Inspect a ZIP while reserving member output in a caller-owned live-memory lease
///
/// The lease must outlive the returned report and every moved member buffer
/// Parser-owned buffers are charged; ZIP library metadata and decoder backend allocations are not
///
/// # Errors
/// Returns archive, allocation, or shared-memory admission failures
pub fn inspect_zip_at_depth_with_memory(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
    operation_budget_remaining: &mut usize,
    memory: &mut MemoryLease,
) -> Result<ZipArtifactReport, ZipMemoryError> {
    inspect_zip_at_depth_with_preparsed_eocd(
        bytes,
        limits,
        depth,
        Some(operation_budget_remaining),
        Some(memory),
        None,
    )
}

pub(in crate::artifact) fn inspect_zip_at_depth_with_preparsed_eocd(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
    operation_budget_remaining: Option<&mut usize>,
    memory: Option<&mut MemoryLease>,
    preparsed_eocd: Option<EocdSelection>,
) -> Result<ZipArtifactReport, ZipMemoryError> {
    inspect_zip_slice(
        bytes,
        limits,
        depth,
        operation_budget_remaining,
        memory,
        preparsed_eocd,
    )
    .map_err(|error| match error {
        ZipReadError::Memory(error) => ZipMemoryError::Memory(error),
        ZipReadError::Format(error) => ZipMemoryError::Archive(error),
        _ => ZipMemoryError::Archive(ZipArtifactError::InvalidArchive),
    })
}

/// Inspect a stable seekable archive using its already verified source digest
///
/// The source remains unchanged throughout this call. Metadata reads, directory bytes,
/// expanded output and archive depth are subject to separate caller-selected limits.
///
/// # Errors
/// Returns a structural, resource, digest, or source I/O failure
pub fn inspect_zip_from_reader_with_source_sha256(
    reader: &mut (impl Read + Seek),
    source_length: usize,
    source_sha256: &str,
    limits: ZipReaderLimits,
    depth: usize,
    budget: &mut ZipReaderBudget,
) -> Result<ZipArtifactReport, ZipReadError> {
    inspect_zip_reader(
        reader,
        source_length,
        source_sha256,
        limits,
        depth,
        budget,
        None,
    )
}

/// Inspect a seekable ZIP while reserving member output against one shared lease
///
/// The lease must outlive the returned report and every moved member buffer
/// Parser-owned buffers are charged; ZIP library metadata and decoder backend allocations are not
///
/// # Errors
/// Returns source, archive, work, allocation, or shared-memory admission failures
pub fn inspect_zip_from_reader_with_source_sha256_and_memory(
    reader: &mut (impl Read + Seek),
    source_length: usize,
    source_sha256: &str,
    limits: ZipReaderLimits,
    depth: usize,
    budget: &mut ZipReaderBudget,
    memory: &mut MemoryLease,
) -> Result<ZipArtifactReport, ZipReadError> {
    inspect_zip_reader(
        reader,
        source_length,
        source_sha256,
        limits,
        depth,
        budget,
        Some(memory),
    )
}

fn inspect_zip_reader(
    reader: &mut (impl Read + Seek),
    source_length: usize,
    source_sha256: &str,
    limits: ZipReaderLimits,
    depth: usize,
    budget: &mut ZipReaderBudget,
    memory: Option<&mut MemoryLease>,
) -> Result<ZipArtifactReport, ZipReadError> {
    if !crate::hashing::is_sha256_digest(source_sha256) {
        return Err(ZipReadError::InvalidSourceDigest);
    }
    let mut admission = ZipAdmission::new(memory, scan_scratch_bytes(source_length))?;
    let view = View::new(reader, source_length, budget.read_bytes_remaining);
    let result = inspect_view(
        &view,
        SourceDigest::Known(source_sha256),
        limits.archive,
        depth,
        Some(&mut budget.expanded_bytes_remaining),
        limits.max_directory_bytes,
        None,
        &mut admission,
    );
    budget.read_bytes_remaining = view.remaining();
    if let Some(failure) = view.take_failure() {
        let error = match failure {
            ViewFailure::Io(error) => ZipReadError::Io(error),
            ViewFailure::WorkLimit {
                requested,
                remaining,
            } => ZipReadError::WorkLimit {
                requested,
                remaining,
            },
            ViewFailure::Allocation => ZipReadError::Format(ZipArtifactError::AllocationFailure),
        };
        drop(result);
        return admission.finish(Err(error));
    }
    admission.finish(result)
}

fn inspect_zip_at_depth_inner(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
    operation_budget_remaining: Option<&mut usize>,
) -> Result<ZipArtifactReport, ZipArtifactError> {
    inspect_zip_slice(bytes, limits, depth, operation_budget_remaining, None, None).map_err(
        |error| match error {
            ZipReadError::Format(error) => error,
            _ => ZipArtifactError::InvalidArchive,
        },
    )
}

enum SourceDigest<'a> {
    Known(&'a str),
    Compute(&'a [u8]),
}

impl SourceDigest<'_> {
    fn into_string(self) -> String {
        match self {
            Self::Known(digest) => digest.to_owned(),
            Self::Compute(bytes) => crate::sha256(bytes),
        }
    }
}

fn inspect_zip_slice(
    bytes: &[u8],
    limits: ZipArtifactLimits,
    depth: usize,
    operation_budget_remaining: Option<&mut usize>,
    memory: Option<&mut MemoryLease>,
    preparsed_eocd: Option<EocdSelection>,
) -> Result<ZipArtifactReport, ZipReadError> {
    let mut admission = ZipAdmission::new(memory, scan_scratch_bytes(bytes.len()))?;
    let view = View::new(Cursor::new(bytes), bytes.len(), usize::MAX);
    // Defer SHA-256 until limits, EOCD, and directory structure checks succeed
    let result = inspect_view(
        &view,
        SourceDigest::Compute(bytes),
        limits,
        depth,
        operation_budget_remaining,
        usize::MAX,
        preparsed_eocd,
        &mut admission,
    );
    if view.take_failure().is_some() {
        drop(result);
        return admission.finish(Err(ZipReadError::Format(
            ZipArtifactError::AllocationFailure,
        )));
    }
    admission.finish(result)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared slice and reader inspection path validates limits, layout, admission, and members"
)]
fn inspect_view<R: Read + Seek>(
    bytes: &View<R>,
    source_digest: SourceDigest<'_>,
    limits: ZipArtifactLimits,
    depth: usize,
    mut operation_budget_remaining: Option<&mut usize>,
    max_directory_bytes: usize,
    preparsed_eocd: Option<EocdSelection>,
    admission: &mut ZipAdmission<'_>,
) -> Result<ZipArtifactReport, ZipReadError> {
    validate_limits(limits).map_err(ZipReadError::Format)?;
    if bytes.len() > limits.max_archive_bytes {
        return Err(ZipReadError::Format(ZipArtifactError::ArchiveTooLarge {
            length: bytes.len(),
            maximum: limits.max_archive_bytes,
        }));
    }
    // Parse EOCD and ZIP64 counts once before the ZIP library allocates records
    let slice = match source_digest {
        SourceDigest::Known(_) => None,
        SourceDigest::Compute(slice) => Some(slice),
    };
    let parsed_eocd = match preparsed_eocd.unwrap_or_else(|| find_eocd(bytes, slice)) {
        EocdSelection::None => return Err(ZipReadError::Format(ZipArtifactError::InvalidArchive)),
        EocdSelection::Ambiguous => {
            return Err(ZipReadError::Format(ZipArtifactError::AmbiguousEndRecords));
        }
        EocdSelection::Unique(parsed) => parsed,
    };
    let entry_count = usize::try_from(parsed_eocd.entry_count).map_err(|_| {
        ZipReadError::Format(ZipArtifactError::EntryCountOutOfRange {
            count: parsed_eocd.entry_count,
        })
    })?;
    if depth > limits.max_depth {
        return limited_report(
            bytes,
            source_digest.into_string(),
            depth,
            entry_count,
            ZipArtifactOmissionReason::DepthLimit,
        )
        .map_err(ZipReadError::Format);
    }
    if entry_count > limits.max_entries {
        return limited_report(
            bytes,
            source_digest.into_string(),
            depth,
            entry_count,
            ZipArtifactOmissionReason::EntryCountLimit,
        )
        .map_err(ZipReadError::Format);
    }
    let directory =
        declared_directory_layout(bytes, parsed_eocd, entry_count).map_err(ZipReadError::Format)?;
    let zip64_metadata = directory.zip64_record_offset.map_or(0, |start| {
        directory
            .eocd_offset
            .saturating_sub(ZIP64_LOCATOR_SIZE)
            .saturating_sub(start)
    });
    let metadata_bytes = directory
        .size
        .saturating_add(u64::try_from(zip64_metadata).unwrap_or(u64::MAX));
    if metadata_bytes > u64::try_from(max_directory_bytes).unwrap_or(u64::MAX) {
        return Err(ZipReadError::DirectoryLimit {
            length: metadata_bytes,
            maximum: max_directory_bytes,
        });
    }
    admission.reserve_metadata(entry_count, metadata_bytes)?;
    let PreparedArchive {
        mut archive,
        metadata_entries,
        member_failures,
    } = prepare_archive(bytes, entry_count, directory).map_err(ZipReadError::Format)?;
    // Reserve eligible output before member extraction consumes operation work
    if admission.is_active() {
        let (output_bytes, decoder_scratch) = planned_member_outputs(
            &metadata_entries,
            limits,
            operation_budget_remaining.as_deref().copied(),
        )?;
        admission.reserve_output(output_bytes, decoder_scratch)?;
    }
    let mut report = empty_report(bytes, source_digest.into_string(), depth, entry_count);
    // Only a checked directory establishes the prefix, including for self-extracting files
    report.prefix_bytes = Some(archive.offset());
    report
        .entries
        .try_reserve_exact(entry_count)
        .map_err(|_| ZipReadError::Format(ZipArtifactError::AllocationFailure))?;
    for (index, metadata) in metadata_entries.into_iter().enumerate() {
        inspect_member(
            archive.select(index).map_err(ZipReadError::Format)?,
            metadata,
            member_failures.get(index).copied().flatten(),
            limits,
            &mut report,
            &mut operation_budget_remaining,
        )
        .map_err(ZipReadError::Format)?;
    }
    Ok(report)
}

fn scan_scratch_bytes(length: usize) -> usize {
    let tail = length.min(MAX_EOCD_COMMENT_SIZE + EOCD_FIXED_SIZE);
    // A ZIP64 locator can lead to a second live buffer while the tail is held
    let zip64 = length
        .checked_sub(EOCD_FIXED_SIZE + ZIP64_LOCATOR_SIZE)
        .map_or(0, |bytes| bytes.clamp(4, ZIP64_SCAN_BLOCK_BYTES));
    tail + zip64
}

fn validate_limits(limits: ZipArtifactLimits) -> Result<(), ZipArtifactError> {
    for (field, requested) in [
        ("archive bytes", limits.max_archive_bytes),
        ("entries", limits.max_entries),
        ("entry expanded bytes", limits.max_entry_expanded_bytes),
    ] {
        if requested == 0 {
            return Err(ZipArtifactError::InvalidLimits { field });
        }
    }
    // A zero aggregate budget still permits structure checks and empty members
    Ok(())
}

const fn empty_report(
    bytes: &View<impl Read + Seek>,
    archive_sha256: String,
    depth: usize,
    entry_count: usize,
) -> ZipArtifactReport {
    ZipArtifactReport {
        archive_sha256,
        archive_size: bytes.len(),
        prefix_bytes: None,
        depth,
        entry_count,
        extracted_entry_count: 0,
        expanded_byte_count: 0,
        expanded_work_byte_count: 0,
        omitted_entry_count: 0,
        entries: Vec::new(),
        omissions: Vec::new(),
    }
}

fn limited_report(
    bytes: &View<impl Read + Seek>,
    archive_sha256: String,
    depth: usize,
    entry_count: usize,
    reason: ZipArtifactOmissionReason,
) -> Result<ZipArtifactReport, ZipArtifactError> {
    let mut report = empty_report(bytes, archive_sha256, depth, entry_count);
    record_omission(&mut report, reason, entry_count)?;
    Ok(report)
}

pub(super) fn record_omission(
    report: &mut ZipArtifactReport,
    reason: ZipArtifactOmissionReason,
    count: usize,
) -> Result<(), ZipArtifactError> {
    if count == 0 {
        return Ok(());
    }
    report.omitted_entry_count += count;
    if let Some(existing) = report
        .omissions
        .iter_mut()
        .find(|omission| omission.reason == reason)
    {
        existing.count += count;
    } else {
        report
            .omissions
            .try_reserve(1)
            .map_err(|_| ZipArtifactError::AllocationFailure)?;
        report.omissions.push(ZipArtifactOmission { reason, count });
    }
    Ok(())
}
