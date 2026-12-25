//! Structural validation of discovered PNG and ZIP candidates under shared work budgets

use super::{
    model::{
        DiscoveryAdmission, EmbeddedCandidate, EmbeddedDiscoveryError, EmbeddedDiscoveryLimits,
        EmbeddedDiscoveryMemoryError, EmbeddedDiscoveryReport, EmbeddedFormat,
        EmbeddedValidationEvidence, EmbeddedValidationFailure, MarkerScan, ZipBoundary,
        map_lease_error, reserve_vec,
    },
    scan::scan_markers,
};
use crate::{
    artifact::{
        FileRange, PngError, PngLimits, PngReadError, PngReport, lease,
        png::parse_png_optional_memory,
        zip::{
            ZipArtifactError, ZipArtifactLimits, ZipArtifactOmissionReason, ZipMemoryError,
            inspect_zip_at_depth_with_memory, inspect_zip_at_depth_with_operation_budget,
        },
    },
    job::MemoryLease,
};

struct PngValidationContext<'a, 'memory> {
    limits: PngLimits,
    maximum_attempts: usize,
    attempt_count: &'a mut usize,
    work_remaining: &'a mut usize,
    validation_input_bytes: &'a mut usize,
    memory: Option<&'a mut DiscoveryAdmission<'memory>>,
}

struct ZipValidationContext<'a, 'memory> {
    boundaries: &'a [ZipBoundary],
    last_omitted_boundary_offset: Option<usize>,
    scan_incomplete: bool,
    scan_end: usize,
    limits: ZipArtifactLimits,
    maximum_attempts: usize,
    attempt_count: &'a mut usize,
    work_remaining: &'a mut usize,
    validation_input_bytes: &'a mut usize,
    expanded_remaining: &'a mut usize,
    memory: Option<&'a mut DiscoveryAdmission<'memory>>,
}

enum ZipBoundaryResult {
    Validated(EmbeddedValidationEvidence),
    Rejected(ZipArtifactError),
    Omitted(EmbeddedValidationFailure),
    MissingBytes,
}

/// Find bounded PNG and ZIP candidates in an arbitrary byte slice
///
/// Every marker candidate is checked by the existing format parser before it
/// receives success evidence. DER is not scanned because it has no universal prefix
/// ZIP end records provide candidate boundaries, while the ZIP parser validates
/// their directory, members, and exact end position
///
/// # Errors
/// Returns an error if bounded discovery metadata cannot be allocated
pub fn discover_embedded_objects(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryError> {
    discover_embedded_objects_with_work(bytes, limits, usize::MAX)
}

/// Find bounded embedded candidates while reserving parser input and ZIP output work
///
/// # Errors
/// Returns an error if bounded discovery metadata cannot be allocated
pub fn discover_embedded_objects_with_work(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    max_work_bytes: usize,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryError> {
    discover_embedded_objects_with_work_and_skip_start(bytes, limits, max_work_bytes, None)
}

pub(in crate::artifact) fn discover_embedded_objects_with_work_and_skip_start(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    max_work_bytes: usize,
    skip_start_format: Option<EmbeddedFormat>,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryError> {
    match discover_inner(bytes, limits, max_work_bytes, skip_start_format, None) {
        Ok(report) => Ok(report),
        Err(EmbeddedDiscoveryMemoryError::Discovery(error)) => Err(error),
        Err(EmbeddedDiscoveryMemoryError::Memory(_)) => {
            Err(EmbeddedDiscoveryError::AllocationFailure)
        }
    }
}

/// The caller retains this charge while the report or its moved strings remain live
pub(in crate::artifact) fn discover_embedded_objects_with_work_and_skip_start_with_memory(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    max_work_bytes: usize,
    skip_start_format: Option<EmbeddedFormat>,
    memory: &mut MemoryLease,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryMemoryError> {
    let before = memory.bytes();
    let mut scratch = memory.try_sibling(0)?;
    let result = discover_inner(
        bytes,
        limits,
        max_work_bytes,
        skip_start_format,
        Some(DiscoveryAdmission {
            retained: memory,
            scratch: &mut scratch,
        }),
    );
    // Discovery has dropped its scan vectors before their temporary charge is released
    drop(scratch);
    if result.is_err() {
        memory.try_resize(before)?;
    }
    result
}

fn discover_inner(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    max_work_bytes: usize,
    skip_start_format: Option<EmbeddedFormat>,
    mut memory: Option<DiscoveryAdmission<'_>>,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryMemoryError> {
    let scan = scan_markers(bytes, limits, skip_start_format, memory.as_mut())?;
    validate_markers(bytes, limits, scan, max_work_bytes, memory.as_mut())
}

fn validate_markers(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    scan: MarkerScan,
    max_work_bytes: usize,
    mut memory: Option<&mut DiscoveryAdmission<'_>>,
) -> Result<EmbeddedDiscoveryReport, EmbeddedDiscoveryMemoryError> {
    let MarkerScan {
        markers,
        boundaries,
        last_omitted_boundary_offset,
        scan_length,
        mut omissions,
    } = scan;
    let mut candidates = Vec::new();
    reserve_vec(
        &mut candidates,
        markers.len(),
        memory
            .as_deref_mut()
            .map(|admission| &mut *admission.retained),
    )?;
    let mut validation_attempt_count = 0_usize;
    let mut work_remaining = max_work_bytes;
    let mut validation_input_bytes = 0_usize;
    let initial_zip_budget = limits.max_zip_operation_expanded_bytes.min(max_work_bytes);
    let mut zip_expanded_remaining = initial_zip_budget;

    // The validators receive only the caller-selected per-format and shared budgets
    for marker in markers {
        let candidate = match marker.format {
            EmbeddedFormat::Png => validate_png_candidate(
                bytes,
                marker.offset,
                &mut PngValidationContext {
                    limits: limits.png_limits,
                    maximum_attempts: limits.max_validation_attempts,
                    attempt_count: &mut validation_attempt_count,
                    work_remaining: &mut work_remaining,
                    validation_input_bytes: &mut validation_input_bytes,
                    memory: memory.as_deref_mut(),
                },
            )?,
            EmbeddedFormat::Zip => validate_zip_candidate(
                bytes,
                marker.offset,
                &mut ZipValidationContext {
                    boundaries: &boundaries,
                    last_omitted_boundary_offset,
                    scan_incomplete: omissions.unscanned_range.is_some(),
                    scan_end: scan_length,
                    limits: limits.zip_limits,
                    maximum_attempts: limits.max_validation_attempts,
                    attempt_count: &mut validation_attempt_count,
                    work_remaining: &mut work_remaining,
                    validation_input_bytes: &mut validation_input_bytes,
                    expanded_remaining: &mut zip_expanded_remaining,
                    memory: memory.as_deref_mut(),
                },
            )?,
        };
        if matches!(
            candidate.validation,
            Err(EmbeddedValidationFailure::ValidationAttemptsExhausted
                | EmbeddedValidationFailure::ValidationWorkExhausted
                | EmbeddedValidationFailure::ScanBudgetExhausted
                | EmbeddedValidationFailure::ZipEntryCountLimit { .. })
        ) {
            omissions.unvalidated_candidate_count += 1;
        }
        if matches!(
            candidate.validation,
            Err(EmbeddedValidationFailure::ZipEntryCountLimit { .. })
        ) {
            omissions.zip_entry_count_limited += 1;
        }
        candidates.push(candidate);
    }

    Ok(EmbeddedDiscoveryReport {
        candidates,
        scanned_range: FileRange {
            offset: 0,
            length: scan_length,
        },
        validation_attempt_count,
        validation_input_bytes,
        zip_work_bytes: initial_zip_budget - zip_expanded_remaining,
        omissions,
    })
}

fn validate_png_candidate(
    bytes: &[u8],
    offset: usize,
    context: &mut PngValidationContext<'_, '_>,
) -> Result<EmbeddedCandidate, EmbeddedDiscoveryMemoryError> {
    let available_length = bytes.len() - offset;
    let probe_length = available_length.min(context.limits.max_input_bytes);
    let probe_end = offset + probe_length;
    let probe_range = FileRange {
        offset,
        length: probe_length,
    };
    if *context.attempt_count >= context.maximum_attempts {
        return Ok(EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::ValidationAttemptsExhausted),
        });
    }
    if probe_length > *context.work_remaining {
        return Ok(EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::ValidationWorkExhausted),
        });
    }
    *context.attempt_count += 1;
    *context.work_remaining -= probe_length;
    *context.validation_input_bytes += probe_length;

    let Some(candidate_bytes) = bytes.get(offset..probe_end) else {
        return Ok(EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::Png(PngError::TruncatedChunk)),
        });
    };
    let mut parser_memory = context
        .memory
        .as_deref()
        .map(|admission| admission.scratch.try_sibling(0))
        .transpose()?;
    let result = parse_png_optional_memory(candidate_bytes, context.limits, parser_memory.as_mut());
    Ok(match result {
        Ok(report) => png_candidate(offset, bytes.len(), probe_range, &report),
        Err(PngReadError::Memory(error)) => return Err(error.into()),
        Err(PngReadError::Io(_)) => EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::Png(PngError::TruncatedChunk)),
        },
        Err(PngReadError::Format(error)) => EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::Png(error)),
        },
    })
}

fn png_candidate(
    offset: usize,
    input_length: usize,
    probe_range: FileRange,
    report: &PngReport<'_>,
) -> EmbeddedCandidate {
    let Some(iend_chunk) = report.chunks.last() else {
        return EmbeddedCandidate {
            format: EmbeddedFormat::Png,
            offset,
            range: probe_range,
            validation: Err(EmbeddedValidationFailure::Png(PngError::MissingIend)),
        };
    };
    let Some(iend_offset) = offset.checked_add(iend_chunk.chunk_range.offset) else {
        return png_range_failure(offset, probe_range);
    };
    let Some(object_end) = iend_offset.checked_add(iend_chunk.chunk_range.length) else {
        return png_range_failure(offset, probe_range);
    };
    let Some(trailing_length) = input_length.checked_sub(object_end) else {
        return png_range_failure(offset, probe_range);
    };
    let iend_range = FileRange {
        offset: iend_offset,
        length: iend_chunk.chunk_range.length,
    };
    EmbeddedCandidate {
        format: EmbeddedFormat::Png,
        offset,
        range: FileRange {
            offset,
            length: object_end - offset,
        },
        validation: Ok(EmbeddedValidationEvidence::Png {
            chunk_count: report.chunks.len(),
            iend_range,
            trailing_range: (trailing_length > 0).then_some(FileRange {
                offset: object_end,
                length: trailing_length,
            }),
        }),
    }
}

const fn png_range_failure(offset: usize, probe_range: FileRange) -> EmbeddedCandidate {
    EmbeddedCandidate {
        format: EmbeddedFormat::Png,
        offset,
        range: probe_range,
        validation: Err(EmbeddedValidationFailure::Png(PngError::TruncatedChunk)),
    }
}

fn validate_zip_candidate(
    bytes: &[u8],
    offset: usize,
    context: &mut ZipValidationContext<'_, '_>,
) -> Result<EmbeddedCandidate, EmbeddedDiscoveryMemoryError> {
    let mut last_candidate_range = FileRange { offset, length: 0 };
    let mut last_error = None;

    // Earlier end records are tried first to preserve exact adjacent archive ranges
    let first_boundary = context
        .boundaries
        .partition_point(|boundary| boundary.offset < offset);
    let future_boundaries = context.boundaries.get(first_boundary..).unwrap_or(&[]);

    // Only candidate ends after this marker need structural checks
    for boundary in future_boundaries {
        last_candidate_range = FileRange {
            offset,
            length: boundary.end - offset,
        };
        match inspect_zip_boundary(bytes, offset, boundary.end, context)? {
            ZipBoundaryResult::Validated(evidence) => {
                return Ok(EmbeddedCandidate {
                    format: EmbeddedFormat::Zip,
                    offset,
                    range: last_candidate_range,
                    validation: Ok(evidence),
                });
            }
            ZipBoundaryResult::Rejected(error) => last_error = Some(error),
            ZipBoundaryResult::Omitted(reason) => {
                return Ok(zip_failure(offset, last_candidate_range, reason));
            }
            ZipBoundaryResult::MissingBytes => {
                last_error = Some(ZipArtifactError::InvalidArchive);
            }
        }
    }

    if context
        .last_omitted_boundary_offset
        .is_some_and(|boundary_offset| boundary_offset >= offset)
    {
        return Ok(zip_failure(
            offset,
            range_through_scan(offset, context.scan_end),
            EmbeddedValidationFailure::ValidationAttemptsExhausted,
        ));
    }
    if context.scan_incomplete {
        return Ok(zip_failure(
            offset,
            range_through_scan(offset, context.scan_end),
            EmbeddedValidationFailure::ScanBudgetExhausted,
        ));
    }
    if let Some(error) = last_error {
        return Ok(zip_failure(
            offset,
            last_candidate_range,
            EmbeddedValidationFailure::Zip(error),
        ));
    }

    Ok(zip_failure(
        offset,
        range_through_scan(offset, context.scan_end),
        EmbeddedValidationFailure::Zip(ZipArtifactError::InvalidArchive),
    ))
}

fn inspect_zip_boundary(
    bytes: &[u8],
    offset: usize,
    end: usize,
    context: &mut ZipValidationContext<'_, '_>,
) -> Result<ZipBoundaryResult, EmbeddedDiscoveryMemoryError> {
    if *context.attempt_count >= context.maximum_attempts {
        return Ok(ZipBoundaryResult::Omitted(
            EmbeddedValidationFailure::ValidationAttemptsExhausted,
        ));
    }
    let Some(candidate_bytes) = bytes.get(offset..end) else {
        return Ok(ZipBoundaryResult::MissingBytes);
    };
    if candidate_bytes.len() > *context.work_remaining {
        return Ok(ZipBoundaryResult::Omitted(
            EmbeddedValidationFailure::ValidationWorkExhausted,
        ));
    }
    *context.work_remaining -= candidate_bytes.len();
    *context.validation_input_bytes += candidate_bytes.len();
    *context.attempt_count += 1;
    let operation_budget = (*context.expanded_remaining).min(*context.work_remaining);
    let mut operation_remaining = operation_budget;
    let mut parser_memory = context
        .memory
        .as_deref()
        .map(|admission| admission.scratch.try_sibling(0))
        .transpose()?;
    let result = if let Some(lease) = parser_memory.as_mut() {
        inspect_zip_at_depth_with_memory(
            candidate_bytes,
            context.limits,
            0,
            &mut operation_remaining,
            lease,
        )
    } else {
        inspect_zip_at_depth_with_operation_budget(
            candidate_bytes,
            context.limits,
            0,
            &mut operation_remaining,
        )
        .map_err(ZipMemoryError::Archive)
    };
    let consumed = operation_budget - operation_remaining;
    *context.expanded_remaining -= consumed;
    *context.work_remaining -= consumed;

    let outcome = match result {
        Ok(report)
            if report.omissions.iter().any(|omission| {
                matches!(omission.reason, ZipArtifactOmissionReason::EntryCountLimit)
            }) =>
        {
            ZipBoundaryResult::Omitted(EmbeddedValidationFailure::ZipEntryCountLimit {
                count: report.entry_count,
                maximum: context.limits.max_entries,
            })
        }
        Ok(mut report) => {
            // Keep the copied hash charged while the rest of the ZIP report is dropped
            let archive_sha256 = if let Some(admission) = context.memory.as_deref_mut() {
                lease::copy_string(&report.archive_sha256, admission.retained)
                    .map_err(map_lease_error)?
            } else {
                std::mem::take(&mut report.archive_sha256)
            };
            ZipBoundaryResult::Validated(EmbeddedValidationEvidence::Zip {
                archive_sha256,
                entry_count: report.entry_count,
                expanded_byte_count: report.expanded_byte_count,
                expanded_work_byte_count: report.expanded_work_byte_count,
                omitted_entry_count: report.omitted_entry_count,
            })
        }
        Err(ZipMemoryError::Archive(error)) => ZipBoundaryResult::Rejected(error),
        Err(ZipMemoryError::Memory(error)) => return Err(error.into()),
    };
    // Reports are dropped before their parser charge is released
    drop(parser_memory);
    Ok(outcome)
}

const fn range_through_scan(offset: usize, scan_end: usize) -> FileRange {
    FileRange {
        offset,
        length: scan_end - offset,
    }
}

const fn zip_failure(
    offset: usize,
    range: FileRange,
    failure: EmbeddedValidationFailure,
) -> EmbeddedCandidate {
    EmbeddedCandidate {
        format: EmbeddedFormat::Zip,
        offset,
        range,
        validation: Err(failure),
    }
}
