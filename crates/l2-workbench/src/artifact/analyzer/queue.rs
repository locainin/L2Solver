//! Top-level artifact analysis entrypoints, work queue, and deduplicated candidate admission

use super::{
    helpers::{unsupported_validation, validate_limits},
    memory,
    model::{
        AnalysisStatus, AnalyzedArtifact, AnalyzerError, AnalyzerLimits, ArtifactAnalysis,
        ArtifactAnalysisOptions, ArtifactOrigin, ArtifactValidationState, RecoveryMode,
        ValidationSummary,
    },
    omission::AnalysisOmission,
    stages::inspect_artifact,
};
use crate::{job::MemoryLease, sha256};

pub(super) struct PendingArtifact {
    pub(super) bytes: Vec<u8>,
    pub(super) origin: ArtifactOrigin,
    pub(super) depth: usize,
    pub(super) memory: memory::Charge,
}

pub(super) struct PendingArtifacts {
    pub(super) values: Vec<PendingArtifact>,
    memory: memory::Charge,
}

impl PendingArtifacts {
    fn new(template: &memory::Charge) -> Result<Self, AnalyzerError> {
        Ok(Self {
            values: Vec::new(),
            memory: memory::sibling(template, 0)?,
        })
    }

    pub(super) fn push(&mut self, candidate: PendingArtifact) -> Result<(), AnalyzerError> {
        memory::reserve_one(&mut self.values, &mut self.memory)?;
        self.values.push(candidate);
        Ok(())
    }
}

pub(super) struct WorkBudget {
    pub(super) remaining: usize,
    pub(super) used: usize,
}

impl WorkBudget {
    const fn new(maximum: usize) -> Self {
        Self {
            remaining: maximum,
            used: 0,
        }
    }

    pub(super) const fn charge(&mut self, amount: usize) -> bool {
        let Some(remaining) = self.remaining.checked_sub(amount) else {
            return false;
        };
        self.remaining = remaining;
        self.used += amount;
        true
    }
}

pub(super) struct AnalysisBudget {
    pub(super) work: WorkBudget,
    pub(super) signature_scan_remaining: usize,
    pub(super) zip_remaining: usize,
}

impl AnalysisBudget {
    const fn new(limits: AnalyzerLimits) -> Self {
        Self {
            work: WorkBudget::new(limits.max_total_work_bytes),
            signature_scan_remaining: limits.max_signature_scan_bytes,
            zip_remaining: limits.max_zip_expanded_bytes,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ArtifactInspection {
    pub(super) signature_match_count: usize,
    pub(super) signatures_scanned: bool,
    pub(super) validation: ValidationSummary,
}

pub(super) struct ArtifactContext<'a> {
    pub(super) index: usize,
    pub(super) depth: usize,
    pub(super) input_bytes: &'a [u8],
    pub(super) limits: AnalyzerLimits,
}

struct QueueState {
    depth_by_index: Vec<usize>,
    total_output_bytes: usize,
    depth_memory: memory::Charge,
}

#[derive(Clone, Copy)]
enum CandidateLimit {
    Depth,
    ArtifactCount,
    OutputBytes { remaining: usize },
}

/// Analyze one complete byte object without replacing or repairing its source bytes
///
/// Complete PNG and ZIP objects are validated by the existing parsers. Embedded objects,
/// validated ZIP members, and syntax-gated hexadecimal, Base64, gzip, or zlib outputs are
/// retained as immutable child artifacts with explicit parent relationships. A resource
/// ceiling produces a partial report with the source hash and length preserved.
///
/// # Errors
/// Returns an error when required policy limits are invalid or bounded report storage fails
pub fn analyze_artifacts(
    bytes: &[u8],
    options: ArtifactAnalysisOptions,
) -> Result<ArtifactAnalysis, AnalyzerError> {
    let source_sha256 = sha256(bytes);
    analyze_artifacts_with_source_sha256(bytes, &source_sha256, options)
}

/// Analyze bytes when a stable snapshot already has a verified SHA-256 digest
///
/// The supplied digest must have been computed from these exact bytes. This entry point lets
/// file-backed callers reuse the digest used for cache identity and manifest verification
/// without hashing the same potentially large object again
///
/// # Errors
/// Returns an error when the digest format or analysis policy is invalid, or bounded report
/// storage fails
pub fn analyze_artifacts_with_source_sha256(
    bytes: &[u8],
    source_sha256: &str,
    options: ArtifactAnalysisOptions,
) -> Result<ArtifactAnalysis, AnalyzerError> {
    analyze_artifacts_inner(bytes, source_sha256, options, &mut None)
}

/// Analyze bytes while admitting owned allocations against one shared live-memory lease
///
/// A supplied digest must identify the exact source bytes; otherwise it is computed once
/// The caller must retain the
/// lease until the report and every artifact moved from it have been dropped. On failure,
/// temporary allocations are dropped and the caller's original charge is preserved.
/// Charges cover managed buffers and documented workspace allowances, not process RSS
///
/// # Errors
/// Returns an error when limits, the digest, allocation, or shared-memory admission fail
pub fn analyze_artifacts_with_memory(
    bytes: &[u8],
    source_sha256: Option<&str>,
    options: ArtifactAnalysisOptions,
    memory: &mut MemoryLease,
) -> Result<ArtifactAnalysis, AnalyzerError> {
    let mut retained = Some(memory.try_sibling(0)?);
    let mut digest_memory = memory::sibling(&retained, 0)?;
    let computed = if source_sha256.is_none() {
        Some(memory::digest(bytes, &mut digest_memory)?)
    } else {
        None
    };
    let digest = source_sha256
        .or(computed.as_deref())
        .ok_or(AnalyzerError::InvalidSourceHash)?;
    let report = analyze_artifacts_inner(bytes, digest, options, &mut retained)?;
    drop(computed);
    drop(digest_memory);
    if let Some(retained) = retained {
        memory.absorb(retained);
    }
    Ok(report)
}

fn analyze_artifacts_inner(
    bytes: &[u8],
    source_sha256: &str,
    options: ArtifactAnalysisOptions,
    memory: &mut memory::Charge,
) -> Result<ArtifactAnalysis, AnalyzerError> {
    validate_limits(options.limits)?;
    if !crate::hashing::is_sha256_digest(source_sha256) {
        return Err(AnalyzerError::InvalidSourceHash);
    }
    let mut report = empty_analysis_report(bytes.len(), source_sha256, memory)?;
    if let Some(omission) = source_input_omission(bytes.len(), options.limits) {
        push_omission(&mut report, memory, omission)?;
        report.status = AnalysisStatus::Partial;
        return Ok(report);
    }
    let (work_bytes, zip_expanded_work_bytes) = analyze_queue(bytes, options, &mut report, memory)?;
    report.work_bytes = work_bytes;
    report.zip_expanded_work_bytes = zip_expanded_work_bytes;
    let has_validated_object = report
        .artifacts
        .iter()
        .any(|artifact| artifact.validation.state == ArtifactValidationState::Validated);
    if options.recovery == RecoveryMode::Salvage && !has_validated_object {
        // No current partial-repair parser can safely rebuild unsupported bytes
        push_omission(&mut report, memory, AnalysisOmission::SalvageUnsupported)?;
    }
    report.status = analysis_status(&report);
    Ok(report)
}

fn empty_analysis_report(
    source_length: usize,
    source_sha256: &str,
    memory: &mut memory::Charge,
) -> Result<ArtifactAnalysis, AnalyzerError> {
    Ok(ArtifactAnalysis {
        source_sha256: memory::copy_string(source_sha256, memory)?,
        source_length,
        artifacts: Vec::new(),
        status: AnalysisStatus::Unsupported,
        omissions: Vec::new(),
        region_transform_reports: Vec::new(),
        work_bytes: 0,
        zip_expanded_work_bytes: 0,
    })
}

const fn source_input_omission(length: usize, limits: AnalyzerLimits) -> Option<AnalysisOmission> {
    if length > limits.max_input_bytes {
        Some(AnalysisOmission::InputLimit {
            length,
            maximum: limits.max_input_bytes,
        })
    } else if length > limits.max_total_output_bytes {
        Some(AnalysisOmission::SourceOutputLimit {
            length,
            maximum: limits.max_total_output_bytes,
        })
    } else {
        None
    }
}

fn analyze_queue(
    source_bytes: &[u8],
    options: ArtifactAnalysisOptions,
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
) -> Result<(usize, usize), AnalyzerError> {
    add_source_artifact(source_bytes, report, memory)?;
    let mut budget = AnalysisBudget::new(options.limits);
    let mut depth_memory = memory::sibling(memory, 0)?;
    let mut depth_by_index = Vec::new();
    memory::reserve_one(&mut depth_by_index, &mut depth_memory)?;
    depth_by_index.push(0_usize);
    let mut queue = QueueState {
        depth_by_index,
        total_output_bytes: source_bytes.len(),
        depth_memory,
    };

    // Each new artifact receives the next index, so a cursor is the same FIFO order
    let mut index = 0;
    while index < report.artifacts.len() {
        process_queue_item(index, options, report, &mut budget, &mut queue, memory)?;
        index += 1;
    }
    Ok((
        budget.work.used,
        options.limits.max_zip_expanded_bytes - budget.zip_remaining,
    ))
}

fn add_source_artifact(
    source_bytes: &[u8],
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    let memory::Bytes {
        memory: bytes_memory,
        bytes,
    } = memory::copy_bytes(source_bytes, memory)?;
    let mut origins = Vec::new();
    memory::reserve_one(&mut origins, memory)?;
    origins.push(ArtifactOrigin::Source);
    let sha256 = memory::copy_string(&report.source_sha256, memory)?;
    memory::reserve_one(&mut report.artifacts, memory)?;
    report.artifacts.push(AnalyzedArtifact {
        index: 0,
        origins,
        sha256,
        signature_match_count: 0,
        signatures_scanned: false,
        validation: unsupported_validation(),
        bytes,
    });
    memory::absorb(memory, bytes_memory);
    Ok(())
}

fn process_queue_item(
    index: usize,
    options: ArtifactAnalysisOptions,
    report: &mut ArtifactAnalysis,
    budget: &mut AnalysisBudget,
    queue: &mut QueueState,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    let depth = *queue
        .depth_by_index
        .get(index)
        .ok_or(AnalyzerError::AllocationFailure)?;
    if depth > options.limits.max_depth {
        push_omission(
            report,
            memory,
            AnalysisOmission::DepthLimit {
                artifact_index: index,
                maximum: options.limits.max_depth,
            },
        )?;
        return Ok(());
    }

    // The source stays in the report while the child candidates are staged
    let input_bytes = std::mem::take(
        &mut report
            .artifacts
            .get_mut(index)
            .ok_or(AnalyzerError::AllocationFailure)?
            .bytes,
    );
    let context = ArtifactContext {
        index,
        depth,
        input_bytes: &input_bytes,
        limits: options.limits,
    };
    let mut found = PendingArtifacts::new(memory)?;
    let inspection = inspect_artifact(&context, budget, report, &mut found, memory)?;
    restore_inspected_artifact(index, input_bytes, inspection, report)?;
    for candidate in std::mem::take(&mut found.values) {
        add_candidate(report, candidate, queue, options.limits, memory)?;
    }
    Ok(())
}

pub(super) fn push_omission(
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
    omission: AnalysisOmission,
) -> Result<(), AnalyzerError> {
    memory::reserve_one(&mut report.omissions, memory)?;
    report.omissions.push(omission);
    Ok(())
}

fn restore_inspected_artifact(
    index: usize,
    bytes: Vec<u8>,
    inspection: ArtifactInspection,
    report: &mut ArtifactAnalysis,
) -> Result<(), AnalyzerError> {
    let artifact = report
        .artifacts
        .get_mut(index)
        .ok_or(AnalyzerError::AllocationFailure)?;
    artifact.bytes = bytes;
    artifact.signature_match_count = inspection.signature_match_count;
    artifact.signatures_scanned = inspection.signatures_scanned;
    artifact.validation = inspection.validation;
    Ok(())
}

fn analysis_status(report: &ArtifactAnalysis) -> AnalysisStatus {
    let incomplete_regions = report.region_transform_reports.iter().any(|entry| {
        !entry.report.coverage.complete
            || entry.report.regions.iter().any(|region| {
                region.proposal_report.omissions
                    != crate::recovery::proposals::TransformProposalOmissions::default()
            })
    });
    if !report.omissions.is_empty() || incomplete_regions {
        AnalysisStatus::Partial
    } else if report.artifacts.iter().any(|artifact| {
        artifact.validation.state == ArtifactValidationState::Validated
            || artifact
                .origins
                .iter()
                .any(|origin| matches!(origin, ArtifactOrigin::Transformation { .. }))
    }) {
        AnalysisStatus::Complete
    } else {
        AnalysisStatus::Unsupported
    }
}

fn add_candidate(
    report: &mut ArtifactAnalysis,
    candidate: PendingArtifact,
    queue: &mut QueueState,
    limits: AnalyzerLimits,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    if candidate.bytes.is_empty() {
        return Ok(());
    }
    let mut digest_memory = memory::sibling(memory, 0)?;
    let digest = memory::digest(&candidate.bytes, &mut digest_memory)?;
    if let Some(index) = report
        .artifacts
        .iter()
        .position(|artifact| artifact.sha256 == digest && artifact.bytes == candidate.bytes)
    {
        return record_duplicate_origin(report, candidate, index, memory);
    }
    let next_total =
        match candidate_output_size(&candidate, report, queue.total_output_bytes, limits) {
            Ok(next_total) => next_total,
            Err(limit) => {
                push_omission(
                    report,
                    memory,
                    candidate_limit_omission(limit, &candidate, limits),
                )?;
                return Ok(());
            }
        };

    let index = report.artifacts.len();
    let mut origins = Vec::new();
    memory::reserve_one(&mut origins, memory)?;
    memory::reserve_one(&mut report.artifacts, memory)?;
    memory::reserve_one(&mut queue.depth_by_index, &mut queue.depth_memory)?;
    let PendingArtifact {
        memory: candidate_memory,
        bytes,
        origin,
        depth,
    } = candidate;
    origins.push(origin);
    let artifact = AnalyzedArtifact {
        index,
        origins,
        sha256: digest,
        signature_match_count: 0,
        signatures_scanned: false,
        validation: unsupported_validation(),
        bytes,
    };
    report.artifacts.push(artifact);
    queue.depth_by_index.push(depth);
    memory::absorb(memory, candidate_memory);
    memory::absorb(memory, digest_memory);
    queue.total_output_bytes = next_total;
    Ok(())
}

fn record_duplicate_origin(
    report: &mut ArtifactAnalysis,
    candidate: PendingArtifact,
    existing_index: usize,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    let existing = report
        .artifacts
        .get_mut(existing_index)
        .ok_or(AnalyzerError::AllocationFailure)?;
    if !existing.origins.contains(&candidate.origin) {
        memory::reserve_one(&mut existing.origins, memory)?;
        let retained = candidate
            .origin
            .owned_heap_bytes()
            .ok_or(AnalyzerError::AllocationFailure)?;
        let PendingArtifact {
            memory: mut candidate_memory,
            bytes,
            origin,
            ..
        } = candidate;
        drop(bytes);
        memory::resize(&mut candidate_memory, retained)?;
        existing.origins.push(origin);
        memory::absorb(memory, candidate_memory);
    }
    Ok(())
}

fn candidate_limit_omission(
    limit: CandidateLimit,
    candidate: &PendingArtifact,
    limits: AnalyzerLimits,
) -> AnalysisOmission {
    match limit {
        CandidateLimit::Depth => AnalysisOmission::DepthLimit {
            artifact_index: origin_parent(&candidate.origin).unwrap_or_default(),
            maximum: limits.max_depth,
        },
        CandidateLimit::ArtifactCount => AnalysisOmission::ArtifactLimit {
            maximum: limits.max_artifacts,
        },
        CandidateLimit::OutputBytes { remaining } => AnalysisOmission::OutputLimit {
            parent_index: origin_parent(&candidate.origin).unwrap_or_default(),
            length: candidate.bytes.len(),
            remaining,
        },
    }
}

const fn candidate_output_size(
    candidate: &PendingArtifact,
    report: &ArtifactAnalysis,
    total_output_bytes: usize,
    limits: AnalyzerLimits,
) -> Result<usize, CandidateLimit> {
    if candidate.depth > limits.max_depth {
        return Err(CandidateLimit::Depth);
    }
    if report.artifacts.len() >= limits.max_artifacts {
        return Err(CandidateLimit::ArtifactCount);
    }
    let Some(next_total) = total_output_bytes.checked_add(candidate.bytes.len()) else {
        return Err(CandidateLimit::OutputBytes { remaining: 0 });
    };
    if next_total > limits.max_total_output_bytes {
        return Err(CandidateLimit::OutputBytes {
            remaining: limits
                .max_total_output_bytes
                .saturating_sub(total_output_bytes),
        });
    }
    Ok(next_total)
}

const fn origin_parent(origin: &ArtifactOrigin) -> Option<usize> {
    match origin {
        ArtifactOrigin::Source
        | ArtifactOrigin::SourceRange { .. }
        | ArtifactOrigin::SourceArchiveMember { .. } => None,
        ArtifactOrigin::EmbeddedObject { parent_index, .. }
        | ArtifactOrigin::ArchiveMember { parent_index, .. }
        | ArtifactOrigin::Transformation { parent_index, .. } => Some(*parent_index),
    }
}

#[cfg(test)]
#[path = "../../../tests/artifact/unit_extracted/analyzer_queue_unit.rs"]
mod origin_memory_tests;
