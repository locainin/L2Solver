//! Policy constructors, validation summaries, and ZIP member origin builders

use super::model::{
    AnalysisBoundary, AnalysisFormat, AnalyzerError, AnalyzerLimits, ArtifactOrigin,
    ArtifactValidationState, ValidationSummary,
};
use crate::{
    artifact::{
        ArtifactBoundaryEvidence, ArtifactStructure, ArtifactValidationFormat,
        ArtifactValidationOutcome, ArtifactValidationPolicy, ArtifactValidator, DerLimits,
        EmbeddedDiscoveryLimits, FileRange, PngLimits, bytes,
        zip::{ZipArtifactEntryMetadata, ZipArtifactLimits},
    },
    derivation::DerivationLimits,
    sha256,
};

pub(in crate::artifact) fn validate_limits(limits: AnalyzerLimits) -> Result<(), AnalyzerError> {
    for (field, valid) in [
        ("input bytes", limits.max_input_bytes > 0),
        ("artifact count", limits.max_artifacts > 0),
        ("output bytes", limits.max_total_output_bytes > 0),
        ("signature scan bytes", limits.max_signature_scan_bytes > 0),
    ] {
        if !valid {
            return Err(AnalyzerError::InvalidLimit { field });
        }
    }
    Ok(())
}

pub(super) fn validator_for(limits: AnalyzerLimits) -> Result<ArtifactValidator, AnalyzerError> {
    let mut zip_limits = ZipArtifactLimits::default();
    zip_limits.max_archive_bytes = zip_limits.max_archive_bytes.min(limits.max_input_bytes);
    let policy = ArtifactValidationPolicy {
        max_input_bytes: limits.max_input_bytes,
        png_limits: PngLimits::default(),
        der_limits: DerLimits::default(),
        zip_limits,
    };
    ArtifactValidator::new(policy).map_err(|_| AnalyzerError::InvalidLimit {
        field: "artifact validator",
    })
}

pub(super) fn embedded_limits(limits: AnalyzerLimits) -> EmbeddedDiscoveryLimits {
    let mut zip_limits = ZipArtifactLimits::default();
    zip_limits.max_archive_bytes = zip_limits.max_archive_bytes.min(limits.max_input_bytes);
    EmbeddedDiscoveryLimits {
        max_scan_bytes: limits.max_input_bytes,
        max_validation_attempts: limits.max_artifacts.saturating_mul(2).max(1),
        max_candidates: limits.max_artifacts,
        png_limits: PngLimits::default(),
        zip_limits,
        max_zip_operation_expanded_bytes: 0,
    }
}

pub(super) fn derivation_limits(limits: AnalyzerLimits, max_work_bytes: usize) -> DerivationLimits {
    let mut derivation_limits = DerivationLimits::default();
    derivation_limits.max_input_bytes = derivation_limits
        .max_input_bytes
        .min(limits.max_transform_input_bytes);
    derivation_limits.max_output_bytes = derivation_limits
        .max_output_bytes
        .min(limits.max_transform_output_bytes);
    derivation_limits.max_intermediate_bytes = derivation_limits
        .max_intermediate_bytes
        .min(limits.max_transform_output_bytes);
    derivation_limits.max_work_bytes = derivation_limits.max_work_bytes.min(max_work_bytes);
    derivation_limits
}

pub(super) fn summarize_validation(outcome: &ArtifactValidationOutcome<'_>) -> ValidationSummary {
    match outcome {
        ArtifactValidationOutcome::Validated {
            format,
            range,
            boundary,
            structure,
        } => ValidationSummary {
            state: ArtifactValidationState::Validated,
            format: Some(format_label(*format)),
            boundary: Some(boundary_label(*boundary)),
            range: Some(*range),
            structure_count: structure_count(structure),
        },
        ArtifactValidationOutcome::BoundaryUnproven {
            format, structure, ..
        } => ValidationSummary {
            state: ArtifactValidationState::BoundaryUnproven,
            format: Some(format_label(*format)),
            boundary: None,
            range: None,
            structure_count: structure_count(structure),
        },
        ArtifactValidationOutcome::Rejected { format, .. } => ValidationSummary {
            state: ArtifactValidationState::Rejected,
            format: Some(format_label(*format)),
            boundary: None,
            range: None,
            structure_count: 0,
        },
        ArtifactValidationOutcome::Unsupported { .. } => unsupported_validation(),
        ArtifactValidationOutcome::Omitted { format, .. } => ValidationSummary {
            state: ArtifactValidationState::Omitted,
            format: format.map(format_label),
            boundary: None,
            range: None,
            structure_count: 0,
        },
    }
}

const fn structure_count(structure: &ArtifactStructure<'_>) -> usize {
    match structure {
        ArtifactStructure::Der(report) => report.nodes.len(),
        ArtifactStructure::Executable(report) => report.sections.len(),
        ArtifactStructure::Png(report) => report.chunks.len(),
        ArtifactStructure::Zip(report) => report.entry_count,
    }
}

pub(super) const fn unsupported_validation() -> ValidationSummary {
    ValidationSummary {
        state: ArtifactValidationState::Unsupported,
        format: None,
        boundary: None,
        range: None,
        structure_count: 0,
    }
}

pub(super) const fn format_label(format: ArtifactValidationFormat) -> AnalysisFormat {
    match format {
        ArtifactValidationFormat::Der => AnalysisFormat::Der,
        ArtifactValidationFormat::Elf => AnalysisFormat::Elf,
        ArtifactValidationFormat::PortableExecutable => AnalysisFormat::PortableExecutable,
        ArtifactValidationFormat::Png => AnalysisFormat::Png,
        ArtifactValidationFormat::Zip => AnalysisFormat::Zip,
    }
}

const fn boundary_label(boundary: ArtifactBoundaryEvidence) -> AnalysisBoundary {
    match boundary {
        ArtifactBoundaryEvidence::PngIend => AnalysisBoundary::PngIend,
        ArtifactBoundaryEvidence::DerEncodedLength => AnalysisBoundary::DerEncodedLength,
        ArtifactBoundaryEvidence::ZipEndRecord => AnalysisBoundary::ZipEndRecord,
    }
}

/// Construct the exact origin of a member extracted by the canonical ZIP parser
#[must_use]
pub fn archive_member_origin(
    parent_index: usize,
    archive_length: usize,
    metadata: &ZipArtifactEntryMetadata,
) -> ArtifactOrigin {
    let (raw_name_sha256, raw_name_hex_preview) = archive_member_name(metadata);
    ArtifactOrigin::ArchiveMember {
        parent_index,
        archive_range: complete_range(archive_length),
        entry_index: metadata.index,
        raw_name_sha256,
        raw_name_hex_preview,
        compressed_size: metadata.compressed_size,
        expanded_size: metadata.expanded_size,
    }
}

/// Construct a member origin anchored to a validated source archive range
#[must_use]
pub fn source_archive_member_origin(
    archive_sha256: &str,
    archive_length: usize,
    metadata: &ZipArtifactEntryMetadata,
) -> ArtifactOrigin {
    let (raw_name_sha256, raw_name_hex_preview) = archive_member_name(metadata);
    ArtifactOrigin::SourceArchiveMember {
        archive_range: complete_range(archive_length),
        archive_sha256: archive_sha256.to_owned(),
        entry_index: metadata.index,
        raw_name_sha256,
        raw_name_hex_preview,
        compression_method: metadata.compression_method,
        compressed_size: metadata.compressed_size,
        expanded_size: metadata.expanded_size,
        crc32: metadata.crc32,
        local_header_offset: metadata.local_header_offset,
    }
}

fn archive_member_name(metadata: &ZipArtifactEntryMetadata) -> (String, String) {
    (
        sha256(&metadata.raw_name),
        bytes_hex_preview(&metadata.raw_name, 32),
    )
}

fn bytes_hex_preview(input: &[u8], maximum: usize) -> String {
    bytes::encode_hex(input.get(..input.len().min(maximum)).unwrap_or_default())
}

pub(super) const fn complete_range(length: usize) -> FileRange {
    FileRange { offset: 0, length }
}
