//! Classification of parser errors and reports into canonical validation outcomes

use super::model::{
    ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
    ArtifactValidationFailure, ArtifactValidationFormat, ArtifactValidationOutcome,
};
use crate::artifact::{
    ArtifactError, DerError, FileRange, PngError, PngReport,
    zip::{ZipArtifactError, ZipArtifactLimits, ZipArtifactOmissionReason, ZipArtifactReport},
};

pub(super) const fn classify_der_error<'a>(
    format: ArtifactValidationFormat,
    input_range: FileRange,
    error: DerError,
) -> ArtifactValidationOutcome<'a> {
    match error {
        DerError::ObjectTooLarge { length, maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::DerObjectLimit { length, maximum },
        },
        DerError::DepthLimitExceeded { maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::DerDepthLimit { maximum },
        },
        DerError::NodeLimitExceeded { maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::DerNodeLimit { maximum },
        },
        DerError::InvalidLimits => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::InvalidParserPolicy { format },
        },
        DerError::AllocationFailure => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::AllocationFailure,
        },
        error @ (DerError::InvalidBoundary { .. } | DerError::InvalidDer) => {
            ArtifactValidationOutcome::Rejected {
                format,
                input_range,
                reason: ArtifactValidationFailure::Der(error),
            }
        }
    }
}

pub(super) const fn classify_png_error<'a>(
    format: ArtifactValidationFormat,
    input_range: FileRange,
    error: PngError,
) -> ArtifactValidationOutcome<'a> {
    match error {
        PngError::InputTooLarge { length, maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::InputTooLarge { length, maximum },
        },
        PngError::TooManyChunks { maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::PngChunkLimit { maximum },
        },
        PngError::AllocationFailure => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::AllocationFailure,
        },
        PngError::InvalidLimits => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::InvalidParserPolicy { format },
        },
        error @ (PngError::InvalidSignature
        | PngError::TruncatedChunk
        | PngError::InvalidChunkType { .. }
        | PngError::InvalidChecksum { .. }
        | PngError::IhdrNotFirst
        | PngError::RepeatedIhdr
        | PngError::InvalidIhdrLength
        | PngError::InvalidIendLength
        | PngError::MissingIend) => ArtifactValidationOutcome::Rejected {
            format,
            input_range,
            reason: ArtifactValidationFailure::Png(error),
        },
    }
}

pub(super) const fn classify_zip_error<'a>(
    format: ArtifactValidationFormat,
    input_range: FileRange,
    error: ZipArtifactError,
) -> ArtifactValidationOutcome<'a> {
    match error {
        ZipArtifactError::ArchiveTooLarge { length, maximum } => {
            ArtifactValidationOutcome::Omitted {
                format: Some(format),
                input_range,
                reason: ArtifactResourceOmissionReason::ZipArchiveLimit { length, maximum },
            }
        }
        ZipArtifactError::EntryCountOutOfRange { count } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::ZipEntryCountOutOfRange { count },
        },
        ZipArtifactError::AllocationFailure => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::AllocationFailure,
        },
        ZipArtifactError::InvalidLimits { .. } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::InvalidParserPolicy { format },
        },
        error @ (ZipArtifactError::InvalidArchive | ZipArtifactError::AmbiguousEndRecords) => {
            ArtifactValidationOutcome::Rejected {
                format,
                input_range,
                reason: ArtifactValidationFailure::Zip(error),
            }
        }
    }
}

pub(super) const fn classify_executable_error<'a>(
    format: ArtifactValidationFormat,
    input_range: FileRange,
    error: ArtifactError,
) -> ArtifactValidationOutcome<'a> {
    match error {
        ArtifactError::ArtifactTooLarge { length, maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::ExecutableSizeLimit { length, maximum },
        },
        ArtifactError::LimitExceeded { field, maximum } => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::ExecutableTableLimit {
                field: std::borrow::Cow::Borrowed(field),
                maximum,
            },
        },
        ArtifactError::AllocationFailure => ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::AllocationFailure,
        },
        ArtifactError::UnsupportedFormat => ArtifactValidationOutcome::Unsupported { input_range },
        error @ (ArtifactError::InvalidRange { .. }
        | ArtifactError::InvalidHeader { .. }
        | ArtifactError::InvalidName { .. }
        | ArtifactError::UnmappedAddress { .. }
        | ArtifactError::AmbiguousAddress { .. }
        | ArtifactError::SourceHashMismatch
        | ArtifactError::R2JsonTooLarge { .. }
        | ArtifactError::InvalidR2Json { .. }) => ArtifactValidationOutcome::Rejected {
            format,
            input_range,
            reason: ArtifactValidationFailure::Executable(error),
        },
    }
}

pub(super) const fn png_result(report: PngReport<'_>) -> ArtifactValidationOutcome<'_> {
    ArtifactValidationOutcome::Validated {
        format: ArtifactValidationFormat::Png,
        range: FileRange {
            offset: 0,
            length: report.bytes_after_iend_range.offset,
        },
        boundary: ArtifactBoundaryEvidence::PngIend,
        structure: ArtifactStructure::Png(report),
    }
}

pub(super) fn zip_result<'a>(
    format: ArtifactValidationFormat,
    input_range: FileRange,
    limits: ZipArtifactLimits,
    report: ZipArtifactReport,
) -> ArtifactValidationOutcome<'a> {
    if report
        .omissions
        .iter()
        .any(|omission| matches!(omission.reason, ZipArtifactOmissionReason::EntryCountLimit))
    {
        return ArtifactValidationOutcome::Omitted {
            format: Some(format),
            input_range,
            reason: ArtifactResourceOmissionReason::ZipEntryLimit {
                count: report.entry_count,
                maximum: limits.max_entries,
            },
        };
    }
    ArtifactValidationOutcome::Validated {
        format,
        range: input_range,
        boundary: ArtifactBoundaryEvidence::ZipEndRecord,
        structure: ArtifactStructure::Zip(report),
    }
}
