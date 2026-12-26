//! Public data model, policy limits, origins, reports, and error types for artifact analysis

use super::omission::AnalysisOmission;
use crate::{
    artifact::{EmbeddedFormat, FileRange, zip::ZipArtifactLimits},
    derivation::{self, Operation},
    job::MemoryError,
    recovery::{
        proposals::TransformEvidence,
        regions::{RegionCueOrigin, TransformRegionReport},
    },
};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Hard limits for one standalone artifact analysis
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalyzerLimits {
    /// Largest complete source object accepted for in-memory analysis
    pub max_input_bytes: usize,
    /// Maximum number of unique byte objects retained, including the source
    pub max_artifacts: usize,
    /// Maximum cumulative byte length of retained objects
    pub max_total_output_bytes: usize,
    /// Maximum accounted parser, scan, and transform work
    pub max_total_work_bytes: usize,
    /// Maximum total bytes passed to the signature catalogue
    pub max_signature_scan_bytes: usize,
    /// Largest input considered by the canonical transform proposer
    pub max_transform_input_bytes: usize,
    /// Largest output retained from any canonical transform
    pub max_transform_output_bytes: usize,
    /// Maximum expanded bytes charged across archive inspections
    pub max_zip_expanded_bytes: usize,
    /// Maximum number of parent-child derivation levels below the source
    pub max_depth: usize,
}

impl Default for AnalyzerLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: ZipArtifactLimits::default().max_archive_bytes,
            max_artifacts: 256,
            max_total_output_bytes: 128 * 1024 * 1024,
            max_total_work_bytes: 256 * 1024 * 1024,
            max_signature_scan_bytes: 128 * 1024 * 1024,
            max_transform_input_bytes: derivation::MAX_INPUT_BYTES,
            max_transform_output_bytes: derivation::MAX_OUTPUT_BYTES,
            max_zip_expanded_bytes: ZipArtifactLimits::default().max_total_expanded_bytes,
            max_depth: ZipArtifactLimits::default().max_depth,
        }
    }
}

/// Whether the analyzer may attempt independently supported partial recovery
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryMode {
    /// Keep only complete, parser-validated objects and canonical derivations
    Conservative,
    /// Request partial recovery where a supported independent method exists
    Salvage,
}

/// Caller-selected policy for one complete in-memory artifact analysis
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactAnalysisOptions {
    /// Resource limits shared across all objects discovered from the source
    pub limits: AnalyzerLimits,
    /// Recovery behavior requested for the source
    pub recovery: RecoveryMode,
}

impl Default for ArtifactAnalysisOptions {
    fn default() -> Self {
        Self {
            limits: AnalyzerLimits::default(),
            recovery: RecoveryMode::Conservative,
        }
    }
}

/// The structural validation state retained for one artifact
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactValidationState {
    /// An existing format parser accepted the selected range
    Validated,
    /// An executable parser accepted structures without proving a whole-file boundary
    BoundaryUnproven,
    /// A selected existing parser rejected the candidate
    Rejected,
    /// No enabled parser recognized a supported format candidate
    Unsupported,
    /// A resource policy prevented a conclusive validation result
    Omitted,
}

/// Stable structural format label retained in an analysis receipt
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalysisFormat {
    /// Canonical DER value
    Der,
    /// Executable and linkable format
    Elf,
    /// Portable Network Executable image
    #[serde(rename = "pe")]
    PortableExecutable,
    /// Portable Network Graphics image
    Png,
    /// ZIP archive
    Zip,
}

/// Stable parser boundary label retained in an analysis receipt
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalysisBoundary {
    /// PNG parser reached IEND
    PngIend,
    /// DER parser consumed the encoded object length
    DerEncodedLength,
    /// ZIP parser checked the archive end record
    ZipEndRecord,
}

/// Parser or scan stage whose work was stopped by the shared byte-work budget
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalysisStage {
    /// Hashing exact artifact bytes to establish their identity
    ArtifactIdentity,
    /// File-signature catalogue scan
    SignatureScan,
    /// Structural format validation
    ArtifactValidation,
    /// Embedded-object discovery
    EmbeddedDiscovery,
    /// Canonical transform execution
    TransformExecution,
    /// Canonical transform proposal scan
    TransformProposal,
}

/// Compact structural facts retained from an existing parser result
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationSummary {
    /// Result state from the canonical validator
    pub state: ArtifactValidationState,
    /// Format selected or identified by the validator
    pub format: Option<AnalysisFormat>,
    /// Boundary evidence supplied by the parser when validation completed
    pub boundary: Option<AnalysisBoundary>,
    /// Exact range accepted by the parser when a complete boundary was proven
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<FileRange>,
    /// Number of top-level chunks, nodes, sections, or archive entries parsed
    pub structure_count: usize,
}

/// Provenance for one retained source, carved object, archive member, or transform
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactOrigin {
    /// The exact input object supplied to the analyzer
    Source,
    /// A parser-validated range of the source stream, without a retained source blob
    SourceRange {
        /// Exact range in the source identified by the containing analysis receipt
        range: FileRange,
        /// Format selected by the existing embedded-object validator
        format: EmbeddedFormat,
    },
    /// A complete PNG or ZIP carved from the parent object's byte range
    EmbeddedObject {
        /// Parent artifact index whose bytes contain the carved range
        parent_index: usize,
        /// Exact object range relative to the parent bytes
        range: FileRange,
        /// Format selected by the existing embedded-object validator
        format: EmbeddedFormat,
    },
    /// Expanded member bytes validated by the existing ZIP parser
    ArchiveMember {
        /// Parent archive artifact index
        parent_index: usize,
        /// Archive range relative to the parent bytes
        archive_range: FileRange,
        /// Zero-based central-directory entry index
        entry_index: usize,
        /// SHA-256 of the raw archive member name
        raw_name_sha256: String,
        /// Bounded hexadecimal preview of the raw member name
        raw_name_hex_preview: String,
        /// Compressed size declared by the validated central directory
        compressed_size: u64,
        /// Expanded size checked by the ZIP parser
        expanded_size: u64,
    },
    /// Expanded member bytes validated against a ZIP range in the source
    SourceArchiveMember {
        /// Exact archive range in the source identified by the containing analysis
        archive_range: FileRange,
        /// SHA-256 of the complete validated archive range
        archive_sha256: String,
        /// Zero-based central-directory entry index
        entry_index: usize,
        /// SHA-256 of the raw archive member name
        raw_name_sha256: String,
        /// Bounded hexadecimal preview of the raw member name
        raw_name_hex_preview: String,
        /// ZIP compression method recorded by the validated directory
        compression_method: u16,
        /// Compressed size declared by the validated directory
        compressed_size: u64,
        /// Expanded size checked by the ZIP parser
        expanded_size: u64,
        /// CRC-32 checked against the expanded member bytes
        crc32: u32,
        /// Member local-header offset within the archive range
        local_header_offset: u64,
    },
    /// Bytes produced by one syntax-gated canonical operation
    Transformation {
        /// Parent artifact index containing the complete transform input
        parent_index: usize,
        /// Exact input range relative to the parent bytes
        input_range: FileRange,
        /// Canonical operation selected by the proposal engine
        operation: Operation,
        /// Syntax or header evidence supporting the proposal
        evidence: TransformEvidence,
        /// Exact observations that selected a subrange, empty for a whole-input proposal
        #[serde(default)]
        cue_origins: Vec<RegionCueOrigin>,
    },
}

/// Region-specific transform results retained for one analyzed artifact
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRegionTransformReport {
    /// Index of the original artifact whose bytes were scanned
    pub artifact_index: usize,
    /// Exact region proposals and their independent negative scopes
    pub report: TransformRegionReport,
}

/// One unique byte object and every independent origin that produced it
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalyzedArtifact {
    /// Stable zero-based index in the containing report
    pub index: usize,
    /// All known source and parent relationships for these exact bytes
    pub origins: Vec<ArtifactOrigin>,
    /// SHA-256 of the exact retained artifact bytes
    pub sha256: String,
    /// File-signature catalogue matches observed in the artifact
    pub signature_match_count: usize,
    /// Whether the catalogue scan completed within its input budget
    pub signatures_scanned: bool,
    /// Structural result from the existing artifact validator
    pub validation: ValidationSummary,
    /// Exact retained bytes, stored separately in the persistent analysis cache
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Analysis completeness for one source object
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    /// Supported analysis and all requested work finished within limits
    Complete,
    /// The source was analyzed, but no supported complete object or derivation was found
    Unsupported,
    /// One or more requested inputs or analysis stages were limited or unavailable
    Partial,
}

/// Bounded findings and exact bytes retained from one source object
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactAnalysis {
    /// SHA-256 of the exact input bytes, even when an input limit blocks inspection
    pub source_sha256: String,
    /// Number of bytes in the exact source object
    pub source_length: usize,
    /// Unique retained byte objects in deterministic discovery order
    pub artifacts: Vec<AnalyzedArtifact>,
    /// Overall completion state for the requested analysis
    pub status: AnalysisStatus,
    /// Work and output limits that left analysis incomplete
    pub omissions: Vec<AnalysisOmission>,
    /// Syntax assessments scoped to each selected byte region
    #[serde(default)]
    pub region_transform_reports: Vec<ArtifactRegionTransformReport>,
    /// Accounted byte work charged, including conservative failed-attempt reservations
    pub work_bytes: usize,
    /// Declared ZIP member bytes charged, including failed extraction attempts
    #[serde(default)]
    pub zip_expanded_work_bytes: usize,
}

impl ArtifactAnalysis {
    /// Return true only when the requested analysis completed with supported evidence
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.status, AnalysisStatus::Complete)
    }
}

/// Invalid analysis policy or bounded metadata allocation failure
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnalyzerError {
    /// The named analysis limit must be positive
    InvalidLimit { field: &'static str },
    /// The trusted source digest is not lowercase SHA-256 hexadecimal
    InvalidSourceHash,
    /// A bounded analysis metadata allocation could not be reserved
    AllocationFailure,
    /// The shared live-memory budget could not admit an analysis allocation
    Memory(MemoryError),
    /// A proposed operation has no shared-memory admission model
    UnsupportedMemoryOperation,
}

impl fmt::Display for AnalyzerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit { field } => {
                write!(formatter, "artifact analysis limit {field} is invalid")
            }
            Self::InvalidSourceHash => {
                formatter.write_str("artifact analysis source SHA-256 is invalid")
            }
            Self::AllocationFailure => formatter.write_str("artifact analysis allocation failed"),
            Self::Memory(error) => write!(
                formatter,
                "artifact analysis memory admission failed: {error}"
            ),
            Self::UnsupportedMemoryOperation => {
                formatter.write_str("artifact analysis operation lacks memory admission")
            }
        }
    }
}

impl Error for AnalyzerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Memory(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MemoryError> for AnalyzerError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}
