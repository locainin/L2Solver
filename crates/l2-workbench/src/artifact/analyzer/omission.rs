//! Explicit omission reasons for bounded artifact analysis

use super::model::{AnalysisFormat, AnalysisStage};
use crate::{
    artifact::{FileRange, zip::ZipArtifactOmissionReason},
    derivation::Operation,
};
use serde::{Deserialize, Serialize};

/// Why one requested analysis step or output was not retained
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnalysisOmission {
    /// The operation-wide source read limit prevented opening this source for analysis
    SourceReadLimit {
        /// Source bytes that were not read
        length: u64,
        /// Reserved bytes required to analyze and recheck the source
        required: u64,
        /// Bytes still available for source admission
        remaining: u64,
        /// Operation-wide source read limit
        maximum: u64,
    },
    /// A validated file range could not be reread for publication within the source limit
    SourceRangeOutputReadLimit {
        /// Exact range length requiring publication
        length: u64,
        /// Source read bytes available after required checks
        remaining: u64,
        /// Operation-wide source read limit
        maximum: u64,
    },
    /// File-backed structural validation could not complete within its limits
    SourceRangeValidationLimit {
        /// Format selected for structural inspection
        format: AnalysisFormat,
        /// Reader or metadata limit that stopped validation
        reason: String,
    },
    /// Expanded ZIP members were not retained because their source archive was omitted
    SourceArchiveMembersOmitted {
        /// Exact archive range in the immutable source
        range: FileRange,
        /// Number of expanded members omitted with their parent
        count: usize,
    },
    /// An archive member was already omitted by the ZIP parser
    SourceArchiveMemberOmission {
        /// Exact archive range in the immutable source
        range: FileRange,
        /// Zero-based central-directory entry index
        entry_index: usize,
        /// Parser reason the entry could not be expanded
        reason: ZipArtifactOmissionReason,
    },
    /// An expanded source archive member exceeded the remaining output budget
    SourceArchiveMemberOutputLimit {
        /// Exact archive range in the immutable source
        range: FileRange,
        /// Zero-based central-directory entry index
        entry_index: usize,
        /// Expanded member length
        length: usize,
        /// Output bytes available before this member
        remaining: usize,
    },
    /// Work required to retain a source archive member exceeded the remaining budget
    SourceArchiveMemberWorkLimit {
        /// Exact archive range in the immutable source
        range: FileRange,
        /// Zero-based central-directory entry index
        entry_index: usize,
        /// Work stage stopped by the limit
        stage: AnalysisStage,
        /// Work bytes required by the stage
        requested: usize,
        /// Work bytes available before this stage
        remaining: usize,
    },
    /// A whole-source streaming transformation was incomplete or rejected
    SourceStreamTransform {
        /// Operation attempted when one was selected
        operation: Option<Operation>,
        /// Resource, depth, or transform failure
        reason: String,
    },
    /// The shared evidence Case has no remaining space for another source object
    CaseBlobLimit {
        /// Maximum aggregate bytes retained by the Case
        maximum: usize,
    },
    /// Range discovery has bounded windows and may omit whole-source work or larger objects
    SourceRangeCoverage {
        /// Largest object guaranteed to fit within overlapping source windows
        max_object_bytes: usize,
        /// Candidate observations omitted by configured budgets
        omitted_candidates: usize,
        /// ZIP candidates stopped before directory parsing by the entry-count limit
        zip_entry_count_limited: usize,
        /// Retained objects whose signature catalogue scan did not fit its budget
        signature_scans_omitted: usize,
        /// Source positions without a complete bounded-object discovery window
        uncovered_range: Option<FileRange>,
    },
    /// Coverage of bounded object discovery within one transformed stream
    DerivedStreamRangeCoverage {
        /// SHA-256 of the complete transformed stream
        output_sha256: String,
        /// Largest object guaranteed to fit within overlapping stream windows
        max_object_bytes: usize,
        /// Candidate observations omitted by configured budgets
        omitted_candidates: usize,
        /// ZIP candidates stopped before directory parsing by the entry-count limit
        zip_entry_count_limited: usize,
        /// Retained objects whose signature scan did not fit its budget
        signature_scans_omitted: usize,
        /// Stream positions without a complete bounded-object discovery window
        uncovered_range: Option<FileRange>,
    },
    /// Source bytes exceeded the selected in-memory analysis ceiling
    InputLimit { length: usize, maximum: usize },
    /// The source could not fit in the retained output byte budget
    SourceOutputLimit { length: usize, maximum: usize },
    /// A discovered object could not fit in the total output byte budget
    OutputLimit {
        parent_index: usize,
        length: usize,
        remaining: usize,
    },
    /// The unique-object count reached its configured ceiling
    ArtifactLimit { maximum: usize },
    /// Recursive inspection reached the configured depth ceiling
    DepthLimit {
        artifact_index: usize,
        maximum: usize,
    },
    /// A named scan or parser stage could not fit in the remaining work allowance
    WorkLimit {
        artifact_index: usize,
        stage: AnalysisStage,
        requested: usize,
        remaining: usize,
    },
    /// The signature catalogue was skipped because its separate scan allowance was exhausted
    SignatureScanLimit {
        artifact_index: usize,
        requested: usize,
        remaining: usize,
    },
    /// The selected format validator reported a concrete resource or allocation limit
    ValidationLimit {
        artifact_index: usize,
        format: Option<AnalysisFormat>,
        reason: String,
    },
    /// A transform candidate exceeded the canonical derivation input ceiling
    TransformInputLimit {
        artifact_index: usize,
        length: usize,
        maximum: usize,
    },
    /// A canonical proposal failed while applying its existing operation
    TransformFailed {
        artifact_index: usize,
        operation: Operation,
        message: String,
    },
    /// A validated ZIP entry had no expanded member bytes
    ZipMember {
        artifact_index: usize,
        entry_index: usize,
        reason: ZipArtifactOmissionReason,
    },
    /// Embedded discovery did not inspect all requested positions or candidates
    EmbeddedDiscovery {
        artifact_index: usize,
        output_candidates: usize,
        unvalidated_candidates: usize,
        #[serde(default)]
        zip_entry_count_limited: usize,
        unscanned_range: Option<FileRange>,
    },
    /// The requested salvage mode has no supported partial-repair operation for this input
    SalvageUnsupported,
}

impl AnalysisOmission {
    /// Report whether this omission means the source exceeded the selected input ceiling
    #[must_use]
    pub const fn is_input_limit(&self) -> bool {
        matches!(self, Self::InputLimit { .. })
    }

    /// Report whether salvage was requested without a supported partial-repair operation
    #[must_use]
    pub const fn is_salvage_unsupported(&self) -> bool {
        matches!(self, Self::SalvageUnsupported)
    }
}
