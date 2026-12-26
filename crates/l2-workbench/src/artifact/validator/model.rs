//! Public types, outcomes, omissions, and policies for structural artifact validation

use crate::artifact::{
    ArtifactError, ArtifactReport, DerError, DerLimits, DerReport, FileRange, PngError, PngLimits,
    PngReport,
    zip::{MAX_ZIP_ARCHIVE_BYTES, ZipArtifactError, ZipArtifactLimits, ZipArtifactReport},
};
use core::fmt;

/// Format selected for structural artifact validation
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactValidationFormat {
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

/// Boundary evidence supplied by the selected existing parser
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactBoundaryEvidence {
    /// PNG parser reached IEND; image completeness and decoding are outside its checks
    PngIend,
    /// DER parser accepted its supported subset and the encoded length consumed the range
    DerEncodedLength,
    /// ZIP parser checked the archive end record and directory at the selected range end
    ZipEndRecord,
}

/// Parsed facts retained from the existing format-specific parser
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArtifactStructure<'a> {
    /// DER tags and values tied to the supplied bytes
    Der(DerReport),
    /// PE or ELF header, table, and mapping facts
    Executable(ArtifactReport),
    /// PNG chunks and their exact source ranges
    Png(PngReport<'a>),
    /// ZIP directory, member metadata, and any member-level omissions
    Zip(ZipArtifactReport),
}

/// Typed structural rejection returned by an existing parser
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArtifactValidationFailure {
    /// DER parser rejection
    Der(DerError),
    /// PNG parser rejection
    Png(PngError),
    /// ZIP parser rejection
    Zip(ZipArtifactError),
    /// PE or ELF parser rejection
    Executable(ArtifactError),
}

/// Why validation work or report data was omitted by a resource limit
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ArtifactResourceOmissionReason {
    /// The selected byte slice exceeded an input ceiling
    InputTooLarge { length: usize, maximum: usize },
    /// The PNG parser reached its chunk-count ceiling
    PngChunkLimit { maximum: usize },
    /// A DER parser limit stopped structural validation
    DerObjectLimit { length: usize, maximum: usize },
    /// A DER nesting limit stopped structural validation
    DerDepthLimit { maximum: usize },
    /// A DER node limit stopped structural validation
    DerNodeLimit { maximum: usize },
    /// A ZIP archive exceeded its parser input ceiling
    ZipArchiveLimit { length: usize, maximum: usize },
    /// ZIP directory validation was skipped after its entry-count ceiling
    ZipEntryLimit { count: usize, maximum: usize },
    /// A parser could not reserve bounded report storage
    AllocationFailure,
    /// The ZIP entry count cannot fit the current platform's report field
    ZipEntryCountOutOfRange { count: u64 },
    /// The executable parser reached its image-size ceiling
    ExecutableSizeLimit { length: usize, maximum: usize },
    /// The executable parser reached a table-count ceiling
    ExecutableTableLimit {
        field: std::borrow::Cow<'static, str>,
        maximum: usize,
    },
    /// A parser rejected the configured limits before examining the bytes
    InvalidParserPolicy { format: ArtifactValidationFormat },
}

/// One deterministic result from an artifact validation attempt
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArtifactValidationOutcome<'a> {
    /// Existing parser checks passed and established their exact selected range
    /// This is structural evidence, not a claim of complete format conformance or safety
    Validated {
        /// Format accepted by the structural parser
        format: ArtifactValidationFormat,
        /// Exact source range accepted by the parser, relative to this input
        range: FileRange,
        /// Parser evidence that established the range boundary
        boundary: ArtifactBoundaryEvidence,
        /// Format-specific structural report
        structure: ArtifactStructure<'a>,
    },
    /// PE or ELF structures parsed, but no format-defined whole-file end was proven
    BoundaryUnproven {
        /// Format reported by the existing executable parser
        format: ArtifactValidationFormat,
        /// Caller-supplied byte range inspected by the parser
        input_range: FileRange,
        /// Format-specific static inspection report
        structure: ArtifactStructure<'a>,
    },
    /// A selected candidate failed the existing structural parser
    Rejected {
        /// Format candidate supplied or selected for parsing
        format: ArtifactValidationFormat,
        /// Complete input range considered by the parser
        input_range: FileRange,
        /// Typed parser rejection
        reason: ArtifactValidationFailure,
    },
    /// No enabled validator had an applicable format candidate
    Unsupported {
        /// Complete input range considered by automatic detection
        input_range: FileRange,
    },
    /// A resource or output budget prevented a conclusive validation result
    Omitted {
        /// Candidate format, when detection or explicit selection identified one
        format: Option<ArtifactValidationFormat>,
        /// Complete input range considered
        input_range: FileRange,
        /// Budget or allocation reason
        reason: ArtifactResourceOmissionReason,
    },
}

/// Caller-controlled budgets for artifact validation
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ArtifactValidationPolicy {
    /// Largest source slice dispatched to any parser
    pub max_input_bytes: usize,
    /// Structural limits passed to the existing PNG parser
    pub png_limits: PngLimits,
    /// Object, depth, inventory, and preview limits passed to the DER parser
    pub der_limits: DerLimits,
    /// Archive and expanded-member limits passed to the ZIP parser
    pub zip_limits: ZipArtifactLimits,
}

impl Default for ArtifactValidationPolicy {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_ZIP_ARCHIVE_BYTES,
            png_limits: PngLimits::default(),
            der_limits: DerLimits::default(),
            zip_limits: ZipArtifactLimits::default(),
        }
    }
}

/// Invalid resource policy that cannot be passed to the existing parsers
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactValidationPolicyError {
    /// The named policy field must be positive or within its supported range
    InvalidLimit { field: &'static str },
}

impl fmt::Display for ArtifactValidationPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit { field } => {
                write!(formatter, "artifact validation limit {field} is invalid")
            }
        }
    }
}

impl std::error::Error for ArtifactValidationPolicyError {}

/// Reusable bounded dispatcher over the existing artifact parsers
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArtifactValidator {
    pub(super) policy: ArtifactValidationPolicy,
}
