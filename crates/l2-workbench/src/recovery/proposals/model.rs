use crate::{
    allocation::VectorAllocationError,
    derivation::{Base64Alphabet, Base64Padding, Operation, Recipe},
};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Number of canonical operations checked by one complete proposal pass
pub const TRANSFORM_PROPOSAL_OPERATION_COUNT: usize = 7;

/// Version of the syntax proposal algorithm and serialized assessment format
pub const TRANSFORM_PROPOSAL_FORMAT_VERSION: u16 = 2;

/// Upper bound for byte visits in one complete syntax assessment pass
///
/// Hexadecimal and Base64 syntax each scan the input once. Gzip may scan two
/// disjoint optional fields and then checksum the header, so reserve two input
/// lengths for that operation. Zlib reads at most six fixed header bytes
#[must_use]
pub fn transform_proposal_scan_work_bound(input_length: usize) -> Option<usize> {
    if input_length == 0 {
        return Some(0);
    }

    // Seven input-length passes cover hex, four Base64 modes, and both gzip scans
    // The six-byte addition covers the optional zlib dictionary identifier
    input_length
        .checked_mul(TRANSFORM_PROPOSAL_OPERATION_COUNT)
        .and_then(|work| work.checked_add(6))
}

/// Caller-resolved limits for returned proposals and eligibility assessments
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct TransformProposalBudget {
    /// Maximum number of unique eligible execution recipes to return
    pub max_candidates: usize,
    /// Maximum number of per-operation eligibility assessments to return
    pub max_reports: usize,
}

/// One eligible single-operation recipe with the evidence supporting its proposal
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransformProposal {
    /// Canonical recipe containing the proposed operation
    pub recipe: Recipe,
    /// Complete syntax or header evidence used for eligibility
    pub evidence: TransformEvidence,
}

/// Eligibility evidence attached to one proposed operation
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformEvidence {
    /// Every input byte is part of a non-empty, even-length hexadecimal string
    HexSyntax { digit_count: usize },
    /// The complete input satisfies one canonical Base64 alphabet and padding mode
    Base64Syntax {
        alphabet: Base64Alphabet,
        padding: Base64Padding,
        encoded_bytes: usize,
        decoded_bytes: usize,
    },
    /// The gzip header, including any optional fields and header checksum, is valid
    GzipHeader {
        header_bytes: usize,
        flags: u8,
        header_crc_checked: bool,
    },
    /// The RFC 1950 header is valid, including a complete dictionary identifier when present
    ZlibHeader {
        cmf: u8,
        flg: u8,
        dictionary_id: Option<u32>,
    },
}

/// Why a syntactic candidate was not eligible for a proposal
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformIneligibility {
    /// Empty input has no bytes that identify an encoding or compression format
    EmptyInput,
    /// Hexadecimal input has an odd number of digits
    OddHexLength,
    /// Hexadecimal input contains a byte outside the ASCII hexadecimal alphabet
    InvalidHexDigit { offset: usize },
    /// The complete Base64 input fails the selected alphabet or padding rules
    InvalidBase64Syntax,
    /// The input does not contain a complete valid gzip header
    InvalidGzipHeader,
    /// The input does not contain a complete valid RFC 1950 header
    InvalidZlibHeader,
}

/// Result of checking one supported canonical operation against the complete input
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransformAssessment {
    /// Operation checked in stable format order
    pub operation: Operation,
    /// Eligibility evidence or the reason no proposal was made
    pub result: TransformAssessmentResult,
}

/// Eligibility decision and, when eligible, its unique recipe's retention or alias status
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformAssessmentResult {
    /// Complete syntax or header evidence supports a proposal
    Eligible {
        evidence: TransformEvidence,
        disposition: TransformProposalDisposition,
    },
    /// The input does not satisfy this operation's complete syntax or header
    Ineligible { reason: TransformIneligibility },
}

/// Whether an eligible operation was retained, omitted, or aliases an earlier Base64 mode
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformProposalDisposition {
    /// The recipe is present in the returned proposal list
    Proposed,
    /// This operation is eligible, but its execution-class budget was full
    OmittedByCandidateBudget,
    /// This syntax mode decodes to the same bytes as an earlier eligible Base64 mode
    AliasOf {
        /// First eligible Base64 operation in the fixed assessment order
        representative: Operation,
    },
}

/// Counts for eligible candidates and assessments omitted by caller-selected budgets
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransformProposalOmissions {
    /// Unique eligible recipes omitted by the candidate budget
    pub candidates: usize,
    /// Per-operation assessments omitted by the report budget
    pub reports: usize,
}

/// Deterministic proposals, bounded assessments, and explicit omission counts
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransformProposalReport {
    /// Unique eligible one-operation recipes in stable format order
    pub proposals: Vec<TransformProposal>,
    /// Per-operation results up to the caller-selected report budget
    pub assessments: Vec<TransformAssessment>,
    /// Unique eligible execution classes and assessments left out by the selected budgets
    pub omissions: TransformProposalOmissions,
}

pub type ProposalMemoryError = VectorAllocationError;

#[expect(
    clippy::expl_impl_clone_on_copy,
    reason = "VectorAllocationError is defined in allocation/vector.rs outside this module"
)]
impl Clone for VectorAllocationError {
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for VectorAllocationError {}

impl fmt::Display for VectorAllocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(error) => error.fmt(formatter),
            Self::Allocation => formatter.write_str("recovery vector allocation failed"),
        }
    }
}

impl Error for VectorAllocationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Memory(error) => Some(error),
            Self::Allocation => None,
        }
    }
}
