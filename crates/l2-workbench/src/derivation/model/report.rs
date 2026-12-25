use super::recipe::{Constraint, Operation};
use serde::{Deserialize, Serialize};

/// Completion describes the recipe run, not whether any external system accepts the bytes
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DerivationStatus {
    Completed,
    Failed { step_index: usize },
}

/// The recorded outcome of one recipe step
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepStatus {
    Applied,
    Failed { error: StepFailure },
    Skipped { after_step: usize },
}

/// A bounded, machine-readable reason an operation could not be applied
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepFailure {
    OperandRequiresCase,
    InvalidHexLength {
        length: usize,
    },
    InvalidHexDigit {
        offset: usize,
    },
    InvalidBase64,
    EmptyXorKey,
    CounterValueOutOfRange {
        initial_counter: u64,
        maximum: u64,
    },
    CounterExhausted,
    InvalidAesGcmParameters,
    InvalidAesGcmLayout,
    AuthenticatedDecryptionFailed,
    InvalidScryptParameters,
    XorKeyTooLong {
        length: usize,
        limit: usize,
    },
    SliceOutOfBounds {
        start: usize,
        length: usize,
        input_length: usize,
    },
    SelectionOutOfBounds {
        index: usize,
        input_length: usize,
    },
    InvalidBitsPerByte {
        bits_per_byte: u8,
    },
    IncompleteBitGroup {
        selected_bits: usize,
        bits_per_byte: u8,
    },
    InvalidBitStride {
        stride_bits: usize,
    },
    InvalidBitPhase {
        phase: usize,
        stride_bits: usize,
    },
    BitRangeOverflow,
    BitRangeOutOfBounds {
        start_bit: usize,
        bit_count: usize,
        input_bits: usize,
    },
    BitSelectionOutOfBounds {
        index: usize,
        input_bits: usize,
    },
    PermutationLengthMismatch {
        length: usize,
        input_length: usize,
    },
    PermutationIndexOutOfBounds {
        index: usize,
        input_length: usize,
    },
    DuplicatePermutationIndex {
        index: usize,
    },
    OutputLimitExceeded {
        limit: usize,
    },
    IntermediateBudgetExceeded {
        limit: usize,
    },
    WorkBudgetExceeded {
        limit: usize,
    },
    AllocationFailed,
    InvalidCompressedStream,
    TrailingCompressedData,
}

/// A bounded explanation for an explicit constraint result
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConstraintFailure {
    LengthMismatch { expected: usize, actual: usize },
    PrefixMismatch,
    Sha256Mismatch { actual_hex: String },
    InvalidSha256Expectation,
    PrefixTooLong { length: usize, limit: usize },
    InvalidUtf8,
    InvalidJson,
    InvalidChecksumParameters,
    ChecksumMismatch { expected: u32, actual: u32 },
    InvalidAesGcmParameters,
    AuthenticatedDecryptionFailed,
    OperandRequiresCase,
}

/// Constraints are syntactic or structural checks, never independent credential validation
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConstraintStatus {
    Satisfied,
    Violated { reason: ConstraintFailure },
    Invalid { reason: ConstraintFailure },
    NotEvaluated { after_step: usize },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepReport {
    pub operation: Operation,
    #[serde(default)]
    pub operand_provenance: Vec<OperandProvenance>,
    pub input_length: Option<usize>,
    pub input_sha256: Option<String>,
    pub output_length: Option<usize>,
    pub output_sha256: Option<String>,
    pub status: StepStatus,
}

/// Exact retained bytes used to resolve one operation parameter
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperandProvenance {
    pub slot: OperandSlot,
    pub provider_node: u64,
    pub provider_blob: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

/// Name of the operation parameter supplied by a retained byte range
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperandSlot {
    Seed,
    Key,
    Nonce,
    AssociatedData,
    Salt,
}

/// Recipe location that owns one external operand reference
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperandLocation {
    Step { step_index: usize },
    Constraint { constraint_index: usize },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintReport {
    pub constraint: Constraint,
    #[serde(default)]
    pub operand_provenance: Vec<OperandProvenance>,
    pub status: ConstraintStatus,
}

/// Auditable result with the last successful bytes retained when a step fails
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivationReport {
    pub status: DerivationStatus,
    pub input_length: usize,
    pub input_sha256: String,
    pub output: Vec<u8>,
    pub output_sha256: String,
    pub steps: Vec<StepReport>,
    pub constraints: Vec<ConstraintReport>,
    pub intermediate_bytes: usize,
    pub work_bytes: usize,
}
