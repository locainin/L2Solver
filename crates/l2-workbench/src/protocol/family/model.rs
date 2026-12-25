use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::protocol::observation::{
    ObservationCohort, ObservationCoverage, ObservationError, ObservationReport,
};
use crate::protocol::{ByteRange, MAX_MESSAGE_BYTES, MAX_PROTOCOL_BYTES};

/// Maximum number of message samples admitted to one family pass
pub const DEFAULT_MAX_FAMILY_SAMPLES: usize = 64;
/// Maximum requested byte ranges considered by one family pass
pub const DEFAULT_MAX_FAMILY_RANGES: usize = 4_096;
/// Maximum selector alternatives retained from one observation pass
pub const DEFAULT_MAX_FAMILY_SELECTORS: usize = 32;
/// Maximum supported values retained for one selector
pub const DEFAULT_MAX_FAMILY_VALUES: usize = 16;
/// Maximum logical bytes retained for family metadata
pub const DEFAULT_MAX_FAMILY_REPORT_BYTES: usize = 1024 * 1024;

/// Work, byte, and report bounds for one message-family discovery pass
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageFamilyLimits {
    /// Maximum input messages inspected in caller order
    pub max_samples: usize,
    /// Maximum bytes inspected from any one message
    pub max_message_bytes: usize,
    /// Maximum aggregate input bytes inspected
    pub max_total_bytes: usize,
    /// Inclusive final byte offset considered for family selectors
    pub max_selector_offset: usize,
    /// Maximum selector width in bytes
    pub max_selector_width: usize,
    /// Distinct training sessions required to support one family value
    pub min_training_sessions_per_family: usize,
    /// Maximum sample-specific byte ranges requested from observation analysis
    pub max_candidate_ranges: usize,
    /// Maximum selector alternatives retained
    pub max_selectors: usize,
    /// Maximum family values retained for one selector
    pub max_families_per_selector: usize,
    /// Maximum analysis steps performed by observation and family grouping
    pub max_work_units: usize,
    /// Maximum logical metadata bytes retained by the report
    pub max_report_bytes: usize,
}

impl Default for MessageFamilyLimits {
    fn default() -> Self {
        Self {
            max_samples: DEFAULT_MAX_FAMILY_SAMPLES,
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_total_bytes: MAX_PROTOCOL_BYTES,
            max_selector_offset: 15,
            max_selector_width: 4,
            min_training_sessions_per_family: 2,
            max_candidate_ranges: DEFAULT_MAX_FAMILY_RANGES,
            max_selectors: DEFAULT_MAX_FAMILY_SELECTORS,
            max_families_per_selector: DEFAULT_MAX_FAMILY_VALUES,
            max_work_units: 1_000_000,
            max_report_bytes: DEFAULT_MAX_FAMILY_REPORT_BYTES,
        }
    }
}

/// One supported exact selector value and its training and held-out observations
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageFamily {
    /// Exact bytes selected by this family
    pub value: Vec<u8>,
    /// Caller sample IDs supporting the value in training
    pub training_samples: Vec<u64>,
    /// Distinct session IDs supporting the value in training
    pub training_sessions: Vec<u64>,
    /// Caller sample IDs that matched this frozen value in holdout
    pub heldout_samples: Vec<u64>,
    /// Distinct session IDs that matched this frozen value in holdout
    pub heldout_sessions: Vec<u64>,
    /// Indices into the retained observation report for training provenance
    pub training_observation_indices: Vec<usize>,
    /// Indices into the retained observation report for held-out provenance
    pub heldout_observation_indices: Vec<usize>,
}

/// Why one observed message did not match a retained family value
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnassignedFamilyReason {
    /// The requested selector range was outside the message
    RangeUnavailable,
    /// The raw fact could not be retained under an observation limit
    ObservationOmitted,
    /// The training value lacked support from enough distinct sessions
    InsufficientTrainingSupport,
    /// The training value was supported but fell beyond the family retention limit
    FamilyLimit,
    /// The held-out value was absent from the frozen training selector
    UnseenValue,
}

impl UnassignedFamilyReason {
    /// Stable machine-readable reason for this unassigned observation
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RangeUnavailable => "range_unavailable",
            Self::ObservationOmitted => "observation_omitted",
            Self::InsufficientTrainingSupport => "insufficient_training_support",
            Self::FamilyLimit => "family_limit",
            Self::UnseenValue => "unseen_value",
        }
    }
}

/// Sample retained as evidence but not assigned to a supported selector value
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnassignedFamilyObservation {
    /// Caller-provided sample identifier
    pub sample: u64,
    /// Exact selected bytes, absent when the range could not be observed
    pub value: Option<Vec<u8>>,
    /// Reason the sample did not receive a family assignment
    pub reason: UnassignedFamilyReason,
    /// Index in the retained observation report, when its raw fact was retained
    pub observation_index: Option<usize>,
}

/// One bounded selector alternative scoped to a source, capture scope, and direction
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageFamilySelector {
    /// Source/scope/direction cohort used for exact value comparison
    pub cohort: ObservationCohort,
    /// Half-open selector range relative to every message in the cohort
    pub range: ByteRange,
    /// Supported exact values learned from training only
    pub families: Vec<MessageFamily>,
    /// Messages whose value was unknown, unsupported, or not observable
    pub unassigned: Vec<UnassignedFamilyObservation>,
    /// Training observations covered this complete range without omission
    pub training_coverage_complete: bool,
    /// Number of additional supported values omitted by the family cap
    pub omitted_families: usize,
}

/// Aggregate input, work, and selector coverage for one family pass
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageFamilyReport {
    /// Retained selector alternatives, ordered by cohort and byte range
    pub selectors: Vec<MessageFamilySelector>,
    /// Raw region observations and source provenance used by the selectors
    pub observations: ObservationReport,
    /// Input and per-region observation coverage
    pub observation_coverage: ObservationCoverage,
    /// Total supplied messages, including messages beyond `max_samples`
    pub samples_seen: usize,
    /// Number of input messages assigned to the training partition
    pub training_samples: usize,
    /// Number of input messages assigned to the held-out partition
    pub heldout_samples: usize,
    /// Requested sample/range pairs skipped by the family range cap
    pub omitted_candidate_ranges: usize,
    /// Sample/range pairs skipped to leave room for complete region facts
    pub omitted_report_budget_ranges: usize,
    /// Supported selector alternatives omitted by report or selector limits
    pub omitted_selectors: usize,
    /// Logical bytes retained for selector metadata and observations
    pub report_bytes_retained: usize,
    /// True only when the supplied inputs and every considered region fit the limits
    pub complete: bool,
}

/// Invalid training partition, resource limits, or bounded allocation during family discovery
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageFamilyError {
    /// One or more required resource limits are zero or exceed supported bounds
    InvalidLimits,
    /// The training partition repeats a sample identifier
    DuplicateTrainingSample { sample: u64 },
    /// Two input messages use the same caller-supplied sample identifier
    DuplicateInputSample { sample: u64 },
    /// A training identifier is absent from the input messages
    MissingTrainingSample { sample: u64 },
    /// Supplied messages exceed the protocol sample ceiling
    TooManySamples { count: usize, maximum: usize },
    /// Observation analysis rejected its input or work limits
    Observation(ObservationError),
    /// Observation analysis returned an internally inconsistent fact index
    InvalidObservationReport,
    /// A bounded collection could not reserve its requested capacity
    AllocationFailed { field: &'static str },
}

impl Display for MessageFamilyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("message-family limits must be positive"),
            Self::DuplicateTrainingSample { sample } => {
                write!(formatter, "training sample {sample} appears more than once")
            }
            Self::DuplicateInputSample { sample } => {
                write!(formatter, "input sample {sample} appears more than once")
            }
            Self::MissingTrainingSample { sample } => {
                write!(
                    formatter,
                    "training sample {sample} is missing from the input"
                )
            }
            Self::TooManySamples { count, maximum } => {
                write!(
                    formatter,
                    "message-family input has {count} samples; maximum is {maximum}"
                )
            }
            Self::Observation(error) => write!(formatter, "message-family observation: {error}"),
            Self::InvalidObservationReport => {
                formatter.write_str("message-family observation report is inconsistent")
            }
            Self::AllocationFailed { field } => {
                write!(formatter, "could not reserve memory for {field}")
            }
        }
    }
}

impl Error for MessageFamilyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Observation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ObservationError> for MessageFamilyError {
    fn from(error: ObservationError) -> Self {
        Self::Observation(error)
    }
}
