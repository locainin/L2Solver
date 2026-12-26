mod error;
mod evaluation;

pub use error::{RelationalEvaluationError, RelationalTransformError};
pub use evaluation::{
    RelationalCandidateEvaluation, RelationalCandidateEvaluationReport, RelationalCandidateOutputs,
    RelationalFalsification, RelationalFit, RelationalFitStatus, RelationalRetainedEvaluation,
    RelationalSearchLimit, RelationalSessionCheck, RelationalTransformCandidate,
    RelationalTransformEvaluationContext, RelationalTransformEvaluationOptions,
    RelationalTransformReport, RelationalTransformStatus,
};

use crate::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
};
use serde::Serialize;
use std::cmp::Ordering;

/// One exact message in a reconstructed session with its observed direction and bytes
#[derive(Clone, Debug)]
pub struct RelationalRecordSample<'a> {
    /// Stable nonzero sample identity retained in checks
    pub sample: u64,
    /// Capture source, scope, session, and direction for this message
    pub context: crate::protocol::MessageContext,
    /// Stable capture-order key for this session, independent of Case node insertion order
    pub session_order: u64,
    /// Complete observed message bytes
    pub bytes: &'a [u8],
}

/// Bounded domains for session-relative locator and transform discovery
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RelationalTransformLimits {
    /// Maximum distinct source/scope/framing/schema cohorts retained by recovery
    pub max_cohorts: usize,
    /// Maximum number of complete sessions supplied to the analysis
    pub max_sessions: usize,
    /// Maximum messages retained for one session
    pub max_records_per_session: usize,
    /// Maximum bytes accepted from one message
    pub max_record_bytes: usize,
    /// Maximum aggregate bytes accepted across all messages
    pub max_total_bytes: usize,
    /// Maximum marker width used to identify a message family
    pub max_marker_bytes: usize,
    /// Inclusive maximum marker offset in each message
    pub max_marker_offset: usize,
    /// Maximum bytes read from each session-specific seed range
    pub max_seed_bytes: usize,
    /// Inclusive maximum seed or payload offset considered in each message
    pub max_locator_offset: usize,
    /// Maximum valid seed or payload locators retained for each locator role
    pub max_locator_candidates: usize,
    /// Maximum transform configurations attempted
    pub max_candidates: usize,
    /// Maximum retained rules; the limit is shared across locator pairs and their configurations
    pub max_retained_candidates: usize,
    /// Maximum canonical derivation work charged across discovery and holdout
    pub max_work_bytes: usize,
}

impl Default for RelationalTransformLimits {
    fn default() -> Self {
        Self {
            max_cohorts: 128,
            max_sessions: 32,
            max_records_per_session: 256,
            max_record_bytes: crate::protocol::MAX_MESSAGE_BYTES,
            max_total_bytes: crate::protocol::MAX_PROTOCOL_BYTES,
            max_marker_bytes: 2,
            max_marker_offset: 8,
            max_seed_bytes: 32,
            max_locator_offset: 16,
            max_locator_candidates: 8_192,
            max_candidates: 65_536,
            max_retained_candidates: 512,
            max_work_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Finite SHA-256 counter-XOR family and parser constraints for rule discovery
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RelationalTransformPlan {
    /// Input, candidate, work, and report bounds for this search
    pub limits: RelationalTransformLimits,
    /// Scope in which the exact structural parser must accept transformed bytes
    pub parser_scope: RelationalParserScope,
    /// Exact structural parsers that can falsify a decoded byte-range hypothesis
    pub parser_formats: Vec<ArtifactValidationFormat>,
    /// Encodings tested for the counter appended or prepended to each digest input
    pub counter_widths: Vec<CounterWidth>,
    /// Byte orders tested for each serialized counter
    pub counter_byte_orders: Vec<CounterByteOrder>,
    /// Orders tested for seed bytes and counter bytes in each SHA-256 input
    pub seed_orders: Vec<SeedCounterOrder>,
    /// Explicit first counter values tested for each located payload
    pub initial_counters: Vec<u64>,
    /// Whether counter blocks continue across selected records or restart per record
    pub counter_resets: Vec<RelationalCounterReset>,
}

impl Default for RelationalTransformPlan {
    fn default() -> Self {
        Self {
            limits: RelationalTransformLimits::default(),
            parser_scope: RelationalParserScope::EachSession,
            parser_formats: vec![ArtifactValidationFormat::Png, ArtifactValidationFormat::Zip],
            counter_widths: vec![
                CounterWidth::OneByte,
                CounterWidth::TwoBytes,
                CounterWidth::FourBytes,
                CounterWidth::EightBytes,
            ],
            counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
            seed_orders: vec![
                SeedCounterOrder::SeedThenCounter,
                SeedCounterOrder::CounterThenSeed,
            ],
            initial_counters: vec![0, 1],
            counter_resets: vec![
                RelationalCounterReset::Continuous,
                RelationalCounterReset::PerRecord,
            ],
        }
    }
}

/// Unit whose transformed bytes must satisfy the selected structural parser
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalParserScope {
    /// Each complete session must contain one exact parser-accepted object
    EachSession,
    /// Ordered outputs from the frozen session cohort are checked as one object
    AcrossSessions,
}

/// How counter state is applied when a selector matches multiple payload records
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalCounterReset {
    /// Concatenate selected payload ranges and continue counters across the stream
    Continuous,
    /// Start the configured counter separately for each selected payload record
    PerRecord,
}

/// Coordinate system used for a relational message locator
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalCoordinateBasis {
    /// Offsets are measured from the start of the matched message
    MessageStartV1,
    /// Payload offsets are measured from the end of the matched fixed seed range
    SeedRangeEndV1,
}

/// Marker and byte range learned independently from each session's messages
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, serde::Deserialize)]
pub struct RelationalByteRangeLocator {
    /// Coordinate system used by the marker, value, and declared-length offsets
    pub coordinate_basis: RelationalCoordinateBasis,
    /// Direction of messages selected by the marker
    pub direction: crate::protocol::Direction,
    /// Offset of the stable marker in the selected coordinate system
    pub marker_offset: usize,
    /// Marker bytes observed during discovery and checked again on held-out sessions
    pub marker: Vec<u8>,
    /// Start of the located value or payload in the selected coordinate system
    pub value_offset: usize,
    /// Fixed seed length; `None` means payload bytes extend through each message end
    pub value_length: Option<usize>,
    /// Optional integer field checked at its offset in the selected coordinate system
    pub declared_length: Option<RelationalLengthField>,
}

/// Integer field checked against the located seed length in every session
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct RelationalLengthField {
    /// Start of the length field relative to the selected message
    pub offset: usize,
    /// Number of bytes used to encode the field
    pub width: CounterWidth,
    /// Byte order used to decode the field
    pub byte_order: crate::protocol::ByteOrder,
}

impl Ord for RelationalLengthField {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            self.offset,
            self.width.byte_length(),
            byte_order_rank(self.byte_order),
        )
            .cmp(&(
                other.offset,
                other.width.byte_length(),
                byte_order_rank(other.byte_order),
            ))
    }
}

impl PartialOrd for RelationalLengthField {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

const fn byte_order_rank(byte_order: crate::protocol::ByteOrder) -> u8 {
    match byte_order {
        crate::protocol::ByteOrder::BigEndian => 0,
        crate::protocol::ByteOrder::LittleEndian => 1,
    }
}

/// Explicit parameters for one discovered SHA-256 counter-XOR rule
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct RelationalSha256CounterXor {
    /// First block counter used for each message or continuous stream
    pub initial_counter: u64,
    /// Number of bytes used to serialize each counter
    pub counter_width: CounterWidth,
    /// Byte order used to serialize each counter
    pub counter_byte_order: CounterByteOrder,
    /// Order of the session seed and serialized counter in each hash input
    pub seed_order: SeedCounterOrder,
}

/// Frozen rule locating session-specific material and ciphertext ranges
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RelationalTransformRule {
    /// Locator that selects exactly one seed-bearing message in each session
    pub seed_locator: RelationalByteRangeLocator,
    /// Locator that selects one or more ciphertext messages in each session
    pub payload_locator: RelationalByteRangeLocator,
    /// Explicit SHA-256 counter-XOR parameters
    pub operation: RelationalOperationTemplate,
    /// Counter reset rule for multiple selected payload messages
    pub counter_reset: RelationalCounterReset,
    /// Unit whose transformed bytes must satisfy the selected structural parser
    pub parser_scope: RelationalParserScope,
    /// Strict parser selected to test the complete transformed range
    pub parser_format: ArtifactValidationFormat,
}

/// Exact output from replaying one frozen rule against one complete session
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct RelationalAppliedOutput {
    /// Session checked by the rule
    pub session: RelationalSessionId,
    /// Capture-order key used when combining independently transformed sessions
    pub session_order: u64,
    /// Sample whose located range supplied this session's seed bytes
    pub seed_sample: u64,
    /// Exact source-to-output ranges for each transformed payload, in output order
    pub payload_mappings: Vec<RelationalOutputMapping>,
    /// Complete transformed bytes for this session
    pub bytes: Vec<u8>,
    /// True when the rule's parser scope was validated during this session replay
    pub parser_validation_deferred: bool,
    /// Canonical derivation work consumed while replaying the rule
    pub work_bytes: usize,
}

/// Maps one selected sample range to its exact interval in transformed output
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct RelationalOutputMapping {
    /// Stable identity of the sample containing the source range
    pub sample: u64,
    /// Half-open range relative to the selected sample's bytes
    pub source_range: crate::protocol::ByteRange,
    /// Half-open range relative to [`RelationalAppliedOutput::bytes`]
    pub output_range: crate::protocol::ByteRange,
}

/// Explicit family and finite parameters for a relational transformation
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(tag = "family", content = "parameters", rename_all = "snake_case")]
pub enum RelationalOperationTemplate {
    /// SHA-256 counter blocks `XORed` with each selected payload range
    Sha256CounterXor(RelationalSha256CounterXor),
}

impl RelationalOperationTemplate {
    /// Return the finite parameters when this template selects SHA-256 counter-XOR
    #[must_use]
    pub(super) const fn sha256_counter_xor(self) -> RelationalSha256CounterXor {
        match self {
            Self::Sha256CounterXor(parameters) => parameters,
        }
    }
}

/// Source identity for one complete context group
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, serde::Deserialize)]
pub struct RelationalSessionId {
    /// Capture source identity
    pub source: String,
    /// Capture scope identity
    pub scope: String,
    /// Session identity within the source and scope
    pub session: u64,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct Selector {
    pub(super) direction: crate::protocol::Direction,
    pub(super) marker_offset: usize,
    pub(super) marker: Vec<u8>,
}
