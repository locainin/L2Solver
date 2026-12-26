use super::{RelationalAppliedOutput, RelationalSessionId, RelationalTransformRule};
use crate::artifact::{
    ArtifactResourceOmissionReason, ArtifactValidationFailure, ArtifactValidationFormat,
};
use serde::Serialize;

/// Read-only context supplied to an evaluator before candidate retention
#[derive(Clone, Copy, Debug)]
pub struct RelationalTransformEvaluationContext<'a> {
    /// Complete sessions used to learn the frozen rule
    pub discovery_sessions: &'a [RelationalSessionId],
    /// Complete sessions used to falsify the frozen rule
    pub heldout_sessions: &'a [RelationalSessionId],
    /// Remaining shared search and structural-evaluation work allowance
    pub work_bytes_remaining: usize,
}

/// Output and assessment bounds for evaluated candidate retention
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelationalTransformEvaluationOptions {
    /// Maximum combined decoded output bytes retained for selected candidates
    ///
    /// This is validated against the plan's aggregate byte limit
    /// A zero value disables output capture
    pub max_retained_output_bytes: usize,
}

/// Deterministic priority and caller-owned evidence produced by a candidate evaluator
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalCandidateEvaluation<T> {
    /// Higher values replace lower-priority retained candidates; ties keep earlier candidates
    pub priority: u8,
    /// Structural-evaluation work charged to the shared plan budget
    pub work_bytes: usize,
    /// Compact structural result or caller-specific evidence for the retained candidate
    pub assessment: T,
}

/// Decoded outputs captured for one retained candidate
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct RelationalCandidateOutputs {
    /// Successful same-pass outputs from discovery sessions
    pub discovery: Vec<RelationalAppliedOutput>,
    /// Successful same-pass outputs from held-out sessions
    pub heldout: Vec<RelationalAppliedOutput>,
}

/// Caller assessment aligned with one candidate in the evaluated report
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalRetainedEvaluation<T> {
    /// Caller assessment made before candidate retention
    pub assessment: T,
    /// Captured outputs, absent when capture was disabled or the byte bound was reached
    pub outputs: Option<RelationalCandidateOutputs>,
}

/// Search report and bounded evaluator results for retained candidates
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalCandidateEvaluationReport<T> {
    /// Search accounting and retained frozen rules
    pub report: RelationalTransformReport,
    /// Evaluations aligned by index with `report.candidates`
    pub evaluations: Vec<RelationalRetainedEvaluation<T>>,
    /// Previously rejected rules covered without another full replay
    pub history_reused_rejections: usize,
    /// Previously published rules covered without another full replay
    pub history_reused_published: usize,
    /// Conclusive rejection identities that did not fit in the history
    pub history_recording_omissions: usize,
    /// Decoded output bytes retained across all candidate evaluations
    pub output_bytes_retained: usize,
    /// Retained candidates whose output bytes could not fit the configured byte bound
    pub output_capture_omissions: usize,
    /// Whether every retained candidate output set requested by the byte bound was captured
    pub output_capture_complete: bool,
}

/// Whether all selected sessions supported or falsified a frozen rule
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalFitStatus {
    /// Every complete session in this split passed the selected parser and exact-range check
    ConstraintsSatisfied,
    /// Locators and transforms passed; artifact parsing is deferred to the full session cohort
    TransformConstraintsSatisfied,
    /// At least one session contradicted the locator, transform, or parser constraint
    Contradicted,
    /// Resource limits prevented a complete result for this split
    UnresolvedOnBudget,
    /// Rule generation did not produce a discovery fit, so holdout was not run
    NotEvaluated,
}

/// Exact reason that one session failed a frozen locator or parser rule
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelationalFalsification {
    /// Marker selected no seed-bearing message or more than one such message
    SeedMessageCount { observed: usize },
    /// Marker selected no payload-bearing message
    NoPayloadMessages,
    /// The located seed did not fit within its selected message
    SeedRangeUnavailable,
    /// The seed's declared-length field was truncated or decoded to a different value
    SeedLengthMismatch {
        /// Fixed seed length established during discovery
        expected: usize,
        /// Decoded field value; absent when the selected message did not contain the field
        observed: Option<u64>,
    },
    /// The selected payload range disagreed with its declared-length field
    PayloadLengthMismatch {
        /// Located payload length frozen from discovery
        expected: usize,
        /// Decoded field value; absent when the selected message did not contain the field
        observed: Option<u64>,
    },
    /// A selected payload message had no bytes after its located offset
    EmptyPayloadRange,
    /// The canonical transform rejected the supplied parameters or bytes
    TransformFailed { reason: String },
    /// The selected parser rejected the transformed bytes
    ParserRejected {
        format: ArtifactValidationFormat,
        reason: ArtifactValidationFailure,
    },
    /// The parser inspected a candidate but did not prove its format-defined end
    BoundaryUnproven { format: ArtifactValidationFormat },
    /// The parser accepted only a proper subrange of the transformed bytes
    ParserRangeMismatch {
        format: ArtifactValidationFormat,
        offset: usize,
        length: usize,
    },
    /// The selected parser could not identify an applicable structure
    ParserUnsupported { format: ArtifactValidationFormat },
    /// The parser could not finish under its explicit resource policy
    ParserOmitted {
        format: ArtifactValidationFormat,
        reason: ArtifactResourceOmissionReason,
    },
}

/// One per-session result for a frozen locator, transform, and parser rule
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalSessionCheck {
    /// Complete session context checked by this rule
    pub session: RelationalSessionId,
    /// Messages used to resolve the seed and payload locators
    pub seed_sample: Option<u64>,
    /// Every selected payload message in capture order
    pub payload_samples: Vec<u64>,
    /// Result state for the exact parser and range checks
    pub status: RelationalFitStatus,
    /// Output length when the transform completed
    pub output_length: Option<usize>,
    /// Output digest when the transform completed
    pub output_sha256: Option<String>,
    /// Exact contradiction or unresolved parser result
    pub falsification: Option<RelationalFalsification>,
}

/// Discovery or held-out support and counterexamples for one frozen rule
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalFit {
    /// Aggregate status for the sessions in this split
    pub status: RelationalFitStatus,
    /// Sessions that passed the locator, transform, and exact parser checks
    pub supported_sessions: Vec<RelationalSessionId>,
    /// Sessions that falsified at least one required condition
    pub contradicted_sessions: Vec<RelationalSessionId>,
    /// Sessions whose result could not be resolved under the configured limits
    pub unresolved_sessions: Vec<RelationalSessionId>,
    /// Per-session receipts retained for every examined member
    pub checks: Vec<RelationalSessionCheck>,
}

/// Why bounded rule discovery stopped before all configured hypotheses were tested
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalSearchLimit {
    /// The maximum number of transform configurations was reached
    CandidateCount,
    /// The aggregate canonical derivation work ceiling was reached
    WorkBytes,
    /// A seed or payload locator domain reached its independent bound
    LocatorCount,
    /// The total or per-pair retained rule bound omitted one or more reports
    RetainedCandidates,
}

/// One locator and transform candidate scored on separate session sets
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalTransformCandidate {
    /// Frozen locator and transform rule; no training-session seed is embedded
    pub rule: RelationalTransformRule,
    /// Evidence used to generate and evaluate the rule
    pub discovery: RelationalFit,
    /// Independent checks against the held-out session set, when available
    pub heldout: RelationalFit,
    /// Summary of independent support, contradiction, or discovery-only evidence
    pub status: RelationalTransformStatus,
}

/// Overall result state for a relational transform candidate
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationalTransformStatus {
    /// Discovery constraints passed but no independent session was available for corroboration
    DiscoveryOnlyHypothesis,
    /// The frozen rule passed the exact parser checks for every held-out session
    HeldoutConstraintsSatisfied,
    /// Frozen locator and transform checks passed; the across-session parser gate is pending
    AwaitingAcrossSessionValidation,
    /// At least one held-out session contradicted the frozen rule
    ContradictedByHeldoutSession,
    /// Discovery support was incomplete, so held-out application was not justified
    DiscoveryContradicted,
    /// Work or report bounds prevented a conclusive held-out result
    UnresolvedOnBudget,
}

/// Full session split, retained rules, exact tested count, and remaining budgets
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationalTransformReport {
    /// Complete-session partition used to prevent training and holdout leakage
    pub split_basis: crate::protocol::HoldoutBasis,
    /// Sessions used to discover locator and transform rules
    pub discovery_sessions: Vec<RelationalSessionId>,
    /// Sessions withheld until every candidate rule was frozen
    pub heldout_sessions: Vec<RelationalSessionId>,
    /// Retained supported, falsified, or unresolved rule candidates
    pub candidates: Vec<RelationalTransformCandidate>,
    /// Number of transform configurations actually applied
    pub candidates_examined: usize,
    /// Number of one-byte counter byte-order configurations skipped as exact aliases
    pub equivalent_candidate_aliases: usize,
    /// Number of reportable candidates omitted after the report-retention ceiling
    pub omitted_candidates: usize,
    /// Whether the omitted count covers every untested or unretained rule
    pub omitted_candidates_exact: bool,
    /// Remaining transform-attempt allowance; exact even when the search stops early
    pub candidate_limit_remaining: usize,
    /// Number of seed and payload locators generated before their independent bounds
    pub locator_candidates_examined: usize,
    /// Number of anchored candidate configurations considered for prefix ordering
    pub prefix_probe_hypotheses_examined: usize,
    /// Number of prefix probes that started a transform, including retries
    pub prefix_probes_examined: usize,
    /// Number of parameter hypotheses reusing an equivalent prefix score
    pub prefix_probe_cache_reuses: usize,
    /// Number of prefix probe attempts finding repeated bytes absent at the same input ranges
    pub prefix_probe_candidates_with_novelty: usize,
    /// Canonical transform and observation work charged to prefix probes
    pub prefix_probe_work_bytes: usize,
    /// Whether every admitted seed-relative hypothesis received a complete ordering probe
    /// This diagnostic does not determine whether full candidate search was exhaustive
    pub prefix_probe_complete: bool,
    /// Remaining seed-plus-payload locator allowance
    pub locator_candidate_limit_remaining: usize,
    /// Canonical derivation work charged across discovery and held-out checks
    pub work_bytes: usize,
    /// Remaining canonical derivation work allowance
    pub work_bytes_remaining: usize,
    /// Whether every configuration admitted by the locator and family plan was tested
    pub search_exhaustive_within_plan: bool,
    /// Every candidate, work, locator, or report ceiling reached during discovery
    pub search_limits: Vec<RelationalSearchLimit>,
    /// First explicit limit reached, retained for concise summaries
    pub search_limit: Option<RelationalSearchLimit>,
}
