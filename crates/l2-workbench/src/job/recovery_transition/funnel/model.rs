//! Public types, limits, bitmasks, and bounded helpers for the recovery cohort funnel

use super::super::{
    RecoveryCandidateSample, RecoveryTransitionOutcome, RecoveryTransitionStage, digest,
};
use super::{cohort::Cohort, serde::bounded_no_survivor_reasons};
use serde::{Deserialize, Serialize};

pub(in crate::job) const MAX_COHORTS: usize = 64;
pub(super) const MAX_SESSIONS: usize = 128;
/// Largest set of input nodes retained for one cohort
pub const MAX_RECOVERY_FUNNEL_INPUTS: usize = 1024;
pub(super) const MAX_HYPOTHESES: usize = 512;

pub(in crate::job) const fn cohort_capacity_charge() -> usize {
    // Reserve full bounded vector capacity plus equal allocator and transient headroom
    2 * (std::mem::size_of::<Cohort>()
        + MAX_SESSIONS * std::mem::size_of::<u64>()
        + MAX_RECOVERY_FUNNEL_INPUTS * std::mem::size_of::<RecoveryFunnelInput>()
        + MAX_HYPOTHESES * std::mem::size_of::<Hypothesis>()
        + MAX_HYPOTHESES * std::mem::size_of::<u64>()
        + RecoveryTransitionStage::ALL.len()
            * (std::mem::size_of::<StageView>() + 4 * std::mem::size_of::<NoSurvivorReason>()))
}

/// Source and grouping identity for one observed recovery cohort
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RecoveryFunnelIdentity {
    /// Digest of the capture or other source
    pub source_sha256: [u8; 32],
    /// Digest of the source, scope, endpoints, and direction
    pub cohort_sha256: [u8; 32],
}

/// A source-backed input and its Case-local session identity
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryFunnelInput {
    /// Input node in the Case
    pub node_id: u64,
    /// Session or episode node in the same Case
    pub session_node_id: u64,
}

/// Scheduler outcome for one eligible source cohort
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryFunnelAdmission<'a> {
    /// A discovery candidate was queued or reused
    Admitted(&'a RecoveryCandidateSample),
    /// A coordinator resource limit prevented the candidate
    ResourceExhausted,
    /// A previously visited ancestor made this candidate a fixed point
    CycleSkipped,
    /// The caller observed the inputs without a scheduler outcome
    Unknown,
}

/// Bounded input associations for an eligible source cohort
#[derive(Clone, Copy, Debug)]
pub struct RecoveryFunnelRegistration<'a> {
    /// Exact source and cohort identity
    pub identity: RecoveryFunnelIdentity,
    /// Input associations retained for later candidate attribution
    pub inputs: &'a [RecoveryFunnelInput],
    /// Number of inputs before any caller-side association cap
    pub total_inputs: usize,
    /// Scheduler result, kept separate from source eligibility
    pub admission: RecoveryFunnelAdmission<'a>,
}

/// One observed outcome and the evidence links used to attribute it
#[derive(Clone, Copy, Debug)]
pub struct RecoveryFunnelEvent<'a> {
    /// Stage where the candidate ran
    pub stage: RecoveryTransitionStage,
    /// Outcome observed for this candidate
    pub outcome: RecoveryTransitionOutcome,
    /// Candidate identity and its retained evidence reference
    pub candidate: &'a RecoveryCandidateSample,
    /// Candidate input nodes available for direct cohort attribution
    pub input_nodes: &'a [u64],
    /// Candidate parents available for attribution through derivation
    pub parent_candidates: &'a [u64],
    /// Whether the input and parent lists cover the candidate's complete associations
    pub attribution_complete: bool,
    /// Whether this outcome applies to the candidate or only to the listed inputs
    pub attribution: RecoveryFunnelAttribution,
    /// Digest of exact validated artifact bytes, when established by the validation receipt
    pub validated_artifact_sha256: Option<[u8; 32]>,
}

/// Evidence used to attribute an outcome to cohorts
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryFunnelAttribution {
    /// A candidate result applies to its input or parent cohorts
    CandidateAndParents,
    /// A contradiction applies only to the listed exact input nodes
    ExactInputs,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(in crate::job::recovery_transition) struct FunnelOmissionReasons {
    cohort_limit: u64,
    memory_admission: u64,
    unattributed_candidate: u64,
    association_limit: u64,
    pub(super) checkpoint_size: u64,
    #[serde(skip_serializing_if = "is_default")]
    receipt_size: u64,
    #[serde(skip_serializing_if = "is_default")]
    progress_view: u64,
    unclassified: u64,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}

#[derive(Clone, Copy)]
pub(in crate::job) enum FunnelOmissionReason {
    CohortLimit,
    MemoryAdmission,
    UnattributedCandidate,
    AssociationLimit,
    CheckpointSize,
    ReceiptSize,
    ProgressView,
}

impl FunnelOmissionReasons {
    pub(in crate::job::recovery_transition) const fn from_legacy(count: u64) -> Self {
        Self {
            unclassified: count,
            unattributed_candidate: 0,
            cohort_limit: 0,
            memory_admission: 0,
            association_limit: 0,
            checkpoint_size: 0,
            receipt_size: 0,
            progress_view: 0,
        }
    }

    pub(in crate::job::recovery_transition) const fn total(self) -> u64 {
        self.cohort_limit
            .saturating_add(self.memory_admission)
            .saturating_add(self.unattributed_candidate)
            .saturating_add(self.association_limit)
            .saturating_add(self.checkpoint_size)
            .saturating_add(self.receipt_size)
            .saturating_add(self.progress_view)
            .saturating_add(self.unclassified)
    }

    pub(super) const fn add(&mut self, reason: FunnelOmissionReason, amount: u64) {
        let count = match reason {
            FunnelOmissionReason::CohortLimit => &mut self.cohort_limit,
            FunnelOmissionReason::MemoryAdmission => &mut self.memory_admission,
            FunnelOmissionReason::UnattributedCandidate => &mut self.unattributed_candidate,
            FunnelOmissionReason::AssociationLimit => &mut self.association_limit,
            FunnelOmissionReason::CheckpointSize => &mut self.checkpoint_size,
            FunnelOmissionReason::ReceiptSize => &mut self.receipt_size,
            FunnelOmissionReason::ProgressView => &mut self.progress_view,
        };
        *count = count.saturating_add(amount);
    }

    pub(super) const fn merge(&mut self, other: Self) {
        self.cohort_limit = self.cohort_limit.saturating_add(other.cohort_limit);
        self.memory_admission = self.memory_admission.saturating_add(other.memory_admission);
        self.unattributed_candidate = self
            .unattributed_candidate
            .saturating_add(other.unattributed_candidate);
        self.association_limit = self
            .association_limit
            .saturating_add(other.association_limit);
        self.checkpoint_size = self.checkpoint_size.saturating_add(other.checkpoint_size);
        self.receipt_size = self.receipt_size.saturating_add(other.receipt_size);
        self.progress_view = self.progress_view.saturating_add(other.progress_view);
        self.unclassified = self.unclassified.saturating_add(other.unclassified);
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct AdmissionOmissions {
    pub(super) resource_exhausted: bool,
    pub(super) cycle_skipped: bool,
}

impl AdmissionOmissions {
    pub(super) fn count(self) -> usize {
        usize::from(self.resource_exhausted) + usize::from(self.cycle_skipped)
    }

    pub(super) const fn is_empty(self) -> bool {
        !self.resource_exhausted && !self.cycle_skipped
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CheckpointBaseline {
    pub(super) stages: Vec<StageView>,
    pub(super) omitted_input_links: u64,
    pub(super) omitted_hypotheses: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Hypothesis {
    pub(super) stage: RecoveryTransitionStage,
    pub(super) candidate_index: u64,
    #[serde(with = "digest")]
    pub(super) input_batch_sha256: [u8; 32],
    #[serde(with = "digest")]
    pub(super) task_sha256: [u8; 32],
    #[serde(with = "digest")]
    pub(super) input_blob_sha256: [u8; 32],
    #[serde(default, with = "digest::optional")]
    pub(super) validated_artifact_sha256: Option<[u8; 32]>,
    pub(super) outcomes: u32,
    pub(super) evidence_node_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum NoSurvivorReason {
    InsufficientTrainingMessages,
    NoStructuralCandidateSpace,
    NoSchemaSurvivedStrictParsing,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageView {
    pub(super) stage: RecoveryTransitionStage,
    pub(super) observed_candidates: usize,
    pub(super) candidates_with_survivors: usize,
    pub(super) rejected_candidates: usize,
    pub(super) input_contradictions: usize,
    pub(super) omitted_candidates: usize,
    pub(super) unsupported_candidates: usize,
    #[serde(deserialize_with = "bounded_no_survivor_reasons")]
    pub(super) no_survivor_reasons: Vec<NoSurvivorReason>,
    pub(super) search_complete_within_plan: Option<bool>,
}

pub(super) fn insert_bounded<T: Ord>(values: &mut Vec<T>, value: T, limit: usize) -> bool {
    match values.binary_search(&value) {
        Ok(_) => true,
        Err(index) if values.len() < limit => {
            values.insert(index, value);
            true
        }
        Err(_) => false,
    }
}

pub(super) fn strictly_ordered<T: Ord>(values: &[T]) -> bool {
    values
        .windows(2)
        .all(|pair| matches!(pair, [left, right] if left < right))
}

pub(super) fn least_available<T: Ord>(left: Option<T>, right: Option<T>) -> Option<T> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

pub(super) const fn outcome_mask(outcome: RecoveryTransitionOutcome) -> u32 {
    // Explicit bit assignments keep checkpoint meanings stable when outcomes are added
    let position = match outcome {
        RecoveryTransitionOutcome::Derived => 0,
        RecoveryTransitionOutcome::ReportRetained => 1,
        RecoveryTransitionOutcome::Hypothesis => 2,
        RecoveryTransitionOutcome::Validated => 3,
        RecoveryTransitionOutcome::Contradicted => 4,
        RecoveryTransitionOutcome::InputContradicted => 5,
        RecoveryTransitionOutcome::BudgetExhausted => 6,
        RecoveryTransitionOutcome::WorkOmitted => 7,
        RecoveryTransitionOutcome::Unsupported => 8,
        RecoveryTransitionOutcome::CohortAdmitted => 9,
        RecoveryTransitionOutcome::CohortOmitted => 10,
        RecoveryTransitionOutcome::LearningSampleOmitted => 11,
        RecoveryTransitionOutcome::Published => 12,
        RecoveryTransitionOutcome::PublishedDurabilityUncertain => 13,
        RecoveryTransitionOutcome::PublishedReplacementUncertain => 14,
        RecoveryTransitionOutcome::PublicationFailed => 15,
        RecoveryTransitionOutcome::InsufficientTrainingMessages => 16,
        RecoveryTransitionOutcome::NoStructuralCandidateSpace => 17,
        RecoveryTransitionOutcome::NoSchemaSurvivedStrictParsing => 18,
        RecoveryTransitionOutcome::SearchCompleteWithinPlan => 19,
    };
    1_u32 << position
}

pub(super) fn surviving_mask() -> u32 {
    [
        RecoveryTransitionOutcome::Derived,
        RecoveryTransitionOutcome::Hypothesis,
        RecoveryTransitionOutcome::Validated,
        RecoveryTransitionOutcome::CohortAdmitted,
        RecoveryTransitionOutcome::Published,
        RecoveryTransitionOutcome::PublishedDurabilityUncertain,
        RecoveryTransitionOutcome::PublishedReplacementUncertain,
    ]
    .into_iter()
    .fold(0, |mask, outcome| mask | outcome_mask(outcome))
}

pub(super) const fn rejected_mask() -> u32 {
    outcome_mask(RecoveryTransitionOutcome::Contradicted)
}

pub(super) fn omitted_mask() -> u32 {
    [
        RecoveryTransitionOutcome::BudgetExhausted,
        RecoveryTransitionOutcome::WorkOmitted,
        RecoveryTransitionOutcome::CohortOmitted,
        RecoveryTransitionOutcome::LearningSampleOmitted,
        RecoveryTransitionOutcome::PublicationFailed,
    ]
    .into_iter()
    .fold(0, |mask, outcome| mask | outcome_mask(outcome))
}
