use super::omission::RecoveryOmission;
use crate::workbench::recovery_executor::{
    DecodeBatchLimits, ExpansionLimits, case_scan::RecordDiscoverySnapshot,
    framing_discovery::FramingDiscoveryPlan,
};
#[cfg(test)]
use l2_workbench::recovery::RecoveryCandidate;
use l2_workbench::{
    artifact::{ArtifactValidationPolicy, EmbeddedDiscoveryLimits},
    derivation::{DerivationLimits, Recipe},
    evidence::{Case, EvidenceError},
    job::{JobError, MemoryLease},
    protocol::{
        FramingKind, RecordLimits, RecordSchema, RecordSchemaProposalLimits,
        RelationalTransformError, RelationalTransformPlan,
    },
    recovery::{
        RecoveryError, RecoveryResourcePolicy, RecoveryStage, proposals::TransformProposalBudget,
    },
};
use std::{error::Error, fmt, sync::Arc};

/// Exact caller-selected recovery operations, independent of evidence node identifiers
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecoveryPlan {
    /// Ordered canonical transformations; recipe step order is preserved
    pub(in crate::workbench::recovery_executor) recipes: Vec<Recipe>,
    /// Exact caller-selected frame boundaries
    pub(in crate::workbench::recovery_executor) framings: Vec<FramingKind>,
    /// Exact caller-selected record layouts
    pub(in crate::workbench::recovery_executor) record_schemas: Vec<RecordSchema>,
    /// Enable syntax-gated proposals during default recursive recovery
    pub(in crate::workbench::recovery_executor) discover_transforms: bool,
    /// Infer framing hypotheses from each retained capture source's TCP runs
    pub(in crate::workbench::recovery_executor) discover_framing: bool,
    /// Propose record schemas for eligible materialized and derived frame cohorts
    pub(in crate::workbench::recovery_executor) discover_records: bool,
}

/// Bounded syntax assessment work and retained proposal evidence
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct TransformExplorationBudget {
    /// Limits for retained canonical candidates and per-operation reports
    pub(in crate::workbench::recovery_executor) proposal_budget: TransformProposalBudget,
    /// Maximum assessment scan work for one input
    pub(in crate::workbench::recovery_executor) max_scan_work_bytes_per_input: usize,
}

/// Typed resource values passed to every recovery stage
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecoveryExecutionPolicy {
    // Only fast automatic discovery prefers complete messages or archives to wire guesses
    pub(in crate::workbench::recovery_executor) prefer_native_framing: bool,
    /// Private spill location for this run, never trusted from restored evidence
    #[serde(skip)]
    pub(in crate::workbench::recovery_executor) temporary_parent: std::path::PathBuf,
    /// Shared candidate, depth, origin, output, and work ceilings
    pub(in crate::workbench::recovery_executor) resources: RecoveryResourcePolicy,
    /// Per-recipe derivation bounds
    pub(in crate::workbench::recovery_executor) derivation_limits: DerivationLimits,
    /// Aggregate bounds for one exact recipe application
    pub(in crate::workbench::recovery_executor) decode_batch_limits: DecodeBatchLimits,
    /// Per-schema record parsing and assembly bounds
    pub(in crate::workbench::recovery_executor) record_limits: RecordLimits,
    /// Recursive artifact parsing and retention bounds
    pub(in crate::workbench::recovery_executor) expansion_limits: ExpansionLimits,
    /// Embedded-object scan and parser bounds
    pub(in crate::workbench::recovery_executor) embedded_limits: EmbeddedDiscoveryLimits,
    /// Structural artifact parser bounds
    pub(in crate::workbench::recovery_executor) artifact_validation_policy:
        ArtifactValidationPolicy,
    /// Limits for syntax-gated transform proposal work and evidence retention
    pub(in crate::workbench::recovery_executor) transform_exploration: TransformExplorationBudget,
    /// Case-scoped framing plan reused after policy sizing
    pub(in crate::workbench::recovery_executor) framing_discovery_plan:
        Option<Arc<FramingDiscoveryPlan>>,
    /// Record plan and exact scan work collected while sizing this policy
    pub(in crate::workbench::recovery_executor) record_discovery_snapshot:
        Option<Arc<RecordDiscoverySnapshot>>,
    /// Bounds for automatic record-field proposal and strict candidate validation
    pub(in crate::workbench::recovery_executor) record_schema_proposal_limits:
        RecordSchemaProposalLimits,
    /// Bounded session-relative transform family tested after record assembly
    pub(in crate::workbench::recovery_executor) relational_transform_plan: RelationalTransformPlan,
    /// Additional relational domain searched after the normal recovery work drains
    pub(in crate::workbench::recovery_executor) relational_incremental_plan:
        Option<RelationalTransformPlan>,
    /// Immutable work reservation for the post-framing record phase
    pub(in crate::workbench::recovery_executor) record_phase_work_limit: usize,
}

impl RecoveryExecutionPolicy {
    // Nested searches share a fixed amount of work across many groups. A larger
    // uniform search must not let early groups starve later candidates
    pub(in crate::workbench::recovery_executor) fn nested_record_limits(
        &self,
    ) -> RecordSchemaProposalLimits {
        let mut limits = self.record_schema_proposal_limits;
        let defaults = RecordSchemaProposalLimits::default();
        limits.discovery.max_messages = limits
            .discovery
            .max_messages
            .min(defaults.discovery.max_messages);
        limits.max_pair_checks = limits.max_pair_checks.min(defaults.max_pair_checks);
        limits
    }

    pub(in crate::workbench::recovery_executor) fn bind_restored_case(
        &mut self,
        case: &Case,
    ) -> Result<(), RecoveryExecutionError> {
        if let Some(plan) = &mut self.framing_discovery_plan {
            Arc::get_mut(plan)
                .ok_or(RecoveryError::InvalidCheckpoint)?
                .bind_restored_case(case)?;
        }
        if let Some(snapshot) = &mut self.record_discovery_snapshot {
            Arc::get_mut(snapshot)
                .ok_or(RecoveryError::InvalidCheckpoint)?
                .bind_restored_case(case)?;
        }
        Ok(())
    }
}

/// Terminal recovery evidence and the unique validated byte objects for later publication
#[derive(Debug)]
pub(in crate::workbench::recovery_executor) struct RecoveryExecutionOutcome {
    /// A live reservation was denied while performing optional recovery work
    pub(crate) memory_limited: bool,
    /// One completed coordinator entry for every accepted task identity
    #[cfg(test)]
    pub candidates: Vec<RecoveryCandidate>,
    /// Number of accepted task identities
    pub candidate_count: usize,
    pub(crate) stages: crate::recovery_ledger::StageLedger,
    pub(crate) task_dispositions: String,
    /// Complete transform searches that found no eligible recipes
    pub complete_negative_transform_searches: usize,
    /// Unique retained byte objects with a successful structural validation result
    pub validated_artifact_count: usize,
    /// Caller-visible work, format, and resource omissions
    pub omissions: Vec<RecoveryOmission>,
    /// Number of reversible paths suppressed by the coordinator's fixed-point check
    pub cycle_skips: usize,
    /// Configured ceilings and work remaining at the fixed point
    pub(in crate::workbench::recovery_executor) resources: RecoveryResourceSummary,
    /// Whether the declared work drained without omissions or prior Case incompleteness
    #[cfg(test)]
    pub complete: bool,
    // Moved checkpoint data remains charged until the outcome is dropped
    pub(in crate::workbench::recovery_executor) checkpoint_memory: Option<Arc<MemoryLease>>,
}

/// Concise recovery facts required by case-wide artifact collection
#[derive(Debug)]
pub struct RecoveryRunSummary {
    pub(crate) grouped_frame_negatives: u64,
    pub(crate) record_applications: crate::recovery_ledger::RecordApplications,
    /// A live reservation was denied while performing optional recovery work
    pub(crate) memory_limited: bool,
    /// Whether the Case retained every collection and retention result recorded so far
    pub case_evidence_collection_complete: bool,
    /// Independent coverage, search, and report-detail facts for discovery stages
    pub discovery: RecoveryDiscoveryStatus,
    pub(in crate::workbench::recovery_executor) omissions: Vec<RecoveryOmission>,
    pub candidate_count: usize,
    pub(crate) stages: crate::recovery_ledger::StageLedger,
    pub(crate) task_dispositions: String,
    /// Complete transform searches that found no eligible recipes
    pub complete_negative_transform_searches: usize,
    pub validated_artifact_count: usize,
    pub cycle_skips: usize,
    pub resources: RecoveryResourceSummary,
    // Keep the shared admission after all restored omission data
    pub(in crate::workbench::recovery_executor) _checkpoint_memory: Option<Arc<MemoryLease>>,
}

impl RecoveryRunSummary {
    /// Return recovery omissions while retaining their memory admission
    #[must_use]
    pub fn omissions(&self) -> &[RecoveryOmission] {
        &self.omissions
    }
}

/// Independent status facts retained for automatic recovery discovery
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryDiscoveryStatus {
    /// Whether every candidate framing run and record frame fit its discovery inputs
    pub input_coverage_complete: bool,
    /// Whether framing, record, and transform proposal discovery exhausted their declared plans
    pub search_exhaustive_within_plan: bool,
    /// Whether each retained discovery report kept all available details
    pub report_details_complete: bool,
}

/// Configured ceilings and actual shared work use for one recovery run
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryResourceSummary {
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_work_bytes: usize,
    pub work_charged_bytes: usize,
    pub work_remaining_bytes: usize,
    /// Maximum logical work for the retained Case index over its full validated lifetime
    pub max_case_index_work_units: usize,
    /// Logical field-inspection and seed-ordering work charged to the retained Case index
    pub case_index_work_units_charged: usize,
    /// Unspent retained-index work allowance
    pub case_index_work_units_remaining: usize,
    /// Immutable allowance reserved for post-framing record discovery and assembly
    pub max_record_phase_work: usize,
    /// Record-phase graph scans, proposals, parsing, reports, and assembly work already charged
    pub record_phase_work_charged: usize,
    /// Unspent portion of the record-phase allowance
    pub record_phase_work_remaining: usize,
    /// Maximum serialized task-identity bytes retained across candidates
    pub max_candidate_task_identity_bytes: usize,
    /// Serialized task-identity bytes currently retained across candidates
    pub candidate_task_identity_bytes_charged: usize,
    /// Unspent candidate task-identity byte allowance
    pub candidate_task_identity_bytes_remaining: usize,
    /// Maximum canonical recipe-identity bytes retained for transform proposals
    pub max_transform_proposal_identity_bytes: usize,
    /// Canonical recipe-identity bytes currently retained for transform proposals
    pub transform_proposal_identity_bytes_charged: usize,
    /// Unspent transform-proposal identity byte allowance
    pub transform_proposal_identity_bytes_remaining: usize,
    pub max_transform_proposal_associations: usize,
    pub transform_proposal_associations_charged: usize,
    pub transform_proposal_associations_remaining: usize,
    pub max_parent_links: usize,
    pub parent_links_retained: usize,
    pub parent_links_remaining: usize,
    /// Maximum cycle-analysis visits and queue entries inspected or shifted
    pub max_lineage_work: usize,
    /// Cycle-analysis visits and queue entries inspected or shifted
    pub lineage_work_charged: usize,
    /// Unspent cycle-analysis and queue-entry work units
    pub lineage_work_remaining: usize,
    pub max_context_aliases: usize,
    pub context_aliases_retained: usize,
    pub context_aliases_remaining: usize,
    pub max_pending_origin_links: usize,
    pub pending_origin_links_retained: usize,
    pub pending_origin_links_remaining: usize,
    pub max_depth: usize,
}

/// Failure that prevented one requested recovery run from completing
#[derive(Debug)]
pub enum RecoveryExecutionError {
    /// The supplied stage budgets cannot safely share one recovery policy
    InvalidPolicy(String),
    /// The coordinator rejected an invalid evidence or queue transition
    Coordinator(RecoveryError),
    /// A shared recovery job could not continue or record progress
    Job(JobError),
    /// A relational discovery or exact rule replay failed
    Relational(RelationalTransformError),
    /// A checked case evidence write failed
    Evidence(EvidenceError),
    /// A reusable operation failed outside speculative format rejection
    Operational {
        stage: RecoveryStage,
        source: Box<dyn Error>,
    },
}

impl fmt::Display for RecoveryExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => write!(formatter, "invalid recovery policy: {reason}"),
            Self::Coordinator(error) => write!(formatter, "recovery coordinator failed: {error}"),
            Self::Job(error) => write!(formatter, "recovery job failed: {error}"),
            Self::Relational(error) => write!(formatter, "relational recovery failed: {error}"),
            Self::Evidence(error) => write!(formatter, "recovery evidence write failed: {error}"),
            Self::Operational { stage, source } => {
                write!(formatter, "{stage:?} operation failed: {source}")
            }
        }
    }
}

impl Error for RecoveryExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPolicy(_) => None,
            Self::Coordinator(error) => Some(error),
            Self::Job(error) => Some(error),
            Self::Relational(error) => Some(error),
            Self::Evidence(error) => Some(error),
            Self::Operational { source, .. } => Some(source.as_ref()),
        }
    }
}

impl From<RecoveryError> for RecoveryExecutionError {
    fn from(error: RecoveryError) -> Self {
        Self::Coordinator(error)
    }
}

impl From<JobError> for RecoveryExecutionError {
    fn from(error: JobError) -> Self {
        Self::Job(error)
    }
}

impl From<RelationalTransformError> for RecoveryExecutionError {
    fn from(error: RelationalTransformError) -> Self {
        Self::Relational(error)
    }
}

impl From<EvidenceError> for RecoveryExecutionError {
    fn from(error: EvidenceError) -> Self {
        Self::Evidence(error)
    }
}
