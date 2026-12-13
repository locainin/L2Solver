//! Deterministic fixed-point execution over retained evidence bytes

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_cancel_boundary.rs"]
mod cancel_boundary_tests;
mod case_index_memory;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_case_index.rs"]
mod case_index_tests;
mod case_input;
mod case_scan;
mod checkpoint;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_checkpoint.rs"]
mod checkpoint_tests;
mod derived_discovery;
mod diagnostics;
mod discovery;
mod embedded;
mod evidence;
mod execution_state;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_state.rs"]
mod execution_state_tests;
mod expansion;
mod format;
mod framing;
mod framing_discovery;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_framing_discovery.rs"]
mod framing_discovery_tests;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_job.rs"]
mod job_tests;
mod lineage;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor/lookup_fixture.rs"]
mod lookup_fixture;
mod message_family;
mod model;
mod peer_cohort;
mod policy;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_record_associations.rs"]
mod record_association_tests;
mod record_discovery;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_record_discovery.rs"]
pub(super) mod record_discovery_tests;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_record_work_budget.rs"]
mod record_work_budget_tests;
mod records;
mod relational;
mod resume;
mod runner;
mod scheduler;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_scheduler_priority.rs"]
mod scheduler_priority_tests;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_run_summary_fixture.rs"]
mod summary_fixture;
mod tcp_ancestry;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_support.rs"]
mod test_support;
#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor.rs"]
mod tests;
mod transform;
mod validation;
mod xor_messages;

use super::framing_materialize::FramingSelectionBasis;
pub(super) use super::{decode::service::DecodeBatchLimits, expand::ExpansionLimits};
#[cfg(test)]
use case_scan::CaseIndexScanLedger;
use discovery::TransformDiscoveryState;
#[cfg(test)]
use l2_workbench::evidence::EvidenceStatus;
use l2_workbench::{
    evidence::Case,
    recovery::{
        RecoveryCandidateId, RecoveryCoordinator, RecoveryError, RecoveryStage, RecoveryTask,
    },
};
use lineage::{TransformCohort, TransformSlot};
pub use model::{
    RecoveryExecutionError, RecoveryOmission, RecoveryResourceSummary, RecoveryRunSummary,
};
#[cfg(test)]
use model::{RecoveryExecutionOutcome, TransformExplorationBudget};
use model::{RecoveryExecutionPolicy, RecoveryPlan};
#[cfg(test)]
use policy::{normal_policy, policy_for_profile};
use relational::{RelationalDiscoveryContext, RelationalSampleCollections};
pub use resume::RecoveryResume;
#[cfg(test)]
pub use runner::recover_case;
pub use runner::recover_case_with_job;
use runner::{
    CONTEXT_REASON, CaseIndex, CaseIndexCursor, ContextualDecodingViewKey, DERIVED_REASON,
    Executor, PROPOSED_BY_REASON, RECORD_SCHEMA_SELECTED_FROM_REASON, RESULT_REASON,
    contextual_view_key, record_candidate_progress,
};
#[cfg(test)]
use runner::{
    JobProgress, discovery_input_coverage_complete, drain_candidate_frontier, execute,
    execute_executor, execute_internal, finish_executor, new_executor, report_details_complete,
    search_exhaustive_within_plan,
};
#[cfg(test)]
use std::collections::BTreeSet;
