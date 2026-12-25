//! Bounded relational transform discovery over strict per-session record candidates

mod application;
pub(super) mod checkpoint;
mod cohorts;
mod history;
mod input;
mod publication;
mod record_gate;
mod report;
mod samples;
mod search;
mod types;

#[cfg(test)]
use super::RecoveryOmission;
use super::case_input::try_clone_string;
use super::record_discovery::{RecordCohortKey, RecordCohortOrigin, RecordFrameInput};
use super::{Executor, RecoveryCandidateId, RecoveryExecutionError};
pub(super) use application::aggregate_validator;
use l2_workbench::recovery::{RecoveryError, RecoveryResult};
#[cfg(test)]
use samples::admit_sample_views;
use samples::append_framed_samples;
pub(in crate::workbench::recovery_executor) use types::RawRelationalRunInput;
#[cfg(test)]
use types::regression_frame;
use types::{
    AppliedOutput, DECODED_FRAME_REASON, DecodedFrameOutput, GateAssessment, INPUT_REASON,
    OUTPUT_KIND, OUTPUT_REASON, RAW_RUN_FRAMING_RULE, REPORT_KIND, REPORT_VERSION,
    RelationalCohortKey, RetainedRelationalRule, SampleCohort, StoredSample, charge_verification,
    check_cancelled, checked_output_sha256, invalid_policy, operational, reserve_exact,
    reserve_executor_memory,
};
use types::{
    CommittedRelationalOutputs, HistorySampleIdentity, history_input_matches,
    history_input_signature, history_sample_identity,
};
pub(super) use types::{
    DECODED_FRAME_KIND, MAX_RETAINED_RELATIONAL_APPLICATIONS, PreparedRelationalCohort,
    RelationalDiscoveryContext, RelationalLane, RelationalSampleCollections,
};

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/materialization.rs"]
mod materialization_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/gate_checkpoint.rs"]
mod gate_checkpoint_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/prepared_checkpoint.rs"]
mod prepared_checkpoint_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/application_fallback.rs"]
mod application_fallback_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/search_budget.rs"]
mod search_budget_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/producer_admission.rs"]
mod producer_admission_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/scheduler.rs"]
mod scheduler_tests;
