use super::super::{JobProgress, RecoveryPlan, execute_internal, normal_policy};
use super::{TestResult, add_unframed_sessions, capture, decode_report};
use l2_workbench::{
    evidence::Case,
    job::{
        Counter, Job, RecoveryTransitionOutcome, RecoveryTransitionSample, RecoveryTransitionStage,
    },
    protocol::FramingKind,
    recovery::{RecoveryCandidateState, RecoveryResult, RecoveryTask},
};

use support::{
    aligned_archive, alternative_schema, assert_distinct_funnel_cohorts, assert_pipeline_progress,
    message_parts,
};

#[path = "recovery_record_discovery_diagnostics/funnel.rs"]
mod funnel;
#[path = "recovery_record_discovery_diagnostics/rejections_and_events.rs"]
mod rejections_and_events;
#[path = "recovery_record_discovery_diagnostics/support.rs"]
mod support;
