use super::{
    AppliedOutput, DecodedFrameOutput, PreparedRelationalCohort, RelationalLane,
    checkpoint::{
        ActiveSearch, RelationalProgress,
        prepared::{CandidateVerification, validate_prepared, verify_candidate},
    },
    gate_checkpoint_tests::{CHECKPOINT_LIMIT, Fixture, PLAN_WORKSPACE_LIMIT},
    materialization_tests::replay_frozen_frames,
    record_gate::{
        AcceptedRecordSchema, SchemaCandidateOptions, SchemaPlanCache, StructuralEvidence,
    },
    scheduler_tests::{add_cohort_views, simple_cohort},
    search,
};
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{
        Executor, RecoveryExecutionError, RecoveryPlan,
        execution_state::{SchedulerCursor, SchedulerPhase},
        normal_policy,
        resume::RecoveryResume,
        test_support,
    },
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::{
        MemoryBudget,
        cache::{Cache, SourceIdentity, StageKey},
    },
    protocol::{
        RecordSchemaProposalLimits, RelationalAppliedOutput, RelationalParserScope,
        RelationalRestoreBudget, RelationalTransformLimits, RelationalTransformRule,
        apply_relational_transform_rule,
    },
    recovery::{BudgetCheck, RecoveryError},
    sha256,
};
use serde_json::{Value, json};
use std::error::Error;

use support::{
    ReportMutator, TestResult, WORK_LIMIT, assert_invalid_checkpoint, candidate, check_candidate,
    check_prepared, der_target, first_prepared_mut, reported_candidate, retarget_payloads,
    saved_aggregate, session_outputs, with_prepared, with_prepared_setup,
};

#[path = "prepared_checkpoint/candidates.rs"]
mod candidates;
#[path = "prepared_checkpoint/completed_cohort.rs"]
mod completed_cohort;
#[path = "prepared_checkpoint/support.rs"]
mod support;
