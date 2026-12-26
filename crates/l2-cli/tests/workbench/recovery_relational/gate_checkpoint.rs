use super::{
    DecodedFrameOutput, StoredSample,
    materialization_tests::{
        ReplayMessage, frozen_session_relative_report, frozen_session_relative_rule,
        replay_frozen_frames, session_ids, session_relative_messages,
    },
    record_gate::{GateStatus, SchemaCacheRestoreContext, SchemaCandidateOptions, SchemaPlanCache},
};
use crate::workbench::recovery_executor::RecoveryExecutionError;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::MemoryBudget,
    protocol::{
        RecordSchemaProposalLimits, RelationalCursorError, RelationalOperationTemplate,
        RelationalRecordSample, RelationalRestoreBudget, RelationalSessionId,
        RelationalTransformLimits, RelationalTransformReport, RelationalTransformRule,
    },
    recovery::RecoveryError,
};
use serde_json::{Value, json};
use std::error::Error;

pub(super) use support::{CHECKPOINT_LIMIT, Fixture, PLAN_WORKSPACE_LIMIT};
use support::{
    LEARNING_WORK, PROBE_WORK, RESTORE_WORK, TestResult, assert_invalid_header, budget,
    decoy_header_only_desc, encode_checkpoint, forge_cached_schema_receipt, learn_decoy, options,
};

#[path = "gate_checkpoint/replay_and_headers.rs"]
mod replay_and_headers;
#[path = "gate_checkpoint/restore.rs"]
mod restore;
#[path = "gate_checkpoint/support.rs"]
mod support;
