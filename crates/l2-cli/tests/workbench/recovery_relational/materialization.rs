use super::super::{
    RecoveryExecutionError, RecoveryPlan, finish_executor, normal_policy,
    record_discovery_tests::build_session_relative_fixture, test_support::build_executor,
};
use super::application::{
    DecodedFrameContext, decoded_payload_frames, should_retain_rule,
    validate_accepted_record_schema,
};
use super::record_gate::{
    AcceptedRecordSchema, GateResult, GateStatus, SchemaCandidateOptions, SchemaPlanCache,
};
use super::search::CandidateGate;
use super::{DecodedFrameOutput, StoredSample};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    evidence::{Case, Edge, EvidenceStatus},
    job::{Job, JobError},
    protocol::{
        ByteRange, Direction, HoldoutBasis, MessageContext, RecordSchemaProposalLimits,
        RelationalAppliedOutput, RelationalByteRangeLocator, RelationalCoordinateBasis,
        RelationalCounterReset, RelationalFit, RelationalFitStatus, RelationalOperationTemplate,
        RelationalOutputMapping, RelationalParserScope, RelationalRecordSample,
        RelationalSessionCheck, RelationalSessionId, RelationalSha256CounterXor,
        RelationalTransformCandidate, RelationalTransformEvaluationContext,
        RelationalTransformLimits, RelationalTransformReport, RelationalTransformRule,
        RelationalTransformStatus, apply_relational_transform_rule,
    },
    recovery::RecoveryTask,
    sha256,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, error::Error};

use support::{
    MapSpec, TestResult, candidate_with_outputs, decode_mapping, message_context, mk_sample,
    session,
};
pub(super) use support::{
    ReplayMessage, frozen_session_relative_report, frozen_session_relative_rule,
    replay_frozen_frames, session_ids, session_relative_messages,
};

use frozen_replay::{be_u16_at, node_blob_bytes};

#[path = "materialization/decoding.rs"]
mod decoding;
#[path = "materialization/frozen_replay.rs"]
mod frozen_replay;
#[path = "materialization/support.rs"]
mod support;
