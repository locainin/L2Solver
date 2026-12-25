use super::super::policy_for_profile;
use super::super::record_discovery_tests::build_session_relative_fixture;
use super::search::CandidateGate;
use super::{
    GateAssessment, MAX_RETAINED_RELATIONAL_APPLICATIONS, StoredSample,
    history::RelationalReplayHistories,
};
use crate::arguments::RecoveryProfile;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    evidence::Case,
    job::{Job, MemoryBudget, MemoryClass, Phase},
    protocol::{
        ByteOrder, Direction, MessageContext, RelationalByteRangeLocator,
        RelationalCandidateEvaluation, RelationalCandidateEvaluationReport,
        RelationalCoordinateBasis, RelationalCounterReset, RelationalOperationTemplate,
        RelationalParserScope, RelationalRecordSample, RelationalSha256CounterXor,
        RelationalTransformEvaluationOptions, RelationalTransformLimits, RelationalTransformPlan,
        RelationalTransformRule, apply_relational_transform_rule,
        infer_relational_transform_candidates_with_evaluator,
    },
};
use serde_json::Value;
use std::{collections::BTreeMap, error::Error};

pub(super) use support::expected_session_relative_rule;
use support::{
    TestResult, equivalent_rule, fixture_samples, relational_samples, replay_expected_rule,
    search_candidates,
};

#[path = "search_budget/support.rs"]
mod support;
#[path = "search_budget/tests.rs"]
mod tests;
