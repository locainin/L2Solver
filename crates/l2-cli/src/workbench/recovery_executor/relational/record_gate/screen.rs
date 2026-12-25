mod header_plan;
mod observe;
mod plan_eval;
mod types;
mod verify;

pub(super) use header_plan::screen_with_header_plan;
pub(super) use observe::observe_surviving_schema;
#[cfg(test)]
pub(super) use plan_eval::screen_with_schema_plan;
pub(super) use plan_eval::screen_with_schema_plan_with_memory;
pub(in crate::workbench::recovery_executor::relational) use types::{
    AcceptedFrameIdentity, AcceptedRecordSchema, SchemaAlternativeEvaluation, SchemaCounters,
};
pub(super) use types::{
    ObservedSchemaEvaluations, SchemaObserverOptions, SchemaScreenContext, SurvivingSchemaInputs,
};
pub(super) use verify::verify_checkpoint_schema;

#[cfg(test)]
use {
    super::super::DecodedFrameOutput,
    l2_workbench::{
        artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
        protocol::{
            RecordInput, RecordSchema, RecordSchemaHypothesis, RecordSchemaProposalLimits,
            RecordWorkBudget,
        },
    },
    types::ParseOutcome,
    verify::{inspect_candidate_bytes, parse_hypothesis_frames},
};

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_executor/relational/record_gate/screen_regressions.rs"]
mod regression_tests;
