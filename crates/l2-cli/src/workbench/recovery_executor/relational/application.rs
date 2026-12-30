mod coverage;
mod frames;
mod replay;
mod retain;
mod types;

pub(super) use coverage::ApplicationCoverage;
pub(in crate::workbench::recovery_executor) use frames::aggregate_validator;
#[cfg(test)]
pub(super) use frames::decoded_payload_frames;
pub(super) use frames::{
    accepted_record_schema_json, concatenate_outputs, decoded_payload_frames_indexed,
    validate_accepted_frame_identity, validate_accepted_record_schema,
};
#[cfg(test)]
pub(super) use retain::should_retain_rule;
pub(super) use types::{
    AggregateOutput, AppliedCandidates, CandidateApplication, DecodedAliasKey, DecodedFrameContext,
    SampleIndex,
};

#[cfg(test)]
use {
    super::record_gate::GateStatus,
    super::{RelationalDiscoveryContext, RetainedRelationalRule},
    l2_workbench::{
        artifact::ArtifactValidationPolicy,
        protocol::{RelationalAppliedOutput, RelationalTransformPlan},
        sha256,
    },
    retain::retain_relational_rule,
    types::{AggregateValidation, RetainOutcome},
};

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/relational/application_regressions.rs"]
mod regression_tests;
