use super::key::schema_layout_key;
use super::plan::build_schema_plan;
use super::screen::{
    SchemaAlternativeEvaluation, SchemaScreenContext, SurvivingSchemaInputs,
    observe_surviving_schema,
};
use super::{
    GateResult, GateStatus, MAX_CACHED_SCHEMA_PLANS, SchemaCandidateOptions, SchemaOffsetScope,
    SchemaPlan, SchemaPlanCache, header_plan_model_budget, record_inputs, screen_with_schema_plan,
};
use crate::workbench::recovery_executor::record_discovery_tests::build_session_relative_fixture;
use crate::workbench::recovery_executor::relational::DecodedFrameOutput;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy, PNG_SIGNATURE},
    protocol::{
        ByteField, ByteOrder, ByteRange, Direction, HoldoutBasis, IntegerField, MessageContext,
        RecordAssemblyInput, RecordAssemblyModelStatus, RecordCount, RecordInput,
        RecordLengthMeaning, RecordLimits, RecordSchema, RecordSchemaHypothesis,
        RecordSchemaProposalLimits, RecordSchemaStrategy, RelationalSessionId,
        RelationalTransformReport, assemble_record_groups_from_inputs, parse_records,
        parse_records_with_limits,
    },
};
use serde_json::Value;
use std::{error::Error, sync::Arc};

use support::{
    DEFAULT_WORK, LARGE_WORK, TestResult, assert_fresh_cached_artifact_validation,
    build_png_frames, cache_hit, candidate_options, d_bool, d_u64, fallback_tried, header_frame,
    late_frame, length_prefixed_record, make_frame, make_schema, observe_with_one_omitted_frame,
    png_opts, preserved_outer_inner_record, replace_transformed_payloads, report_with_sessions,
    screen_one, source_framed_png_frames, source_framed_record, source_record_schema,
    warm_header_cache,
};

#[path = "record_gate_header_reuse.rs"]
mod header_model_reuse;

#[path = "record_gate_screening/screening.rs"]
mod screening;
#[path = "record_gate_screening/support.rs"]
mod support;
