//! In-memory record and artifact checks used before relational output retention

mod cache;
pub(super) mod checkpoint;
mod header;
mod key;
mod plan;
mod screen;
mod selection;
mod types;

use super::{invalid_policy, operational};
#[cfg(test)]
use cache::header_plan_model_budget;
use cache::{MAX_CACHED_HEADER_PLAN_BYTES, MAX_CACHED_SCHEMA_PLANS, record_inputs};
pub(in crate::workbench::recovery_executor::relational) use checkpoint::structural::StructuralEvidence;
pub(in crate::workbench::recovery_executor::relational) use checkpoint::{
    SchemaCacheRestoreContext, verify_assessment, verify_structural_assessment,
};
use header::HeaderSchemaPlan;
pub(super) use plan::SchemaOffsetScope;
#[cfg(test)]
use screen::screen_with_schema_plan;
pub(super) use screen::{AcceptedFrameIdentity, AcceptedRecordSchema};
pub(super) use types::{
    GateResult, GateStatus, SchemaCandidateOptions, SchemaPlanCache, StructuralAdmission,
};
use types::{
    SchemaAlternative, SchemaGateReport, SchemaPlan, record_job_work, result, total_input_bytes,
};

#[cfg(test)]
#[path = "../../../../tests/workbench/record_gate.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../../tests/workbench/record_gate_family.rs"]
mod family_tests;

#[cfg(test)]
#[path = "../../../../tests/workbench/record_gate_screening.rs"]
mod screening_tests;
