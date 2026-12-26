use super::checkpoint::structural::StructuralEvidence;
use super::header::HeaderSchemaPlan;
use super::key::{SchemaHeaderKey, SchemaLayoutKey};
use super::plan::SchemaOffsetScope;
use super::screen::{AcceptedRecordSchema, SchemaAlternativeEvaluation};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError,
    relational::{DecodedFrameOutput, invalid_policy},
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::{Counter, Job, MemoryBudget, MemoryLease, Phase},
    protocol::{
        RecordSchemaDiscoveryReport, RecordSchemaHypothesis, RecordSchemaProposalLimits,
        RelationalTransformRule,
    },
};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::workbench::recovery_executor::relational) enum GateStatus {
    ArtifactValidated,
    StructurallySupported,
    Pending,
    Contradicted,
}

impl GateStatus {
    pub(in crate::workbench::recovery_executor::relational) const fn as_str(self) -> &'static str {
        match self {
            Self::ArtifactValidated => "artifact_validated",
            Self::StructurallySupported => "structurally_supported",
            Self::Pending => "pending",
            Self::Contradicted => "contradicted",
        }
    }

    pub(in crate::workbench::recovery_executor::relational) const fn priority(self) -> u8 {
        match self {
            Self::ArtifactValidated => 3,
            Self::StructurallySupported => 2,
            Self::Pending => 1,
            Self::Contradicted => 0,
        }
    }
}

pub(in crate::workbench::recovery_executor::relational) struct GateResult {
    pub(in crate::workbench::recovery_executor::relational) status: GateStatus,
    pub(in crate::workbench::recovery_executor::relational) work_bytes: usize,
    pub(in crate::workbench::recovery_executor::relational) work_limited_at: Option<usize>,
    pub(in crate::workbench::recovery_executor::relational) details: Value,
    pub(in crate::workbench::recovery_executor::relational) accepted_schema:
        Option<AcceptedRecordSchema>,
    pub(in crate::workbench::recovery_executor::relational) structural_evidence:
        Option<StructuralEvidence>,
    pub(in crate::workbench::recovery_executor::relational) assessment_scope: SchemaOffsetScope,
}

impl GateResult {
    pub(in crate::workbench::recovery_executor::relational) const fn needs_full_inference(
        &self,
    ) -> bool {
        matches!(self.assessment_scope, SchemaOffsetScope::PreservedHeader)
            && !matches!(self.status, GateStatus::ArtifactValidated)
    }
}

#[derive(Default)]
pub(in crate::workbench::recovery_executor::relational) struct SchemaPlanCache {
    pub(super) plans: HashMap<SchemaLayoutKey, Arc<SchemaPlan>>,
    pub(super) header_plans: HashMap<SchemaHeaderKey, Arc<HeaderSchemaPlan>>,
    pub(super) header_plan_bytes: usize,
    // Restored maps and compiled plans retain their charges until their data is dropped
    pub(super) checkpoint_memory: Option<MemoryLease>,
    pub(super) compiled_memory: Vec<MemoryLease>,
}

impl SchemaPlanCache {
    #[cfg(test)]
    pub(in crate::workbench::recovery_executor::relational) fn checkpoint_plan_count(
        &self,
    ) -> usize {
        self.plans.len() + self.header_plans.len()
    }
}

pub(super) struct SchemaPlan {
    pub(super) alternatives: Vec<SchemaAlternative>,
    // Observation work remains when no schema alternative survives
    pub(super) observation_work_bytes: usize,
    pub(super) details: Value,
    pub(super) work_limited: bool,
    pub(super) has_unassigned_family_messages: bool,
    pub(super) family_search_complete: bool,
    pub(super) assessment_scope: SchemaOffsetScope,
    // A checkpoint can reuse a plan only after proving its producing output
    pub(super) producer_rule: Option<Arc<RelationalTransformRule>>,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor::relational) struct SchemaCandidateOptions<'a> {
    pub(in crate::workbench::recovery_executor::relational) parser_format: ArtifactValidationFormat,
    pub(in crate::workbench::recovery_executor::relational) schema_limits:
        RecordSchemaProposalLimits,
    pub(in crate::workbench::recovery_executor::relational) artifact_policy:
        ArtifactValidationPolicy,
    pub(in crate::workbench::recovery_executor::relational) work_limit: usize,
    pub(in crate::workbench::recovery_executor::relational) job: Option<&'a Job>,
    pub(in crate::workbench::recovery_executor::relational) producer_rule:
        Option<&'a RelationalTransformRule>,
    pub(in crate::workbench::recovery_executor::relational) structural_admission:
        Option<&'a StructuralAdmission<'a>>,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor::relational) struct StructuralAdmission<'a> {
    pub(in crate::workbench::recovery_executor::relational) memory: &'a MemoryBudget,
    pub(in crate::workbench::recovery_executor::relational) maximum: usize,
}

#[derive(Clone)]
pub(super) struct SchemaAlternative {
    pub(super) label: String,
    pub(super) frame_indices: Option<Arc<[usize]>>,
    pub(super) discovery_report: Option<SchemaGateReport>,
    pub(super) limits: RecordSchemaProposalLimits,
    pub(super) discovery_work_bytes: usize,
    pub(super) learning_message_count: usize,
    pub(super) heldout_message_count: usize,
    pub(super) omitted_learning_messages: usize,
    pub(super) learning_session_count: usize,
    pub(super) proposal_search_exhaustive: bool,
    pub(super) status: GateStatus,
    pub(super) observed: Option<SchemaAlternativeEvaluation>,
    pub(super) details: Value,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SchemaGateReport {
    pub(super) surviving: Vec<RecordSchemaHypothesis>,
    pub(super) omitted_survivors: usize,
    pub(super) unexamined_combinations: Option<usize>,
}

impl From<RecordSchemaDiscoveryReport> for SchemaGateReport {
    fn from(report: RecordSchemaDiscoveryReport) -> Self {
        Self {
            surviving: report.surviving,
            omitted_survivors: report.omitted_survivors,
            unexamined_combinations: report.unexamined_combinations,
        }
    }
}

pub(super) fn record_job_work(
    job: &Job,
    phase: Phase,
    counter: Counter,
    amount: u64,
) -> Result<(), RecoveryExecutionError> {
    job.record_work(phase, counter, amount).map_err(Into::into)
}

pub(super) fn total_input_bytes(
    frames: &[DecodedFrameOutput],
) -> Result<usize, RecoveryExecutionError> {
    frames
        .iter()
        .try_fold(0_usize, |total, frame| total.checked_add(frame.bytes.len()))
        .ok_or_else(|| invalid_policy("record gate full input byte count overflowed"))
}

pub(super) const fn result(status: GateStatus, work_bytes: usize, details: Value) -> GateResult {
    GateResult {
        status,
        work_bytes,
        work_limited_at: None,
        details,
        accepted_schema: None,
        structural_evidence: None,
        assessment_scope: SchemaOffsetScope::CompleteInput,
    }
}
