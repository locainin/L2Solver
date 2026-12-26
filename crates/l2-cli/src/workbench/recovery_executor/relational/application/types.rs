use super::super::record_gate::{AcceptedRecordSchema, GateStatus, StructuralEvidence};
use super::super::{
    AppliedOutput, DecodedFrameOutput, GateAssessment, RecoveryExecutionError,
    RelationalDiscoveryContext, RetainedRelationalRule, StoredSample, invalid_policy, operational,
};
use l2_workbench::{
    artifact::ArtifactValidationPolicy,
    job::Job,
    protocol::{
        ByteRange, RelationalAppliedOutput, RelationalOutputMapping, RelationalRecordSample,
        RelationalTransformPlan, RelationalTransformRule, RelationalTransformStatus,
    },
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

pub(in crate::workbench::recovery_executor::relational) struct AppliedCandidates {
    pub(in crate::workbench::recovery_executor::relational) outputs: Vec<AppliedOutput>,
    pub(in crate::workbench::recovery_executor::relational) decoded_frames: Vec<DecodedFrameOutput>,
    pub(in crate::workbench::recovery_executor::relational) accepted_schemas:
        Vec<(usize, AcceptedRecordSchema)>,
    pub(in crate::workbench::recovery_executor::relational) structural_evidence:
        Vec<(usize, StructuralEvidence)>,
    pub(in crate::workbench::recovery_executor::relational) aggregate_parser_checks: Vec<Value>,
    pub(in crate::workbench::recovery_executor::relational) application_evidence_checks: Vec<Value>,
    pub(in crate::workbench::recovery_executor::relational) supported_rules: usize,
    pub(in crate::workbench::recovery_executor::relational) applied_rules: usize,
    pub(in crate::workbench::recovery_executor::relational) used_work: usize,
    pub(in crate::workbench::recovery_executor::relational) reason: Option<&'static str>,
}

pub(super) struct AcrossSessionCandidate<'a> {
    pub(super) candidate_index: usize,
    pub(super) rule: &'a RelationalTransformRule,
    pub(super) outputs: &'a [RelationalAppliedOutput],
    pub(super) output_digests: Vec<String>,
    pub(super) frames: Vec<DecodedFrameOutput>,
    pub(super) assessment: GateAssessment,
    pub(super) status: GateStatus,
    pub(super) priority: u8,
    pub(super) exact_aggregate_output: Option<AppliedOutput>,
    pub(super) aggregate_alias: Option<(Vec<u64>, String)>,
}

pub(super) enum AggregateValidation {
    NotValidated,
    Validated {
        output: Option<Box<AppliedOutput>>,
        alias: Option<(Vec<u64>, String)>,
    },
}

pub(super) enum RetainOutcome {
    Rejected,
    Retained(Vec<RetainedRelationalRule>),
}

pub(in crate::workbench::recovery_executor::relational) struct SampleIndex {
    pub(super) by_node_id: HashMap<u64, (usize, usize)>,
}

impl SampleIndex {
    pub(in crate::workbench::recovery_executor::relational) fn build(
        samples: &[RelationalRecordSample<'_>],
        stored_samples: &[StoredSample],
    ) -> Result<Self, RecoveryExecutionError> {
        let mut stored_positions = HashMap::new();
        stored_positions
            .try_reserve(stored_samples.len())
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        for (stored_index, stored) in stored_samples.iter().enumerate() {
            stored_positions
                .entry(stored.node_id)
                .or_insert(stored_index);
        }
        let mut by_node_id = HashMap::new();
        by_node_id
            .try_reserve(samples.len())
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        for (sample_index, sample) in samples.iter().enumerate() {
            if let Some(&stored_index) = stored_positions.get(&sample.sample) {
                by_node_id
                    .entry(sample.sample)
                    .or_insert((sample_index, stored_index));
            }
        }
        Ok(Self { by_node_id })
    }
}

pub(in crate::workbench::recovery_executor::relational) struct DecodedFrameContext<'a> {
    pub(in crate::workbench::recovery_executor::relational) samples:
        &'a [RelationalRecordSample<'a>],
    pub(in crate::workbench::recovery_executor::relational) stored_samples: &'a [StoredSample],
    pub(in crate::workbench::recovery_executor::relational) candidate_index: usize,
    pub(in crate::workbench::recovery_executor::relational) expected_session_orders: &'a [u64],
    pub(in crate::workbench::recovery_executor::relational) raw_directional_run: bool,
    pub(in crate::workbench::recovery_executor::relational) job: Option<&'a Job>,
}

pub(in crate::workbench::recovery_executor::relational) struct AggregateOutput {
    pub(in crate::workbench::recovery_executor::relational) bytes: Vec<u8>,
    pub(in crate::workbench::recovery_executor::relational) payload_mappings:
        Vec<RelationalOutputMapping>,
    pub(in crate::workbench::recovery_executor::relational) seed_samples: Vec<u64>,
    pub(in crate::workbench::recovery_executor::relational) session_ids: Vec<u64>,
    pub(in crate::workbench::recovery_executor::relational) session_orders: Vec<u64>,
    pub(in crate::workbench::recovery_executor::relational) session_work: usize,
}

pub(super) struct DecodedFrameBytes {
    pub(super) bytes: Vec<u8>,
    pub(super) payload_range: ByteRange,
    pub(super) preserved_header_end: Option<usize>,
    pub(super) stream_offset: usize,
}

pub(super) type DecodedOutputMappingKey = (u64, usize, usize, usize, usize);
pub(in crate::workbench::recovery_executor::relational) type DecodedAliasKey =
    (Vec<DecodedOutputMappingKey>, Vec<String>, String);

pub(in crate::workbench::recovery_executor::relational) struct CandidateApplication<'a> {
    pub(super) context: &'a RelationalDiscoveryContext,
    pub(super) samples: &'a [RelationalRecordSample<'a>],
    pub(super) sample_index: SampleIndex,
    pub(super) samples_by_session: Option<HashMap<u64, Vec<RelationalRecordSample<'a>>>>,
    pub(super) search_plan: &'a RelationalTransformPlan,
    pub(super) artifact_validation_policy: ArtifactValidationPolicy,
    pub(super) cohort_work_budget: usize,
    pub(super) replay_work_remaining: usize,
    pub(super) job: Option<&'a Job>,
    pub(super) supported_rules: usize,
    pub(super) attempted_rule_count: usize,
    pub(super) qualified_rule_count: usize,
    pub(super) aggregate_parser_checks: Vec<Value>,
    pub(super) application_evidence_checks: Vec<Value>,
    pub(super) application_unresolved: bool,
    pub(super) retained_rules: Vec<RetainedRelationalRule>,
    pub(super) structural_evidence: Vec<(usize, StructuralEvidence)>,
    pub(super) retained_frame_bytes: usize,
    pub(super) aliases: HashSet<(Vec<u64>, String)>,
    pub(super) decoded_aliases: HashSet<DecodedAliasKey>,
}

pub(super) const fn is_supported_status(status: RelationalTransformStatus) -> bool {
    matches!(
        status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
            | RelationalTransformStatus::AwaitingAcrossSessionValidation
    )
}

pub(super) fn fallback_skipped_details(primary: &Value, reason: &'static str) -> Value {
    json!({
        "primary_assessment":primary,
        "full_inference_fallback":{
            "attempted":false,
            "reason":reason,
            "work_bytes":0,
        }
    })
}

pub(super) fn total_frame_bytes(
    frames: &[DecodedFrameOutput],
) -> Result<usize, RecoveryExecutionError> {
    frames
        .iter()
        .try_fold(0_usize, |total, frame| total.checked_add(frame.bytes.len()))
        .ok_or_else(|| invalid_policy("retained relational frame size overflowed"))
}
