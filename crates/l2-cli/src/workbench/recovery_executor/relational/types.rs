use super::{
    application::DecodedAliasKey,
    history::RelationalReplayHistories,
    record_gate::{AcceptedRecordSchema, GateStatus, SchemaOffsetScope, StructuralEvidence},
};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage,
    record_discovery::{RecordCohortKey, RecordFrameInput},
};
use l2_workbench::{
    artifact::ArtifactValidationFormat,
    job::{Job, MemoryBudget, MemoryClass, MemoryLease},
    protocol::{
        ByteRange, Direction, MessageContext, RecordSchema, RelationalAppliedOutput,
        RelationalCursorError, RelationalRestoreBudget, RelationalTransformCandidate,
        RelationalTransformRule,
    },
    recovery::RecoveryError,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub(super) const REPORT_KIND: &str = "recovery_relational_transform_report";
pub(super) const REPORT_VERSION: u16 = 2;
pub(super) const OUTPUT_KIND: &str = "relational_transform_output";
pub(in crate::workbench::recovery_executor) const MAX_RETAINED_RELATIONAL_APPLICATIONS: usize = 8;
pub(in crate::workbench::recovery_executor) const DECODED_FRAME_KIND: &str =
    "relational_decoded_frame";
pub(super) const OUTPUT_REASON: &str = "This exact output was produced by a frozen session-relative rule that passed its parser checks";
pub(super) const DECODED_FRAME_REASON: &str = "This frame preserves its observed header while replacing only the range transformed by the frozen relational rule";
pub(super) const INPUT_REASON: &str =
    "This assembled record candidate was included in a bounded cross-session relational analysis";
pub(super) const RAW_RUN_FRAMING_RULE: &str = "{\"kind\":\"raw_directional_run\"}";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct RelationalCohortKey {
    pub(super) source_id: String,
    pub(super) scope_json: String,
    pub(super) endpoints_json: String,
    pub(super) direction: Direction,
    pub(super) framing_rule_json: String,
    pub(super) schema_json: String,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredSample {
    pub(super) node_id: u64,
    pub(super) context: MessageContext,
    pub(super) session_order: u64,
    pub(super) direction_node_id: u64,
    pub(super) episode_node_id: u64,
    pub(super) stream_offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct HistorySampleIdentity {
    node_id: u64,
    session: u64,
    session_order: u64,
    direction_node_id: u64,
    episode_node_id: u64,
    stream_offset: usize,
}

pub(super) fn history_input_signature(
    key: &RelationalCohortKey,
    samples: &[StoredSample],
    maximum_bytes: usize,
) -> Option<Vec<HistorySampleIdentity>> {
    let bytes = samples
        .len()
        .checked_mul(std::mem::size_of::<HistorySampleIdentity>())?;
    if bytes > maximum_bytes {
        return None;
    }
    let mut identities = Vec::new();
    identities.try_reserve_exact(samples.len()).ok()?;
    if identities
        .capacity()
        .checked_mul(std::mem::size_of::<HistorySampleIdentity>())?
        > maximum_bytes
    {
        return None;
    }
    for sample in samples {
        identities.push(history_sample_identity(key, sample)?);
    }
    Some(identities)
}

pub(super) fn history_sample_identity(
    key: &RelationalCohortKey,
    sample: &StoredSample,
) -> Option<HistorySampleIdentity> {
    if sample.context.source != key.source_id
        || sample.context.scope != key.scope_json
        || sample.context.direction != key.direction
    {
        return None;
    }
    Some(HistorySampleIdentity {
        node_id: sample.node_id,
        session: sample.context.session,
        session_order: sample.session_order,
        direction_node_id: sample.direction_node_id,
        episode_node_id: sample.episode_node_id,
        stream_offset: sample.stream_offset,
    })
}

pub(super) fn history_input_matches(
    key: &RelationalCohortKey,
    samples: &[StoredSample],
    expected: &[HistorySampleIdentity],
) -> bool {
    samples.len() == expected.len()
        && samples
            .iter()
            .zip(expected)
            .all(|(sample, identity)| history_sample_identity(key, sample) == Some(*identity))
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct SampleCohort {
    pub(super) key: Option<RelationalCohortKey>,
    pub(super) samples: Vec<StoredSample>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_set")]
    pub(super) incomplete_sessions: HashSet<u64>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_set")]
    pub(super) omitted_sample_ids: HashSet<u64>,
    pub(super) scheduled_active_digest: Option<[u8; 32]>,
    pub(super) completed_active_digest: Option<[u8; 32]>,
    pub(super) evidence_limit_reported: bool,
    pub(super) omitted_sessions: usize,
    pub(super) omitted_samples: usize,
    pub(super) source_eligibility_omissions: usize,
    pub(super) input_coverage_complete: bool,
}

impl SampleCohort {
    pub(super) fn new(key: RelationalCohortKey) -> Self {
        Self {
            key: Some(key),
            input_coverage_complete: true,
            ..Self::default()
        }
    }

    pub(super) fn active_samples(&self) -> impl Iterator<Item = &StoredSample> {
        self.samples
            .iter()
            .filter(|sample| !self.incomplete_sessions.contains(&sample.context.session))
    }

    pub(super) fn sorted_active_samples(&self) -> Vec<StoredSample> {
        let mut active = self.active_samples().cloned().collect::<Vec<_>>();
        active.sort_by_key(|sample| {
            (
                sample.context.session,
                sample.stream_offset,
                sample.context.direction,
                sample.node_id,
            )
        });
        active
    }
}

pub(super) fn active_node_id_digest(node_ids: &[u64]) -> Option<[u8; 32]> {
    if node_ids.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    for &node_id in node_ids {
        hasher.update(node_id.to_le_bytes());
    }
    Some(hasher.finalize().into())
}

pub(super) fn count_sorted_sessions(samples: &[StoredSample]) -> usize {
    let mut count = 0_usize;
    let mut previous = None;
    for sample in samples {
        if previous != Some(sample.context.session) {
            count += 1;
            previous = Some(sample.context.session);
        }
    }
    count
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RelationalSampleCollections {
    pub(super) cohorts: Vec<SampleCohort>,
    pub(super) incremental_cohorts: Vec<SampleCohort>,
    pub(super) histories: RelationalReplayHistories,
    pub(super) incremental_metadata_used: usize,
    pub(super) incremental_metadata_stop: Option<std::borrow::Cow<'static, str>>,
    pub(super) incremental_metadata_reported: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) enum RelationalLane {
    Normal,
    Incremental,
}

impl RelationalSampleCollections {
    pub(in crate::workbench::recovery_executor) fn retain_history_memory(
        &mut self,
        memory: Option<MemoryLease>,
        maximum_bytes: usize,
    ) -> Result<(), RecoveryError> {
        if !self.histories.retain_memory(memory, maximum_bytes) {
            return Err(RecoveryError::InvalidCheckpoint);
        }
        Ok(())
    }

    pub(super) fn cohorts(&self, lane: RelationalLane) -> &[SampleCohort] {
        match lane {
            RelationalLane::Normal => &self.cohorts,
            RelationalLane::Incremental => &self.incremental_cohorts,
        }
    }

    pub(super) const fn cohorts_mut(&mut self, lane: RelationalLane) -> &mut Vec<SampleCohort> {
        match lane {
            RelationalLane::Normal => &mut self.cohorts,
            RelationalLane::Incremental => &mut self.incremental_cohorts,
        }
    }
}

pub(in crate::workbench::recovery_executor) struct RawRelationalRunInput {
    pub(in crate::workbench::recovery_executor) node_id: u64,
    pub(in crate::workbench::recovery_executor) episode_node_id: u64,
    pub(in crate::workbench::recovery_executor) direction_node_id: u64,
    pub(in crate::workbench::recovery_executor) session_order: u64,
    pub(in crate::workbench::recovery_executor) stream_offset: usize,
    pub(in crate::workbench::recovery_executor) start_known: bool,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RelationalDiscoveryContext {
    pub(super) lane: RelationalLane,
    pub(super) key: RelationalCohortKey,
    pub(super) sample_node_ids: Vec<u64>,
    pub(super) samples: Vec<StoredSample>,
    pub(super) sessions_available: usize,
    pub(super) omitted_sessions: usize,
    pub(super) omitted_samples: usize,
    pub(super) source_eligibility_omissions: usize,
    pub(super) input_coverage_complete: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppliedOutput {
    pub(super) candidate_index: usize,
    #[serde(with = "l2_workbench::job::checkpoint_relational_output")]
    pub(super) value: RelationalAppliedOutput,
    pub(super) sha256: String,
    pub(super) parser_format: ArtifactValidationFormat,
    pub(super) session_ids: Vec<u64>,
    pub(super) session_orders: Vec<u64>,
    pub(super) seed_samples: Vec<u64>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor) struct PreparedRelationalCohort {
    pub(super) context: RelationalDiscoveryContext,
    #[serde(with = "l2_workbench::job::checkpoint_bytes")]
    pub(super) report_bytes: Vec<u8>,
    pub(super) outputs: Vec<AppliedOutput>,
    pub(super) decoded_frames: Vec<DecodedFrameOutput>,
    pub(super) accepted_schemas: Vec<(usize, AcceptedRecordSchema)>,
    pub(super) structural_evidence: Vec<(usize, StructuralEvidence)>,
    // Retained data can be checked against its exact producing rule after restoration
    pub(super) producer_rules: Vec<(usize, RelationalTransformRule)>,
    // The cohort admission replaces this temporary charge before the next checkpoint
    #[serde(skip)]
    pub(super) producer_memory: Option<MemoryLease>,
    pub(super) published_rules: Vec<RelationalTransformRule>,
    pub(super) history_used: bool,
    pub(super) application_coverage: Option<super::application::ApplicationCoverage>,
    pub(super) report_details_complete: bool,
    pub(super) search_exhaustive_within_plan: bool,
    pub(super) candidate_limit_remaining: usize,
    pub(super) locator_candidate_limit_remaining: usize,
    pub(super) work_bytes_remaining: usize,
    pub(super) reason: Option<std::borrow::Cow<'static, str>>,
    // Drop the complete retained cohort before releasing its replacement charge
    #[serde(skip)]
    pub(super) retained_memory: Option<MemoryLease>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecodedFrameOutput {
    pub(super) context: MessageContext,
    pub(super) input_node_id: u64,
    pub(super) seed_sample: u64,
    pub(super) session_order: u64,
    pub(super) transformed_output_sha256: String,
    pub(super) direction_node_id: u64,
    pub(super) episode_node_id: u64,
    pub(super) stream_offset: usize,
    pub(super) candidate_index: usize,
    pub(super) parser_format: ArtifactValidationFormat,
    pub(super) expected_session_orders: Vec<u64>,
    pub(super) payload_range: ByteRange,
    pub(super) preserved_header_end: Option<usize>,
    #[serde(with = "l2_workbench::job::checkpoint_bytes")]
    pub(super) bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GateAssessment {
    pub(super) status: GateStatus,
    pub(super) details: Value,
    pub(super) accepted_schema: Option<AcceptedRecordSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) structural_evidence: Option<StructuralEvidence>,
    pub(super) assessment_scope: Option<SchemaOffsetScope>,
    pub(super) work_limited_at: Option<usize>,
}

impl GateAssessment {
    pub(super) fn needs_full_inference(&self, available_work: usize) -> bool {
        if self.status == GateStatus::ArtifactValidated {
            return false;
        }
        // A larger application allowance can finish work cut short during ranking
        matches!(
            self.assessment_scope,
            Some(SchemaOffsetScope::PreservedHeader)
        ) || self
            .work_limited_at
            .is_some_and(|previous_limit| available_work > previous_limit)
    }
}

pub(super) struct RetainedRelationalRule {
    pub(super) candidate_index: usize,
    pub(super) evidence_priority: u8,
    pub(super) outputs: Vec<AppliedOutput>,
    pub(super) decoded_frames: Vec<DecodedFrameOutput>,
    pub(super) accepted_schema: Option<AcceptedRecordSchema>,
    pub(super) decoded_alias: Option<DecodedAliasKey>,
    pub(super) aggregate_aliases: Vec<(Vec<u64>, String)>,
}

pub(super) struct CommittedRelationalOutputs {
    pub(super) report_node_ids: Vec<u64>,
    pub(super) output_node_ids: Vec<u64>,
    pub(super) decoded_record_inputs: Vec<(RecordCohortKey, Vec<RecordFrameInput>)>,
    pub(super) accepted_record_schemas: Vec<(Vec<u64>, RecordSchema, u64)>,
}

pub(super) fn reserve_exact<T>(
    len: usize,
    message: &'static str,
) -> Result<Vec<T>, RecoveryExecutionError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|source| operational(message, source))?;
    Ok(values)
}

pub(super) fn check_cancelled(job: Option<&Job>) -> Result<(), RecoveryExecutionError> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    Ok(())
}

pub(super) fn reserve_executor_memory(
    memory: &MemoryBudget,
    bytes: usize,
    message: &'static str,
) -> Result<MemoryLease, RecoveryExecutionError> {
    let bytes = u64::try_from(bytes).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    memory
        .try_reserve(MemoryClass::Executor, bytes)
        .map_err(|error| operational(message, error))
}

pub(super) fn charge_verification(
    work: &mut RelationalRestoreBudget,
    bytes: usize,
    message: &'static str,
) -> Result<(), RecoveryExecutionError> {
    if !work.try_charge_verification(bytes) {
        return Err(operational(
            message,
            RelationalCursorError::<std::convert::Infallible>::RestoreWorkLimit,
        ));
    }
    Ok(())
}

pub(super) fn checked_output_sha256<'a>(
    candidate: &'a RelationalTransformCandidate,
    output: &RelationalAppliedOutput,
) -> Result<&'a str, RecoveryExecutionError> {
    let check = candidate
        .discovery
        .checks
        .iter()
        .chain(&candidate.heldout.checks)
        .find(|check| check.session == output.session)
        .ok_or_else(|| invalid_policy("relational output has no matching frozen session check"))?;
    if check.output_length != Some(output.bytes.len()) {
        return Err(invalid_policy(
            "relational output length differs from its frozen session check",
        ));
    }
    check
        .output_sha256
        .as_deref()
        .ok_or_else(|| invalid_policy("relational output has no frozen SHA-256 identity"))
}

pub(super) fn invalid_policy(message: &'static str) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(message.to_owned())
}

pub(super) fn operational(
    message: &'static str,
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::TransformDiscovery,
        source: Box::new(RelationalRecoveryError {
            message,
            source: Box::new(source),
        }),
    }
}

#[derive(Debug)]
struct RelationalRecoveryError {
    message: &'static str,
    source: Box<dyn std::error::Error>,
}

impl std::fmt::Display for RelationalRecoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.message, self.source)
    }
}

impl std::error::Error for RelationalRecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

#[cfg(test)]
pub(super) fn regression_frame(session: u64, bytes: Vec<u8>) -> DecodedFrameOutput {
    DecodedFrameOutput {
        context: MessageContext {
            source: "source".to_owned(),
            scope: "scope".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        },
        input_node_id: session,
        seed_sample: session,
        session_order: session,
        transformed_output_sha256: l2_workbench::sha256(&bytes),
        direction_node_id: session,
        episode_node_id: session,
        stream_offset: 0,
        candidate_index: 0,
        parser_format: ArtifactValidationFormat::Png,
        expected_session_orders: vec![session],
        payload_range: ByteRange {
            start: 0,
            end: bytes.len(),
        },
        preserved_header_end: None,
        bytes,
    }
}
