//! Bounded relational transform discovery over strict per-session record candidates

mod application;
pub(super) mod checkpoint;
mod history;
mod input;
mod publication;
mod record_gate;
mod report;
mod search;

pub(super) use application::aggregate_validator;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/materialization.rs"]
mod materialization_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/gate_checkpoint.rs"]
mod gate_checkpoint_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/prepared_checkpoint.rs"]
mod prepared_checkpoint_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/application_fallback.rs"]
mod application_fallback_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/search_budget.rs"]
mod search_budget_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/producer_admission.rs"]
mod producer_admission_tests;

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_relational/scheduler.rs"]
mod scheduler_tests;

use super::case_input::try_clone_string;
use super::record_discovery::{RecordCohortKey, RecordCohortOrigin, RecordFrameInput};
use super::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryStage,
    RecoveryTask,
};
use l2_workbench::{
    protocol::{MessageContext, RecordSchema, RelationalAppliedOutput},
    recovery::{EnqueueOutcome, RecoveryError, RecoveryResult},
};
use record_gate::{AcceptedRecordSchema, GateStatus, SchemaOffsetScope};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const REPORT_KIND: &str = "recovery_relational_transform_report";
const REPORT_VERSION: u16 = 2;
const OUTPUT_KIND: &str = "relational_transform_output";
pub(super) const MAX_RETAINED_RELATIONAL_APPLICATIONS: usize = 8;
pub(super) const DECODED_FRAME_KIND: &str = "relational_decoded_frame";
const OUTPUT_REASON: &str = "This exact output was produced by a frozen session-relative rule that passed its parser checks";
const DECODED_FRAME_REASON: &str = "This frame preserves its observed header while replacing only the range transformed by the frozen relational rule";
const INPUT_REASON: &str =
    "This assembled record candidate was included in a bounded cross-session relational analysis";
const RAW_RUN_FRAMING_RULE: &str = "{\"kind\":\"raw_directional_run\"}";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
struct RelationalCohortKey {
    source_id: String,
    scope_json: String,
    endpoints_json: String,
    direction: l2_workbench::protocol::Direction,
    framing_rule_json: String,
    schema_json: String,
}

#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct StoredSample {
    node_id: u64,
    context: MessageContext,
    session_order: u64,
    direction_node_id: u64,
    episode_node_id: u64,
    stream_offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct HistorySampleIdentity {
    node_id: u64,
    session: u64,
    session_order: u64,
    direction_node_id: u64,
    episode_node_id: u64,
    stream_offset: usize,
}

fn history_input_signature(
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

fn history_sample_identity(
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

fn history_input_matches(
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
struct SampleCohort {
    key: Option<RelationalCohortKey>,
    samples: Vec<StoredSample>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_set")]
    incomplete_sessions: HashSet<u64>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_set")]
    omitted_sample_ids: HashSet<u64>,
    scheduled_active_digest: Option<[u8; 32]>,
    completed_active_digest: Option<[u8; 32]>,
    evidence_limit_reported: bool,
    omitted_sessions: usize,
    omitted_samples: usize,
    source_eligibility_omissions: usize,
    input_coverage_complete: bool,
}

impl SampleCohort {
    fn new(key: RelationalCohortKey) -> Self {
        Self {
            key: Some(key),
            input_coverage_complete: true,
            ..Self::default()
        }
    }

    fn active_samples(&self) -> impl Iterator<Item = &StoredSample> {
        self.samples
            .iter()
            .filter(|sample| !self.incomplete_sessions.contains(&sample.context.session))
    }

    fn sorted_active_samples(&self) -> Vec<StoredSample> {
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

fn active_node_id_digest(node_ids: &[u64]) -> Option<[u8; 32]> {
    if node_ids.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    for &node_id in node_ids {
        hasher.update(node_id.to_le_bytes());
    }
    Some(hasher.finalize().into())
}

fn count_sorted_sessions(samples: &[StoredSample]) -> usize {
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
pub(super) struct RelationalSampleCollections {
    cohorts: Vec<SampleCohort>,
    incremental_cohorts: Vec<SampleCohort>,
    histories: history::RelationalReplayHistories,
    incremental_metadata_used: usize,
    incremental_metadata_stop: Option<std::borrow::Cow<'static, str>>,
    incremental_metadata_reported: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) enum RelationalLane {
    Normal,
    Incremental,
}

impl RelationalSampleCollections {
    pub(super) fn retain_history_memory(
        &mut self,
        memory: Option<l2_workbench::job::MemoryLease>,
        maximum_bytes: usize,
    ) -> Result<(), RecoveryError> {
        if !self.histories.retain_memory(memory, maximum_bytes) {
            return Err(RecoveryError::InvalidCheckpoint);
        }
        Ok(())
    }

    fn cohorts(&self, lane: RelationalLane) -> &[SampleCohort] {
        match lane {
            RelationalLane::Normal => &self.cohorts,
            RelationalLane::Incremental => &self.incremental_cohorts,
        }
    }

    const fn cohorts_mut(&mut self, lane: RelationalLane) -> &mut Vec<SampleCohort> {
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
pub(super) struct RelationalDiscoveryContext {
    lane: RelationalLane,
    key: RelationalCohortKey,
    sample_node_ids: Vec<u64>,
    samples: Vec<StoredSample>,
    sessions_available: usize,
    omitted_sessions: usize,
    omitted_samples: usize,
    source_eligibility_omissions: usize,
    input_coverage_complete: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppliedOutput {
    candidate_index: usize,
    #[serde(with = "l2_workbench::job::checkpoint_relational_output")]
    value: RelationalAppliedOutput,
    sha256: String,
    parser_format: l2_workbench::artifact::ArtifactValidationFormat,
    session_ids: Vec<u64>,
    session_orders: Vec<u64>,
    seed_samples: Vec<u64>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreparedRelationalCohort {
    context: RelationalDiscoveryContext,
    #[serde(with = "l2_workbench::job::checkpoint_bytes")]
    report_bytes: Vec<u8>,
    outputs: Vec<AppliedOutput>,
    decoded_frames: Vec<DecodedFrameOutput>,
    accepted_schemas: Vec<(usize, AcceptedRecordSchema)>,
    structural_evidence: Vec<(usize, record_gate::StructuralEvidence)>,
    // Retained data can be checked against its exact producing rule after restoration
    producer_rules: Vec<(usize, l2_workbench::protocol::RelationalTransformRule)>,
    // The cohort admission replaces this temporary charge before the next checkpoint
    #[serde(skip)]
    producer_memory: Option<l2_workbench::job::MemoryLease>,
    published_rules: Vec<l2_workbench::protocol::RelationalTransformRule>,
    history_used: bool,
    report_details_complete: bool,
    search_exhaustive_within_plan: bool,
    candidate_limit_remaining: usize,
    locator_candidate_limit_remaining: usize,
    work_bytes_remaining: usize,
    reason: Option<std::borrow::Cow<'static, str>>,
    // Drop the complete retained cohort before releasing its replacement charge
    #[serde(skip)]
    retained_memory: Option<l2_workbench::job::MemoryLease>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodedFrameOutput {
    context: MessageContext,
    input_node_id: u64,
    seed_sample: u64,
    session_order: u64,
    transformed_output_sha256: String,
    direction_node_id: u64,
    episode_node_id: u64,
    stream_offset: usize,
    candidate_index: usize,
    parser_format: l2_workbench::artifact::ArtifactValidationFormat,
    expected_session_orders: Vec<u64>,
    payload_range: l2_workbench::protocol::ByteRange,
    preserved_header_end: Option<usize>,
    #[serde(with = "l2_workbench::job::checkpoint_bytes")]
    bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GateAssessment {
    status: GateStatus,
    details: Value,
    accepted_schema: Option<AcceptedRecordSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    structural_evidence: Option<record_gate::StructuralEvidence>,
    assessment_scope: Option<SchemaOffsetScope>,
    work_limited_at: Option<usize>,
}

impl GateAssessment {
    fn needs_full_inference(&self, available_work: usize) -> bool {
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

struct RetainedRelationalRule {
    candidate_index: usize,
    evidence_priority: u8,
    outputs: Vec<AppliedOutput>,
    decoded_frames: Vec<DecodedFrameOutput>,
    accepted_schema: Option<AcceptedRecordSchema>,
    decoded_alias: Option<application::DecodedAliasKey>,
    aggregate_aliases: Vec<(Vec<u64>, String)>,
}

struct CommittedRelationalOutputs {
    output_node_ids: Vec<u64>,
    decoded_record_inputs: Vec<(RecordCohortKey, Vec<RecordFrameInput>)>,
    accepted_record_schemas: Vec<(Vec<u64>, RecordSchema, u64)>,
}

impl Executor<'_> {
    pub(super) fn report_incremental_metadata_omission(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(reason) = self.relational_samples.incremental_metadata_stop.clone() else {
            return Ok(());
        };
        if self.relational_samples.incremental_metadata_reported {
            return Ok(());
        }
        let limit = self
            .policy
            .relational_incremental_plan
            .as_ref()
            .ok_or(RecoveryError::InvariantFailure)?
            .limits
            .max_total_bytes;
        self.omissions.try_reserve(1).map_err(|source| {
            operational("relational metadata omission allocation failed", source)
        })?;
        self.omissions
            .push(RecoveryOmission::RelationalIncrementalMetadata { limit, reason });
        self.relational_samples.incremental_metadata_reported = true;
        Ok(())
    }

    pub(super) fn omit_unsearched_incremental_cohorts(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(plan) = &self.policy.relational_incremental_plan else {
            return Ok(());
        };
        self.omissions
            .try_reserve(self.relational_samples.incremental_cohorts.len())
            .map_err(|source| operational("relational omission allocation failed", source))?;
        for cohort in &mut self.relational_samples.incremental_cohorts {
            if cohort.evidence_limit_reported {
                continue;
            }
            let active = cohort.sorted_active_samples();
            let mut node_ids =
                reserve_exact(active.len(), "relational omission allocation failed")?;
            node_ids.extend(active.iter().map(|sample| sample.node_id));
            let active_digest = active_node_id_digest(&node_ids);
            if active_digest.is_none() || active_digest == cohort.completed_active_digest {
                continue;
            }
            let source_id = cohort
                .key
                .as_ref()
                .ok_or(RecoveryError::InvariantFailure)?
                .source_id
                .clone();
            let sessions_available = count_sorted_sessions(&active);
            self.omissions
                .push(RecoveryOmission::RelationalTransformAnalysis {
                    source_id,
                    sessions_available,
                    omitted_sessions: cohort.omitted_sessions,
                    omitted_samples: cohort.omitted_samples,
                    omitted_rules: 0,
                    candidate_limit_remaining: plan.limits.max_candidates,
                    locator_candidate_limit_remaining: plan
                        .limits
                        .max_locator_candidates
                        .saturating_mul(2),
                    work_bytes_remaining: plan
                        .limits
                        .max_work_bytes
                        .min(self.coordinator.remaining_work_bytes()),
                    input_coverage_complete: cohort.input_coverage_complete,
                    search_exhaustive_within_plan: false,
                    report_details_complete: false,
                    reason: Some("incremental_evidence_limit".into()),
                });
            cohort.evidence_limit_reported = true;
        }
        Ok(())
    }

    fn relational_session_omission(
        &mut self,
        source_id: &str,
        omitted_sessions: usize,
        omitted_samples: usize,
        input_coverage_complete: bool,
        reason: &'static str,
        limits: l2_workbench::protocol::RelationalTransformLimits,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .try_reserve(1)
            .map_err(|source| operational("relational omission allocation failed", source))?;
        self.omissions
            .push(RecoveryOmission::RelationalTransformAnalysis {
                source_id: try_clone_string(source_id).map_err(|source| {
                    operational("relational omission source allocation failed", source)
                })?,
                sessions_available: 0,
                omitted_sessions,
                omitted_samples,
                omitted_rules: 0,
                candidate_limit_remaining: limits.max_candidates,
                locator_candidate_limit_remaining: limits.max_locator_candidates.saturating_mul(2),
                work_bytes_remaining: limits.max_work_bytes,
                input_coverage_complete,
                search_exhaustive_within_plan: false,
                report_details_complete: true,
                reason: Some(reason.into()),
            });
        Ok(())
    }

    pub(super) fn flush_relational_cohorts(
        &mut self,
        lane: RelationalLane,
    ) -> Result<bool, RecoveryExecutionError> {
        let mut scheduled_any = false;
        let task = match lane {
            RelationalLane::Normal => RecoveryTask::RelationalTransformDiscovery,
            RelationalLane::Incremental => RecoveryTask::RelationalTransformDiscoveryIncremental,
        };
        for cohort_index in 0..self.relational_samples.cohorts(lane).len() {
            let Some((active_digest, context)) = ({
                let cohort = self
                    .relational_samples
                    .cohorts_mut(lane)
                    .get_mut(cohort_index)
                    .ok_or(RecoveryError::InvariantFailure)?;
                let key = cohort.key.clone().ok_or(RecoveryError::InvariantFailure)?;
                let active = cohort.sorted_active_samples();
                let mut node_ids =
                    reserve_exact(active.len(), "relational input allocation failed")?;
                node_ids.extend(active.iter().map(|sample| sample.node_id));
                let active_digest = active_node_id_digest(&node_ids);
                if active_digest.is_none() || active_digest == cohort.scheduled_active_digest {
                    None
                } else {
                    let sessions_available = count_sorted_sessions(&active);
                    Some((
                        active_digest,
                        RelationalDiscoveryContext {
                            lane,
                            key,
                            sample_node_ids: node_ids,
                            samples: active,
                            sessions_available,
                            omitted_sessions: cohort.omitted_sessions,
                            omitted_samples: cohort.omitted_samples,
                            source_eligibility_omissions: cohort.source_eligibility_omissions,
                            input_coverage_complete: cohort.input_coverage_complete,
                        },
                    ))
                }
            }) else {
                continue;
            };
            let result = self.coordinator.enqueue_nodes(
                self.case,
                &context.sample_node_ids,
                task.clone(),
            )?;
            let candidate_id = match &result {
                EnqueueOutcome::Queued(id)
                | EnqueueOutcome::Merged(id)
                | EnqueueOutcome::MergedNeedsContext(id)
                | EnqueueOutcome::CycleSkipped { candidate_id: id } => Some(*id),
                EnqueueOutcome::ResourceExhausted { .. } => None,
            };
            self.record_enqueue(result, &task, &context.sample_node_ids)?;
            if let Some(candidate_id) = candidate_id {
                // Record scheduled state only after the coordinator actually admits the cohort
                self.relational_samples
                    .cohorts_mut(lane)
                    .get_mut(cohort_index)
                    .ok_or(RecoveryError::InvariantFailure)?
                    .scheduled_active_digest = active_digest;
                let contexts = self.relational_discoveries.entry(candidate_id).or_default();
                if !contexts.iter().any(|existing| {
                    existing.key == context.key
                        && existing.sample_node_ids == context.sample_node_ids
                }) {
                    contexts.try_reserve(1).map_err(|source| {
                        operational("relational discovery context allocation failed", source)
                    })?;
                    contexts.push(context);
                }
                scheduled_any = true;
            }
        }
        Ok(scheduled_any)
    }

    pub(super) fn run_relational_transform_discovery(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let contexts = self
            .relational_discoveries
            .get(&candidate_id)
            .cloned()
            .ok_or(RecoveryError::InvariantFailure)?;
        if contexts.is_empty() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let mut work_remaining = self.coordinator.remaining_work_bytes();
        let (_, base_plan) = self.relational_task_plan(candidate_id)?;
        let mut histories = std::mem::take(&mut self.relational_samples.histories);
        let prepared = {
            let job = self.job.as_ref().map(|progress| &progress.job);
            search::prepare_contexts(
                self,
                contexts,
                &base_plan,
                &mut work_remaining,
                &mut histories,
                job,
            )
        };
        self.relational_samples.histories = histories;
        self.publish_prepared_relational(candidate_id, &prepared?, work_remaining)
    }

    pub(super) fn publish_prepared_relational(
        &mut self,
        candidate_id: RecoveryCandidateId,
        prepared: &[PreparedRelationalCohort],
        work_remaining: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let contexts = self
            .relational_discoveries
            .get(&candidate_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        let origins = contexts
            .iter()
            .flat_map(|context| context.sample_node_ids.iter().copied())
            .collect::<Vec<_>>();
        let (task, _) = self.relational_task_plan(candidate_id)?;
        let total_work = self
            .coordinator
            .remaining_work_bytes()
            .checked_sub(work_remaining)
            .ok_or(RecoveryError::InvariantFailure)?;
        if !self.charge_work(candidate_id, &task, &origins, total_work)? {
            self.discard_unpublished_histories(prepared);
            return Ok(());
        }
        if !self.check_output(
            candidate_id,
            &task,
            &origins,
            prepared_output_bytes(prepared)?,
        )? {
            self.discard_unpublished_histories(prepared);
            return Ok(());
        }
        self.omissions
            .try_reserve(prepared.len())
            .map_err(|source| operational("relational omission allocation failed", source))?;
        let committed = self.case_transaction_and_finish(candidate_id, |case| {
            publication::publish_prepared_cohorts(case, prepared)
        })?;
        self.record_committed_cohorts(prepared);
        self.record_relational_omissions(prepared);
        for output_node in committed.output_node_ids {
            self.enqueue_root(output_node, OUTPUT_KIND)?;
        }
        if self.plan.discover_records {
            self.defer_record_schema_group(committed.accepted_record_schemas)?;
        }
        for (key, frames) in committed.decoded_record_inputs {
            self.enqueue_relational_record_discovery(key, frames)?;
        }
        Ok(())
    }

    pub(super) fn relational_task_plan(
        &self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<
        (
            RecoveryTask,
            l2_workbench::protocol::RelationalTransformPlan,
        ),
        RecoveryExecutionError,
    > {
        let task = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .task()
            .clone();
        let base_plan = match task {
            RecoveryTask::RelationalTransformDiscovery => {
                self.policy.relational_transform_plan.clone()
            }
            RecoveryTask::RelationalTransformDiscoveryIncremental => self
                .policy
                .relational_incremental_plan
                .clone()
                .ok_or_else(|| invalid_policy("incremental relational plan is unavailable"))?,
            _ => return Err(RecoveryError::InvariantFailure.into()),
        };
        Ok((task, base_plan))
    }

    fn discard_unpublished_histories(&mut self, prepared: &[PreparedRelationalCohort]) {
        for cohort in prepared {
            self.relational_samples
                .histories
                .discard_context(&cohort.context);
        }
    }

    fn record_committed_cohorts(&mut self, prepared: &[PreparedRelationalCohort]) {
        // Only graph-committed rules can suppress their later exact replay
        for cohort in prepared {
            if let Some(stored) = self
                .relational_samples
                .cohorts_mut(cohort.context.lane)
                .iter_mut()
                .find(|stored| stored.key.as_ref() == Some(&cohort.context.key))
            {
                stored.completed_active_digest =
                    active_node_id_digest(&cohort.context.sample_node_ids);
            }
            if let Some(history) = self.relational_samples.histories.published_history(
                &cohort.context,
                self.policy.relational_transform_plan.limits.max_total_bytes,
            ) {
                for rule in &cohort.published_rules {
                    history.register_published_rule(rule);
                }
            }
        }
    }

    fn record_relational_omissions(&mut self, prepared: &[PreparedRelationalCohort]) {
        for cohort in prepared {
            if cohort.reason.as_deref() == Some("insufficient_independent_sessions")
                && cohort.context.input_coverage_complete
                && cohort.context.omitted_sessions == 0
                && cohort.context.omitted_samples == 0
                && cohort.context.source_eligibility_omissions == 0
            {
                continue;
            }
            if cohort.search_exhaustive_within_plan
                && cohort.report_details_complete
                && cohort.context.input_coverage_complete
                && cohort.context.omitted_sessions == 0
                && cohort.context.omitted_samples == 0
                && cohort.context.source_eligibility_omissions == 0
                && cohort.reason.is_none()
            {
                continue;
            }
            self.omissions
                .push(RecoveryOmission::RelationalTransformAnalysis {
                    source_id: cohort.context.key.source_id.clone(),
                    sessions_available: cohort.context.sessions_available,
                    omitted_sessions: cohort.context.omitted_sessions,
                    omitted_samples: cohort.context.omitted_samples,
                    omitted_rules: usize::from(
                        cohort.reason.as_deref() == Some("supported_rule_application_limit"),
                    ),
                    candidate_limit_remaining: cohort.candidate_limit_remaining,
                    locator_candidate_limit_remaining: cohort.locator_candidate_limit_remaining,
                    work_bytes_remaining: cohort.work_bytes_remaining,
                    input_coverage_complete: cohort.context.input_coverage_complete,
                    search_exhaustive_within_plan: cohort.search_exhaustive_within_plan,
                    report_details_complete: cohort.report_details_complete,
                    reason: cohort.reason.clone(),
                });
        }
    }
}

fn prepared_output_bytes(
    prepared: &[PreparedRelationalCohort],
) -> Result<usize, RecoveryExecutionError> {
    let report_bytes = prepared
        .iter()
        .try_fold(0_usize, |total, cohort| {
            total.checked_add(cohort.report_bytes.len())
        })
        .ok_or_else(|| invalid_policy("relational report byte count overflowed"))?;
    prepared
        .iter()
        .flat_map(|cohort| &cohort.outputs)
        .try_fold(report_bytes, |total, output| {
            total.checked_add(output.value.bytes.len())
        })
        .and_then(|total| {
            prepared
                .iter()
                .flat_map(|cohort| &cohort.decoded_frames)
                .try_fold(total, |total, frame| total.checked_add(frame.bytes.len()))
        })
        .ok_or_else(|| invalid_policy("relational output byte count overflowed"))
}

#[cfg(test)]
fn admit_sample_views(
    case: &l2_workbench::evidence::Case,
    normal: Option<&mut SampleCohort>,
    incremental: Option<(
        &mut SampleCohort,
        l2_workbench::protocol::RelationalTransformLimits,
    )>,
    incoming: &[StoredSample],
    normal_limits: l2_workbench::protocol::RelationalTransformLimits,
) -> Result<(), RecoveryExecutionError> {
    if let Some(normal) = normal {
        append_framed_samples(
            case,
            normal,
            incoming,
            normal_limits,
            RelationalLane::Normal,
        )?;
    }
    if let Some((incremental, limits)) = incremental {
        append_framed_samples(
            case,
            incremental,
            incoming,
            limits,
            RelationalLane::Incremental,
        )?;
    }
    Ok(())
}

struct ActiveCohortAccounting {
    existing_ids: HashSet<u64>,
    // Track per-session (sample_count, byte_count) for active sessions in O(1) per incoming group
    active_sessions: HashMap<u64, (usize, usize)>,
    active_byte_count: usize,
}

impl ActiveCohortAccounting {
    fn from_cohort(
        case: &l2_workbench::evidence::Case,
        cohort: &SampleCohort,
        incoming_len: usize,
        lane: RelationalLane,
    ) -> Result<Self, RecoveryExecutionError> {
        let mut existing_ids = HashSet::new();
        existing_ids
            .try_reserve(
                cohort
                    .samples
                    .len()
                    .saturating_add(cohort.omitted_sample_ids.len())
                    .saturating_add(if matches!(lane, RelationalLane::Incremental) {
                        incoming_len
                    } else {
                        0
                    }),
            )
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        let mut active_sessions = HashMap::<u64, (usize, usize)>::new();
        let mut active_byte_count = 0_usize;
        for sample in &cohort.samples {
            existing_ids.insert(sample.node_id);
            if !cohort.incomplete_sessions.contains(&sample.context.session) {
                let bytes = sample_blob_len(case, sample.node_id)
                    .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
                active_byte_count = active_byte_count
                    .checked_add(bytes)
                    .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
                if !active_sessions.contains_key(&sample.context.session) {
                    active_sessions.try_reserve(1).map_err(|source| {
                        operational("relational session index allocation failed", source)
                    })?;
                }
                let entry = active_sessions
                    .entry(sample.context.session)
                    .or_insert((0, 0));
                entry.0 = entry
                    .0
                    .checked_add(1)
                    .ok_or_else(|| invalid_policy("relational session sample count overflowed"))?;
                entry.1 = entry
                    .1
                    .checked_add(bytes)
                    .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
            }
        }
        existing_ids.extend(cohort.omitted_sample_ids.iter().copied());
        Ok(Self {
            existing_ids,
            active_sessions,
            active_byte_count,
        })
    }
}

fn sample_blob_len(case: &l2_workbench::evidence::Case, node_id: u64) -> Option<usize> {
    case.node(node_id)
        .and_then(|node| node.blob.as_deref())
        .and_then(|blob_id| case.blob(blob_id))
        .map(|blob| blob.bytes.len())
}

fn append_framed_samples(
    case: &l2_workbench::evidence::Case,
    cohort: &mut SampleCohort,
    incoming: &[StoredSample],
    limits: l2_workbench::protocol::RelationalTransformLimits,
    lane: RelationalLane,
) -> Result<(), RecoveryExecutionError> {
    let mut accounting = ActiveCohortAccounting::from_cohort(case, cohort, incoming.len(), lane)?;

    // Keep session groups intact so partial input cannot enter a searchable cohort
    let mut cursor = 0_usize;
    while cursor < incoming.len() {
        let session_id = incoming
            .get(cursor)
            .ok_or(RecoveryError::InvariantFailure)?
            .context
            .session;
        let mut end = cursor + 1;
        while incoming
            .get(end)
            .is_some_and(|sample| sample.context.session == session_id)
        {
            end += 1;
        }
        let session_samples = incoming
            .get(cursor..end)
            .ok_or(RecoveryError::InvariantFailure)?;
        append_framed_session(case, cohort, session_samples, &mut accounting, limits, lane)?;
        cursor = end;
    }
    Ok(())
}

fn collect_new_session_samples(
    incoming: &[StoredSample],
    existing_ids: &mut HashSet<u64>,
    lane: RelationalLane,
) -> Result<Vec<StoredSample>, RecoveryExecutionError> {
    let mut new_samples = reserve_exact(
        incoming.len(),
        "relational session sample allocation failed",
    )?;
    for sample in incoming {
        if existing_ids.insert(sample.node_id) {
            let copied = match lane {
                RelationalLane::Normal => sample.clone(),
                RelationalLane::Incremental => {
                    try_clone_stored_sample(sample).map_err(|source| {
                        operational("incremental sample allocation failed", source)
                    })?
                }
            };
            new_samples.push(copied);
        }
    }
    Ok(new_samples)
}

fn append_framed_session(
    case: &l2_workbench::evidence::Case,
    cohort: &mut SampleCohort,
    incoming: &[StoredSample],
    accounting: &mut ActiveCohortAccounting,
    limits: l2_workbench::protocol::RelationalTransformLimits,
    lane: RelationalLane,
) -> Result<(), RecoveryExecutionError> {
    let session_id = incoming
        .first()
        .ok_or(RecoveryError::InvariantFailure)?
        .context
        .session;
    let new_samples = collect_new_session_samples(incoming, &mut accounting.existing_ids, lane)?;
    if new_samples.is_empty() {
        return Ok(());
    }

    let (existing_session_samples, existing_session_bytes) = accounting
        .active_sessions
        .get(&session_id)
        .copied()
        .unwrap_or((0, 0));
    let mut new_session_bytes = 0_usize;
    let mut record_too_large = false;
    for sample in &new_samples {
        let Some(bytes) = sample_blob_len(case, sample.node_id) else {
            return Err(invalid_policy("relational session byte count overflowed"));
        };
        new_session_bytes = new_session_bytes
            .checked_add(bytes)
            .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
        record_too_large |= bytes > limits.max_record_bytes;
    }
    let next_sample_count = existing_session_samples
        .checked_add(new_samples.len())
        .ok_or_else(|| invalid_policy("relational session sample count overflowed"))?;
    let next_session_bytes = existing_session_bytes
        .checked_add(new_session_bytes)
        .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
    let new_session_count = accounting
        .active_sessions
        .len()
        .checked_add(usize::from(
            !accounting.active_sessions.contains_key(&session_id),
        ))
        .ok_or_else(|| invalid_policy("relational session count overflowed"))?;
    let next_total_bytes = accounting
        .active_byte_count
        .checked_add(new_session_bytes)
        .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
    let exceeds_limits = cohort.incomplete_sessions.contains(&session_id)
        || next_sample_count > limits.max_records_per_session
        || next_session_bytes > limits.max_total_bytes
        || new_session_count > limits.max_sessions
        || next_total_bytes > limits.max_total_bytes
        || record_too_large;
    if exceeds_limits {
        record_omitted_session(cohort, session_id, &new_samples, existing_session_samples)?;
        if let Some((_, removed_bytes)) = accounting.active_sessions.remove(&session_id) {
            accounting.active_byte_count =
                accounting.active_byte_count.saturating_sub(removed_bytes);
        }
        return Ok(());
    }
    cohort
        .samples
        .try_reserve(new_samples.len())
        .map_err(|source| operational("relational cohort sample allocation failed", source))?;
    if !accounting.active_sessions.contains_key(&session_id) {
        accounting
            .active_sessions
            .try_reserve(1)
            .map_err(|source| operational("relational session index allocation failed", source))?;
    }
    cohort.samples.extend(new_samples);
    accounting
        .active_sessions
        .insert(session_id, (next_sample_count, next_session_bytes));
    accounting.active_byte_count = next_total_bytes;
    Ok(())
}

fn try_clone_stored_sample(
    sample: &StoredSample,
) -> Result<StoredSample, std::collections::TryReserveError> {
    Ok(StoredSample {
        node_id: sample.node_id,
        context: MessageContext {
            source: try_clone_string(&sample.context.source)?,
            scope: try_clone_string(&sample.context.scope)?,
            session: sample.context.session,
            direction: sample.context.direction,
        },
        session_order: sample.session_order,
        direction_node_id: sample.direction_node_id,
        episode_node_id: sample.episode_node_id,
        stream_offset: sample.stream_offset,
    })
}

fn record_omitted_session(
    cohort: &mut SampleCohort,
    session_id: u64,
    new_samples: &[StoredSample],
    existing_session_samples: usize,
) -> Result<(), RecoveryExecutionError> {
    cohort
        .incomplete_sessions
        .try_reserve(1)
        .map_err(|source| operational("relational session omission allocation failed", source))?;
    let first_omission = cohort.incomplete_sessions.insert(session_id);
    let mut prior_session_ids = reserve_exact(
        existing_session_samples,
        "relational omitted sample index allocation failed",
    )?;
    prior_session_ids.extend(
        cohort
            .samples
            .iter()
            .filter(|sample| sample.context.session == session_id)
            .map(|sample| sample.node_id),
    );
    cohort
        .omitted_sample_ids
        .try_reserve(prior_session_ids.len().saturating_add(new_samples.len()))
        .map_err(|source| {
            operational("relational omitted sample index allocation failed", source)
        })?;
    cohort.omitted_sample_ids.extend(prior_session_ids);
    cohort
        .omitted_sample_ids
        .extend(new_samples.iter().map(|sample| sample.node_id));
    if first_omission {
        cohort.omitted_sessions = cohort
            .omitted_sessions
            .checked_add(1)
            .ok_or_else(|| invalid_policy("relational omitted-session count overflowed"))?;
        cohort.omitted_samples = cohort
            .omitted_samples
            .checked_add(existing_session_samples)
            .ok_or_else(|| invalid_policy("relational omitted-sample count overflowed"))?;
    }
    cohort.omitted_samples = cohort
        .omitted_samples
        .checked_add(new_samples.len())
        .ok_or_else(|| invalid_policy("relational omitted-sample count overflowed"))?;
    cohort.input_coverage_complete = false;
    Ok(())
}

fn reserve_exact<T>(len: usize, message: &'static str) -> Result<Vec<T>, RecoveryExecutionError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|source| operational(message, source))?;
    Ok(values)
}

fn check_cancelled(job: Option<&l2_workbench::job::Job>) -> Result<(), RecoveryExecutionError> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    Ok(())
}

fn reserve_executor_memory(
    memory: &l2_workbench::job::MemoryBudget,
    bytes: usize,
    message: &'static str,
) -> Result<l2_workbench::job::MemoryLease, RecoveryExecutionError> {
    let bytes = u64::try_from(bytes).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    memory
        .try_reserve(l2_workbench::job::MemoryClass::Executor, bytes)
        .map_err(|error| operational(message, error))
}

fn charge_verification(
    work: &mut l2_workbench::protocol::RelationalRestoreBudget,
    bytes: usize,
    message: &'static str,
) -> Result<(), RecoveryExecutionError> {
    if !work.try_charge_verification(bytes) {
        return Err(operational(
            message,
            l2_workbench::protocol::RelationalCursorError::<std::convert::Infallible>::RestoreWorkLimit,
        ));
    }
    Ok(())
}

fn checked_output_sha256<'a>(
    candidate: &'a l2_workbench::protocol::RelationalTransformCandidate,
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

fn invalid_policy(message: &'static str) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(message.to_owned())
}

fn operational(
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
fn regression_frame(session: u64, bytes: Vec<u8>) -> DecodedFrameOutput {
    DecodedFrameOutput {
        context: MessageContext {
            source: "source".to_owned(),
            scope: "scope".to_owned(),
            session,
            direction: l2_workbench::protocol::Direction::FirstToSecond,
        },
        input_node_id: session,
        seed_sample: session,
        session_order: session,
        transformed_output_sha256: l2_workbench::sha256(&bytes),
        direction_node_id: session,
        episode_node_id: session,
        stream_offset: 0,
        candidate_index: 0,
        parser_format: l2_workbench::artifact::ArtifactValidationFormat::Png,
        expected_session_orders: vec![session],
        payload_range: l2_workbench::protocol::ByteRange {
            start: 0,
            end: bytes.len(),
        },
        preserved_header_end: None,
        bytes,
    }
}

#[cfg(test)]
mod regression_tests {
    use super::scheduler_tests::{add_cohort_views, simple_cohort};
    use super::*;
    use crate::workbench::recovery_executor::{RecoveryPlan, normal_policy, test_support};
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn changed_active_membership_with_equal_count_is_rescheduled() -> TestResult {
        let mut case = l2_workbench::evidence::Case::new();
        let (key, samples) = simple_cohort(&mut case, 1)?;
        let node = case.add_bytes_node("frame", &[1, 3, 0xa5, 0x5a], Vec::new(), Value::Null)?;
        let mut replacement = samples.first().ok_or("missing sample")?.clone();
        replacement.node_id = node;
        replacement.context.session = 3;
        replacement.session_order = 3;
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
        add_cohort_views(&mut executor, key, &samples, &samples);
        assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
        assert!(!executor.flush_relational_cohorts(RelationalLane::Normal)?);
        // One session drops out and a new one arrives, keeping the active count at two
        let cohort = executor
            .relational_samples
            .cohorts
            .first_mut()
            .ok_or("missing cohort")?;
        cohort.incomplete_sessions.insert(1);
        cohort.samples.push(replacement);
        assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
        Ok(())
    }

    #[test]
    fn sorted_session_count_matches_distinct_sessions() {
        let sample = |session| StoredSample {
            node_id: session,
            context: MessageContext {
                source: String::new(),
                scope: String::new(),
                session,
                direction: l2_workbench::protocol::Direction::FirstToSecond,
            },
            session_order: session,
            direction_node_id: 0,
            episode_node_id: 0,
            stream_offset: 0,
        };
        assert_eq!(count_sorted_sessions(&[]), 0);
        assert_eq!(
            count_sorted_sessions(&[sample(1), sample(1), sample(2), sample(4)]),
            3
        );
        assert_eq!(active_node_id_digest(&[]), None);
        assert_ne!(
            active_node_id_digest(&[1, 2]),
            active_node_id_digest(&[2, 3])
        );
    }
}
