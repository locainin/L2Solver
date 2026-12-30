use super::super::super::discovery::OrderedUnique;
use super::super::super::{RecoveryCandidateId, RecoveryExecutionError, RecoveryStage};
use super::super::input::{RecordCohortKey, RecordDiscoveryInputOmissions, RecordFrameInput};
use super::enqueue::frame_node_ids;
use super::family;
use l2_workbench::{
    evidence::Case,
    job::MemoryLease,
    protocol::RecordSchemaMultiStrategyAnalysisReport,
    recovery::{RecoveryCandidate, RecoveryError},
};
use std::sync::Arc;

pub(super) const REPORT_KIND: &str = "recovery_record_discovery_report";
pub(super) const REPORT_VERSION: u16 = 3;
pub(super) const STATUS_NO_CANDIDATES: &str = "no_candidates";
pub(super) const STATUS_HYPOTHESES_FOUND: &str = "hypotheses_found";

#[derive(Clone)]
pub(in crate::workbench::recovery_executor) struct RecordDiscoveryContext {
    pub(super) key: RecordCohortKey,
    pub(super) inputs: Vec<RecordFrameInput>,
    pub(super) application_inputs: Arc<[RecordFrameInput]>,
    pub(super) sampling: LearningSample,
    pub(super) omitted_frames: usize,
    pub(super) eligibility_omissions: RecordDiscoveryInputOmissions,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct PendingRecordSuffix {
    pub(in crate::workbench::recovery_executor) candidate_id: RecoveryCandidateId,
    pub(in crate::workbench::recovery_executor) context_index: usize,
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) enum LearningSample {
    SessionPrefix,
    SessionSuffix,
}

impl LearningSample {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::SessionPrefix => "session_prefix",
            Self::SessionSuffix => "session_suffix",
        }
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordSchemaReportLinks {
    reports: OrderedUnique<u64>,
    linked_receipt: Option<u64>,
    linked_count: usize,
}

impl RecordSchemaReportLinks {
    pub(in crate::workbench::recovery_executor) fn contains(&self, report_node_id: u64) -> bool {
        self.reports.contains(&report_node_id)
    }

    pub(in crate::workbench::recovery_executor) fn try_insert(
        &mut self,
        report_node_id: u64,
    ) -> Result<bool, std::collections::TryReserveError> {
        self.reports.try_insert(report_node_id)
    }

    pub(in crate::workbench::recovery_executor) fn pending_for(
        &self,
        receipt_node_id: u64,
    ) -> &[u64] {
        let linked_count = if self.linked_receipt == Some(receipt_node_id) {
            self.linked_count
        } else {
            0
        };
        self.reports
            .as_slice()
            .get(linked_count..)
            .unwrap_or_default()
    }

    pub(in crate::workbench::recovery_executor) fn as_slice(&self) -> &[u64] {
        self.reports.as_slice()
    }

    pub(in crate::workbench::recovery_executor) fn mark_linked(&mut self, receipt_node_id: u64) {
        self.linked_receipt = Some(receipt_node_id);
        self.linked_count = self.reports.as_slice().len();
    }
}

impl RecordDiscoveryContext {
    pub(in crate::workbench::recovery_executor::record_discovery) fn matches(
        &self,
        key: &RecordCohortKey,
        inputs: &[RecordFrameInput],
        application_inputs: &[RecordFrameInput],
        omitted_frames: usize,
    ) -> bool {
        self.key == *key
            && self.omitted_frames == omitted_frames
            && self.inputs.len() == inputs.len()
            && self
                .inputs
                .iter()
                .zip(inputs)
                .all(|(stored, incoming)| stored.node_id == incoming.node_id)
            && self.application_inputs.len() == application_inputs.len()
            && self
                .application_inputs
                .iter()
                .zip(application_inputs)
                .all(|(stored, incoming)| stored.node_id == incoming.node_id)
    }
}

#[derive(Clone, Default)]
pub(super) struct SessionPartition {
    pub(super) basis: &'static str,
    pub(super) training_count: usize,
    pub(super) paged_training: Option<super::training::PagedTraining>,
    pub(super) training_session_nodes: Vec<u64>,
    pub(super) held_out_session_nodes: Vec<u64>,
}

impl SessionPartition {
    pub(super) fn borrowed_count(&self) -> usize {
        usize::from(self.paged_training.is_some())
    }
}

pub(super) struct RecordAnalysis {
    pub(super) indexed: super::indexed::IndexedApplication,
    pub(super) result: &'static str,
    pub(super) search_exhaustive_within_plan: bool,
    pub(super) report_details_complete: bool,
    pub(super) no_candidate_reason: Option<&'static str>,
    pub(super) strategy_omission: Option<&'static str>,
    pub(super) strategy_not_run_reason: Option<&'static str>,
    pub(super) partition: SessionPartition,
    pub(super) strategies: Option<RecordSchemaMultiStrategyAnalysisReport>,
    pub(super) family_selection: Option<family::FamilySelection>,
    pub(super) family_search: Option<family::FamilySearchSummary>,
    // Temporary family allocations drop after every report field they cover
    pub(super) family_memory: Option<MemoryLease>,
}

pub(super) struct RecordReportOutput {
    pub(super) context: RecordDiscoveryContext,
    pub(super) bytes: Vec<u8>,
    pub(super) analysis: RecordAnalysis,
    pub(super) work_bound_bytes: usize,
}

pub(super) struct RecordDiscoveryWorkPlan {
    pub(super) contexts: Vec<(RecordDiscoveryContext, SessionPartition, usize)>,
    pub(super) origins: Vec<u64>,
    pub(super) requested_work: usize,
}

pub(super) fn operational(
    message: &'static str,
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    super::super::super::case_input::operational(RecoveryStage::RecordDiscovery, message, source)
}

pub(super) fn invalid_discovery_policy(message: impl std::fmt::Display) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(format!("record discovery could not run: {message}"))
}

pub(super) fn family_report_origins(
    report: &RecordReportOutput,
) -> Result<Option<Vec<u64>>, RecoveryExecutionError> {
    if report.analysis.family_selection.is_none() {
        return Ok(None);
    }
    frame_node_ids(
        &report.context.inputs,
        "family report origin allocation failed",
    )
    .map(Some)
}

pub(super) fn candidate_origins(
    candidate: &RecoveryCandidate,
    context: &RecordDiscoveryContext,
) -> Result<Vec<u64>, RecoveryExecutionError> {
    let mut origins = Vec::new();
    origins
        .try_reserve(candidate.inputs().len())
        .map_err(|source| operational("record discovery origin allocation failed", source))?;
    for input in candidate.inputs() {
        let [origin_node_id] = input.origin_node_ids() else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        origins.push(*origin_node_id);
    }
    if origins.len() != context.inputs.len()
        || origins
            .iter()
            .zip(&context.inputs)
            .any(|(origin, input)| *origin != input.node_id)
    {
        return Err(RecoveryError::InvariantFailure.into());
    }
    Ok(origins)
}

pub(super) fn partition_inputs(
    inputs: &[RecordFrameInput],
) -> Result<SessionPartition, RecoveryExecutionError> {
    let same_session = |left: &RecordFrameInput, right: &RecordFrameInput| {
        left.session_node_id == right.session_node_id
    };
    let group_count = inputs.chunk_by(same_session).count();
    let mut partition = SessionPartition::default();
    partition
        .training_session_nodes
        .try_reserve(group_count)
        .map_err(|source| operational("record discovery session allocation failed", source))?;
    partition
        .held_out_session_nodes
        .try_reserve(group_count)
        .map_err(|source| operational("record discovery session allocation failed", source))?;
    let training_group_end = if group_count < 2 {
        partition.basis = "single_session_training_only";
        group_count
    } else {
        partition.basis = "complete_sessions";
        group_count / 2
    };
    for (group_index, group) in inputs.chunk_by(same_session).enumerate() {
        let session_node_id = group
            .first()
            .ok_or(RecoveryError::InvariantFailure)?
            .session_node_id;
        if group_index < training_group_end {
            partition.training_session_nodes.push(session_node_id);
            partition.training_count = partition
                .training_count
                .checked_add(group.len())
                .ok_or_else(|| {
                    RecoveryExecutionError::InvalidPolicy(
                        "record discovery training count overflowed".to_owned(),
                    )
                })?;
        } else {
            partition.held_out_session_nodes.push(session_node_id);
        }
    }
    Ok(partition)
}

pub(super) fn message_refs<'a>(
    case: &'a Case,
    inputs: &[RecordFrameInput],
    borrowed: Option<&super::training::PagedTraining>,
) -> Result<Vec<&'a [u8]>, RecoveryExecutionError> {
    let mut messages = Vec::new();
    messages
        .try_reserve_exact(inputs.len() + usize::from(borrowed.is_some()))
        .map_err(|source| operational("record discovery message allocation failed", source))?;
    for input in inputs {
        let blob = case
            .blob(&input.blob_id)
            .filter(|blob| blob.id == input.blob_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        if blob.bytes.len() != input.byte_length {
            return Err(RecoveryError::InvariantFailure.into());
        }
        messages.push(blob.bytes.as_slice());
    }
    if let Some(sample) = borrowed {
        let [seed] = inputs else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        messages.push(sample.bytes(case, seed.node_id)?);
    }
    Ok(messages)
}
