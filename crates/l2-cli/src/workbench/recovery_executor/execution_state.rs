//! Keep scheduler phase and source position at operation boundaries

use super::{
    Executor, RecoveryCandidateId, RecoveryError, RecoveryExecutionError, RecoveryTask, evidence,
    record_candidate_progress, relational::RelationalLane,
};
use std::sync::Arc;

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SchedulerCursor {
    pub(super) phase: SchedulerPhase,
    record_discovery_barrier_reached: bool,
    evidence_stop: Option<evidence::CaseEvidenceStop>,
    evidence_stop_reported: bool,
    // A large assembly keeps the frontier head until all selected frames have
    // a strict parse or rejection in the same checkpoint as this position
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_records: Option<Box<crate::workbench::records::service::RecordCursor>>,
    // A saved inner search has already charged its outer candidate once
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) begun_relational: Option<RecoveryCandidateId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_relational: Option<super::relational::checkpoint::RelationalProgress>,
    // The charge follows restored cursor data without entering its checkpoint
    #[serde(skip)]
    pub(super) checkpoint_memory: Option<Arc<l2_workbench::job::MemoryLease>>,
    // The native Case remains authoritative until all inner state has been validated
    #[serde(skip)]
    pub(super) restoration_pending: bool,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) enum SchedulerPhase {
    #[default]
    Start,
    Seeding {
        total: usize,
        previous: Option<u64>,
        next: usize,
    },
    Running,
    Finished,
}

impl SchedulerCursor {
    pub(super) fn validate(
        &mut self,
        executor: &Executor<'_>,
    ) -> Result<(), RecoveryExecutionError> {
        if self.evidence_stop_reported && self.evidence_stop.is_none() {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        if let Some(active) = &mut self.active_records {
            if !matches!(self.phase, SchedulerPhase::Running)
                || self.begun_relational.is_some()
                || self.evidence_stop.is_some()
                || executor.coordinator.peek_next_id() != Some(active.candidate)
            {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
            executor.validate_record_cursor(active)?;
        }
        if let Some(id) = self.begun_relational {
            let queued_relational = executor.coordinator.peek_next_id() == Some(id)
                && executor.coordinator.candidate(id).is_some_and(|candidate| {
                    matches!(
                        candidate.task(),
                        RecoveryTask::RelationalTransformDiscovery
                            | RecoveryTask::RelationalTransformDiscoveryIncremental
                    )
                });
            if !matches!(&self.phase, SchedulerPhase::Running)
                || self.evidence_stop.is_some()
                || !queued_relational
            {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
        }
        if let Some(progress) = &self.active_relational {
            if self.begun_relational != Some(progress.candidate_id) {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
            progress.validate(executor)?;
        }
        match &self.phase {
            SchedulerPhase::Start => {
                if executor.coordinator.candidate_count() != 0
                    || executor.case_index.node_count != 0
                    || executor.case_index.edge_count != 0
                {
                    return Err(RecoveryError::InvalidCheckpoint.into());
                }
            }
            SchedulerPhase::Seeding {
                total,
                next,
                previous,
            } => {
                // Seeding cannot append evidence. A shorter prefix could hide eligible inputs
                if *total == 0
                    || executor.case_index.node_count != executor.case.nodes().len()
                    || executor.case_index.edge_count != executor.case.edge_count()
                {
                    return Err(RecoveryError::InvalidCheckpoint.into());
                }
                executor
                    .case_index
                    .validate_seed_position(*total, *next, *previous)?;
            }
            SchedulerPhase::Finished => {
                if !executor.frame_queue.is_empty()
                    || executor.coordinator.peek_next_id().is_some()
                    || (self.evidence_stop.is_none()
                        && (!executor.pending_record_assemblies.is_empty()
                            || !executor.pending_record_suffixes.is_empty()
                            || executor.deferred_record_discovery_plan.is_some()))
                {
                    return Err(RecoveryError::InvalidCheckpoint.into());
                }
            }
            SchedulerPhase::Running => {}
        }
        Ok(())
    }
}

fn advance_sources(
    executor: &mut Executor<'_>,
    phase: &mut SchedulerPhase,
) -> Result<(), RecoveryExecutionError> {
    executor.check_cancelled()?;
    if matches!(phase, SchedulerPhase::Start) {
        executor.enqueue_framing_discovery_if_enabled()?;
        let total = executor.initialize_case_index()?;
        *phase = if total == 0 {
            SchedulerPhase::Running
        } else {
            SchedulerPhase::Seeding {
                total,
                next: 0,
                previous: None,
            }
        };
        return Ok(());
    }
    let SchedulerPhase::Seeding {
        total,
        next,
        previous,
    } = phase
    else {
        return Err(RecoveryError::InvariantFailure.into());
    };
    executor
        .case_index
        .validate_seed_position(*total, *next, *previous)?;
    if *next == *total {
        executor.case_index.finish_seeding();
        *phase = SchedulerPhase::Running;
        return Ok(());
    }
    let node = executor.case_index.root_at(executor.case, *next)?;
    let id = node.id;
    let kind = node.kind.clone();
    executor.enqueue_root(id, &kind)?;
    // The next checkpoint includes the new candidates and their exact source boundary
    *previous = Some(id);
    *next += 1;
    Ok(())
}

#[cfg(test)]
pub(super) fn step(
    executor: &mut Executor<'_>,
    cursor: &mut SchedulerCursor,
) -> Result<bool, RecoveryExecutionError> {
    step_with_resume(executor, cursor, None)
}

pub(super) fn step_with_resume(
    executor: &mut Executor<'_>,
    cursor: &mut SchedulerCursor,
    resume: Option<&mut super::resume::RecoveryResume<'_>>,
) -> Result<bool, RecoveryExecutionError> {
    match &mut cursor.phase {
        SchedulerPhase::Start | SchedulerPhase::Seeding { .. } => {
            advance_sources(executor, &mut cursor.phase)?;
            return Ok(true);
        }
        SchedulerPhase::Running => {}
        SchedulerPhase::Finished => return Ok(false),
    }
    if frontier_step_cursor(executor, cursor, resume)? {
        return Ok(true);
    }
    // Deferred cohort work can mutate the Case even when the frontier is empty
    executor.check_cancelled()?;
    if cursor.evidence_stop.is_some() {
        executor.frame_queue.report_remaining(
            executor.case,
            executor.plan.discover_records,
            &mut executor.omissions,
        )?;
        executor.report_incremental_metadata_omission()?;
        executor.omit_unsearched_incremental_cohorts()?;
        cursor.phase = SchedulerPhase::Finished;
        return Ok(false);
    }
    // Each turn visits one page and lets resulting children drain before the next turn
    if executor.advance_frame_queue(&mut cursor.evidence_stop)? {
        cursor.evidence_stop_reported = cursor.evidence_stop.is_some();
        return Ok(true);
    }
    if executor.flush_transform_cohorts()? || executor.flush_derived_discovery()? {
        return Ok(true);
    }
    if !cursor.record_discovery_barrier_reached && executor.plan.discover_records {
        cursor.record_discovery_barrier_reached = true;
        executor.enqueue_record_discovery_if_enabled()?;
        if executor.coordinator.peek_next_id().is_some() {
            return Ok(true);
        }
    }
    if executor.flush_relational_cohorts(RelationalLane::Normal)?
        || executor.flush_pending_record_assemblies()?
        || executor.enqueue_deferred_record_discovery()?
    {
        return Ok(true);
    }
    // Deep work runs after normal recovery and its derived artifacts have drained
    executor.report_incremental_metadata_omission()?;
    if executor.flush_relational_cohorts(RelationalLane::Incremental)?
        || executor.enqueue_next_record_suffix()?
    {
        return Ok(true);
    }
    cursor.phase = SchedulerPhase::Finished;
    Ok(false)
}

#[cfg(test)]
pub(super) fn frontier_step(
    executor: &mut Executor<'_>,
    evidence_stop: &mut Option<evidence::CaseEvidenceStop>,
    evidence_stop_reported: &mut bool,
) -> Result<bool, RecoveryExecutionError> {
    let mut cursor = SchedulerCursor {
        phase: SchedulerPhase::Running,
        evidence_stop: *evidence_stop,
        evidence_stop_reported: *evidence_stop_reported,
        ..SchedulerCursor::default()
    };
    let mut result = frontier_step_cursor(executor, &mut cursor, None);
    while matches!(result, Ok(true)) && cursor.active_records.is_some() {
        result = frontier_step_cursor(executor, &mut cursor, None);
    }
    *evidence_stop = cursor.evidence_stop;
    *evidence_stop_reported = cursor.evidence_stop_reported;
    result
}

#[expect(
    clippy::too_many_lines,
    reason = "keep one candidate transaction and its progress together"
)]
fn frontier_step_cursor(
    executor: &mut Executor<'_>,
    cursor: &mut SchedulerCursor,
    mut resume: Option<&mut super::resume::RecoveryResume<'_>>,
) -> Result<bool, RecoveryExecutionError> {
    // Check before admitting deferred work or removing the next candidate
    executor.check_cancelled()?;
    if cursor.begun_relational.is_none()
        && cursor.active_records.is_none()
        && cursor.evidence_stop.is_none()
        && !executor.pending_record_assemblies.is_empty()
        && !executor.next_candidate_precedes_deferred_assembly()
    {
        executor.flush_pending_record_assemblies()?;
    }
    let Some(candidate_id) = executor.coordinator.peek_next_id() else {
        return Ok(false);
    };
    if cursor.evidence_stop.is_none() {
        let task = executor
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .task();
        cursor.evidence_stop = evidence::saturated_case_evidence(executor.case, task);
    }
    // Keep the candidate queued when cancellation arrives during progress setup
    let mut prepared = None;
    let mut indexed = None;
    if cursor.evidence_stop.is_none() {
        let candidate_task = executor
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .task();
        let relational = matches!(
            candidate_task,
            RecoveryTask::RelationalTransformDiscovery
                | RecoveryTask::RelationalTransformDiscoveryIncremental
        );
        let resumable = if relational && resume.is_some() {
            executor.relational_task_plan(candidate_id)?.1.parser_scope
                == l2_workbench::protocol::RelationalParserScope::AcrossSessions
        } else {
            false
        };
        if cursor.active_records.is_some() {
            if !matches!(candidate_task, RecoveryTask::AssembleRecords(_)) {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
        } else if cursor.begun_relational.is_none() {
            if let Some(progress) = &executor.job {
                progress.begin_candidate(candidate_task)?;
            }
            if resumable {
                // Bind the graph and queued candidate before committing a search cursor
                cursor.begun_relational = Some(candidate_id);
                if let Some(active) = resume.as_deref_mut() {
                    active.begin_relational(executor, cursor)?;
                }
            }
        } else if !resumable || cursor.begun_relational != Some(candidate_id) {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        if matches!(candidate_task, RecoveryTask::AssembleRecords(_)) {
            use super::records::PageStep;
            match executor.advance_records(candidate_id, &mut cursor.active_records)? {
                PageStep::Ordinary => {}
                PageStep::More => return Ok(true),
                PageStep::Ready(result) => indexed = Some(result),
            }
        }
        if resumable {
            let active = resume.ok_or(RecoveryError::InvariantFailure)?;
            prepared = Some(super::relational::checkpoint::prepare(
                executor,
                candidate_id,
                cursor,
                active,
            )?);
        }
    } else {
        executor.check_cancelled()?;
    }
    if executor.coordinator.pop_next()? != Some(candidate_id) {
        return Err(RecoveryError::InvariantFailure.into());
    }
    if let Some(stop) = cursor.evidence_stop {
        executor.stop_candidate_for_case_evidence(
            candidate_id,
            stop,
            !cursor.evidence_stop_reported,
        )?;
        cursor.evidence_stop_reported = true;
        record_candidate_progress(executor, candidate_id, executor.omissions.len())?;
        return Ok(true);
    }
    let omission_start = executor.omissions.len();
    let result = if let Some(input) = indexed {
        executor.commit_indexed_records(candidate_id, input)
    } else if let Some((cohorts, remaining)) = prepared {
        cursor.begun_relational = None;
        cursor.active_relational = None;
        executor.publish_prepared_relational(candidate_id, &cohorts, remaining)
    } else {
        executor.execute_candidate(candidate_id)
    };
    if let Err(error) = result {
        cursor.evidence_stop = Some(executor.stop_after_case_evidence_error(candidate_id, error)?);
        cursor.evidence_stop_reported = true;
        record_candidate_progress(executor, candidate_id, executor.omissions.len())?;
        return Ok(true);
    }
    record_candidate_progress(executor, candidate_id, omission_start)?;
    if let Some(stop) = evidence::recent_case_evidence_stop(
        executor
            .omissions
            .get(omission_start..)
            .ok_or(RecoveryError::InvariantFailure)?,
    ) {
        cursor.evidence_stop = Some(stop);
        cursor.evidence_stop_reported = true;
    }
    Ok(true)
}
