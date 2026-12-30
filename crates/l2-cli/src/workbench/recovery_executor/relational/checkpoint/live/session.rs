use super::boundary::{
    admit_prepared, cursor_error, json_value_retained_bytes, restore_budget, save_boundary,
    validate_saved_assessment,
};
use crate::{
    io_writers::BoundedCounter,
    workbench::recovery_executor::{
        Executor, RecoveryCandidateId, RecoveryError, RecoveryExecutionError,
        checkpoint::{self as executor_checkpoint, CheckpointUnavailable},
        execution_state::SchedulerCursor,
        relational::{
            GateAssessment, PreparedRelationalCohort, RelationalDiscoveryContext,
            checkpoint::{ActiveSearch, Boundary, RelationalProgress, prepared},
            history::RelationalReplayHistories,
            operational,
            record_gate::{
                SchemaCacheRestoreContext, SchemaPlanCache, verify_assessment,
                verify_structural_assessment,
            },
            reserve_executor_memory,
            search::{self, CandidateGate, CohortPreparation, FinishEvaluationContext},
        },
        resume::RecoveryResume,
    },
};
use l2_workbench::{
    job::{MemoryBudget, MemoryClass, admit_json},
    protocol::{
        RelationalCursorError, RelationalReplayHistory, RelationalRestoreBudget,
        RelationalSearchSession, RelationalSearchStep, RelationalTransformEvaluationContext,
        RelationalTransformEvaluationOptions,
    },
};

// Bound the amount of search between opportunities to save a completed candidate
const SEARCH_SLICE: usize = 32;

#[expect(
    clippy::too_many_lines,
    reason = "keep cohort preparation and history return together"
)]
pub(in crate::workbench::recovery_executor) fn prepare(
    executor: &mut Executor<'_>,
    candidate_id: RecoveryCandidateId,
    cursor: &mut SchedulerCursor,
    resume: &mut RecoveryResume<'_>,
) -> Result<(Vec<PreparedRelationalCohort>, usize), RecoveryExecutionError> {
    if cursor.active_relational.is_none() {
        cursor.active_relational = Some(RelationalProgress {
            candidate_id,
            next_context: 0,
            work_remaining: executor.coordinator.remaining_work_bytes(),
            prepared: Vec::new(),
            active: None,
        });
    }
    let (_, base_plan) = executor.relational_task_plan(candidate_id)?;
    let memory = resume.session_memory();
    let mut restore_work = restore_budget(&base_plan, resume.executor_limit())?;
    if cursor.restoration_pending {
        // Completed cohorts and the active cursor share one finite verification allowance
        let progress = cursor
            .active_relational
            .as_ref()
            .ok_or(RecoveryError::InvalidCheckpoint)?;
        prepared::validate_prepared(
            executor,
            progress,
            &memory,
            &mut restore_work,
            resume.executor_limit(),
            resume.executor_limit(),
        )?;
        // A completed application has no open search, borrowed history or gate to rebuild
        if matches!(progress.active, Some(Boundary::Applied {})) {
            cursor.restoration_pending = false;
        }
    }
    loop {
        executor.check_cancelled()?;
        let progress = cursor
            .active_relational
            .as_mut()
            .ok_or(RecoveryError::InvariantFailure)?;
        let contexts = executor
            .relational_discoveries
            .get(&candidate_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        if progress.next_context == contexts.len() {
            let progress = cursor
                .active_relational
                .take()
                .ok_or(RecoveryError::InvariantFailure)?;
            return Ok((progress.prepared, progress.work_remaining));
        }
        let context = contexts
            .get(progress.next_context)
            .ok_or(RecoveryError::InvalidCheckpoint)?
            .clone();
        let saved = match progress.active.take() {
            Some(Boundary::Search(saved)) => Some(saved),
            Some(Boundary::Applied {}) | None => None,
        };
        let remaining = progress.work_remaining;
        let preparation =
            search::prepare_cohort_inputs(executor.case, &context, &base_plan, remaining)?;
        let mut history = if preparation.preflight.is_none() {
            let limits = executor.policy.relational_transform_plan.limits;
            let records_history = search::records_history(executor);
            take_history(
                &mut executor.relational_samples.histories,
                limits.max_cohorts,
                limits.max_total_bytes,
                records_history,
                &context,
                saved.as_ref(),
                &memory,
            )?
        } else {
            None
        };
        // The borrowed history always returns to its slot, even on cancellation or failure
        let result = prepare_one(
            executor,
            &context,
            remaining,
            preparation,
            history.as_mut(),
            saved,
            cursor,
            resume,
            &memory,
            &mut restore_work,
        );
        if let Some(history) = history {
            executor
                .relational_samples
                .histories
                .return_context(&context, history)?;
        }
        let (cohort, remaining) = result?;
        let progress = cursor
            .active_relational
            .as_mut()
            .ok_or(RecoveryError::InvariantFailure)?;
        progress
            .prepared
            .try_reserve(1)
            .map_err(|error| operational("relational report allocation failed", error))?;
        progress.prepared.push(cohort);
        progress.next_context += 1;
        progress.work_remaining = remaining;
        // Save the completed rule outcomes and returned history together. This also
        // covers cohorts with no intermediate search pause and the final publication gap
        if cursor.begun_relational.is_some() && resume.due() {
            super::boundary::save_applied(executor, cursor, resume)?;
        }
    }
}

pub(super) fn take_history(
    histories: &mut RelationalReplayHistories,
    maximum_slots: usize,
    maximum_bytes: usize,
    records_history: bool,
    context: &RelationalDiscoveryContext,
    saved: Option<&ActiveSearch>,
    memory: &MemoryBudget,
) -> Result<Option<RelationalReplayHistory>, RecoveryExecutionError> {
    let saved = match saved {
        Some(saved) if saved.history.is_empty() => return Ok(None),
        saved => saved,
    };
    let uses_history = saved.is_some() || records_history;
    if !uses_history {
        return Ok(None);
    }
    if saved.is_some() && !histories.has_context(context) {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    if saved.is_none() && !histories.can_record_context(context, maximum_slots, maximum_bytes) {
        return Ok(None);
    }
    if !histories
        .admit_capacity(memory, maximum_bytes)
        .map_err(|error| operational("relational history capacity admission failed", error))?
    {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    if let Some(saved) = saved {
        let history = decode_history(&saved.history, maximum_bytes, memory)?;
        let history = histories.take_restored_context(context, maximum_bytes, history)?;
        return Ok(Some(history));
    }
    Ok(histories.take_for_context(context, maximum_slots, maximum_bytes))
}

pub(super) fn decode_history(
    bytes: &[u8],
    maximum: usize,
    memory: &MemoryBudget,
) -> Result<RelationalReplayHistory, RecoveryExecutionError> {
    #[derive(serde::Deserialize)]
    struct Ceiling {
        max_bytes: usize,
    }
    let admission = admit_json(bytes, memory, MemoryClass::Executor)
        .map_err(|error| operational("relational history admission failed", error))?;
    let ceiling: Ceiling =
        serde_json::from_slice(bytes).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    if ceiling.max_bytes > maximum {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    let history: RelationalReplayHistory =
        serde_json::from_slice(bytes).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    // The collection lease already covers the decoded history and its future growth
    drop(admission);
    Ok(history)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "keep one cohort's frozen search state together"
)]
fn prepare_one(
    executor: &Executor<'_>,
    context: &RelationalDiscoveryContext,
    mut remaining: usize,
    mut preparation: CohortPreparation<'_>,
    history: Option<&mut RelationalReplayHistory>,
    saved: Option<ActiveSearch>,
    cursor: &mut SchedulerCursor,
    resume: &mut RecoveryResume<'_>,
    memory: &MemoryBudget,
    restore_work: &mut RelationalRestoreBudget,
) -> Result<(PreparedRelationalCohort, usize), RecoveryExecutionError> {
    if let Some(result) = preparation.preflight.take() {
        if saved.is_some() {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let mut cohort = search::finish_cohort(context.clone(), result, &mut remaining)?;
        admit_prepared(&mut cohort, memory)?;
        return Ok((cohort, remaining));
    }
    let samples = preparation.samples;
    let plan = preparation.plan;
    let cohort_budget = preparation.work_budget;
    let sample_bytes = preparation.sample_bytes;
    let preparation_bytes = RelationalSearchSession::preparation_memory_bytes(&samples, &plan)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let _preparation = memory
        .try_reserve(MemoryClass::Executor, preparation_bytes)
        .map_err(|error| operational("relational preparation admission failed", error))?;
    let _retained = reserve_executor_memory(
        memory,
        plan.limits.max_total_bytes,
        "relational search admission failed",
    )?;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        job,
        RelationalTransformEvaluationOptions {
            max_retained_output_bytes: plan.limits.max_total_bytes,
        },
        history,
    )?;
    let mut gate = CandidateGate::for_cohort(executor, context, &samples, job)?
        .with_structural_admission(memory, resume.executor_limit());
    let mut assessment_memory = Vec::new();
    let mut restored_memory = None;
    let mut search_cursor = if let Some(saved) = saved {
        let restored = session
            .restore_checkpoint(
                &saved.cursor,
                resume.executor_limit(),
                memory,
                restore_work,
                |evaluation_context, candidate, _outputs, value, work| {
                    // Measure and admit the parsed Value directly without serializing a temporary Vec
                    let mut counter =
                        BoundedCounter::new(resume.executor_limit(), "relational assessment");
                    serde_json::to_writer(&mut counter, &value).map_err(|error| {
                        RelationalCursorError::Assessment(if counter.exceeded() {
                            executor_checkpoint::unavailable(CheckpointUnavailable::SizeLimit)
                        } else {
                            operational("relational assessment encoding failed", error)
                        })
                    })?;
                    let retained_bytes = json_value_retained_bytes(&value)
                        .ok_or(RelationalCursorError::InvalidCheckpoint)?;
                    let retained_lease = memory
                        .try_reserve(MemoryClass::Executor, retained_bytes)
                        .map_err(|error| {
                            RelationalCursorError::Assessment(operational(
                                "relational assessment admission failed",
                                error,
                            ))
                        })?;
                    let assessment: GateAssessment = serde_json::from_value(value)
                        .map_err(|_| RelationalCursorError::InvalidCheckpoint)?;
                    validate_saved_assessment(search::initial_gate_status(candidate), &assessment)?;
                    if assessment.accepted_schema.is_some()
                        || assessment.structural_evidence.is_some()
                    {
                        let report = search::empty_gate_report(evaluation_context);
                        let mut validation = SchemaCacheRestoreContext::for_cohort(
                            executor,
                            context,
                            &samples,
                            &report,
                            plan.limits,
                            resume.executor_limit(),
                            resume.executor_limit(),
                            memory,
                            work,
                            job,
                        );
                        if let Some(accepted) = &assessment.accepted_schema {
                            verify_assessment(&candidate.rule, accepted, &mut validation)
                                .map_err(RelationalCursorError::Assessment)?;
                        }
                        if let Some(evidence) = &assessment.structural_evidence {
                            verify_structural_assessment(
                                &candidate.rule,
                                evidence,
                                &mut validation,
                            )
                            .map_err(RelationalCursorError::Assessment)?;
                        }
                    }
                    assessment_memory.push(retained_lease);
                    Ok(assessment)
                },
            )
            .map_err(|error| cursor_error(error, job))?;
        if restored.0.candidates_examined() != saved.candidates_examined {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let (discovery, heldout) = restored.0.session_partition();
        let report = search::empty_gate_report(&RelationalTransformEvaluationContext {
            discovery_sessions: discovery,
            heldout_sessions: heldout,
            work_bytes_remaining: 0,
        });
        gate.schema_plan_cache = SchemaPlanCache::restore_checkpoint(
            &saved.gate,
            SchemaCacheRestoreContext::for_cohort(
                executor,
                context,
                &samples,
                &report,
                plan.limits,
                resume.executor_limit(),
                resume.executor_limit(),
                memory,
                restore_work,
                job,
            ),
        )?;
        #[cfg(test)]
        resume.check_relational_allocation_test_failure()?;
        cursor.restoration_pending = false;
        #[cfg(test)]
        resume.relational_restored(restored.0.candidates_examined(), job)?;
        restored_memory = Some(restored.1);
        Some(restored.0)
    } else {
        None
    };
    loop {
        let step = session
            .step(
                search_cursor.take(),
                SEARCH_SLICE,
                |evaluation_context, candidate, discovery, heldout| {
                    gate.evaluate(evaluation_context, candidate, discovery, heldout)
                },
            )
            .map_err(search::evaluation_error)?;
        match step {
            RelationalSearchStep::Complete(evaluation) => {
                let result = search::finish_evaluation(
                    FinishEvaluationContext {
                        context,
                        samples: &samples,
                        search_plan: &plan,
                        cohort_work_budget: cohort_budget,
                        sample_bytes,
                        artifact_validation_policy: executor.policy.artifact_validation_policy,
                        job,
                        gate: &gate,
                        history_complete: session
                            .history()
                            .map(RelationalReplayHistory::is_complete),
                    },
                    evaluation,
                )?;
                let mut cohort = search::finish_cohort(context.clone(), result, &mut remaining)?;
                admit_prepared(&mut cohort, memory)?;
                drop(restored_memory);
                drop(assessment_memory);
                return Ok((cohort, remaining));
            }
            RelationalSearchStep::Paused(next) => {
                #[cfg(test)]
                let cached_plans = gate.schema_plan_cache.checkpoint_plan_count();
                #[cfg(test)]
                let forced = resume.wants_populated_checkpoint()
                    && next.candidates_examined() > 0
                    && cached_plans > 0;
                #[cfg(not(test))]
                let forced = false;
                if resume.due() || forced {
                    save_boundary(executor, cursor, resume, memory, &session, &next, &gate)?;
                    #[cfg(test)]
                    if forced {
                        resume.after_populated_checkpoint(
                            next.candidates_examined(),
                            cached_plans,
                            job,
                            session.history(),
                        )?;
                    }
                }
                search_cursor = Some(next);
            }
        }
    }
}
