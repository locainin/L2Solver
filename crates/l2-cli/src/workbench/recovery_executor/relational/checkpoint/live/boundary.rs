use crate::{
    io_writers::BoundedCounter,
    workbench::recovery_executor::{
        Executor, RecoveryError, RecoveryExecutionError,
        checkpoint::{self as executor_checkpoint, CheckpointUnavailable},
        execution_state::SchedulerCursor,
        relational::{
            GateAssessment, PreparedRelationalCohort, check_cancelled,
            checkpoint::{ActiveSearch, Boundary},
            operational,
            record_gate::GateStatus,
            reserve_exact, reserve_executor_memory,
            search::CandidateGate,
        },
        resume::RecoveryResume,
    },
};
use l2_workbench::{
    job::{Job, MemoryBudget, MemoryLease},
    protocol::{
        RelationalCursorError, RelationalRestoreBudget, RelationalSearchCursor,
        RelationalSearchSession, RelationalTransformPlan,
    },
};
use serde_json::Value;

pub(super) fn admit_prepared(
    cohort: &mut PreparedRelationalCohort,
    memory: &MemoryBudget,
) -> Result<(), RecoveryExecutionError> {
    let limit = usize::try_from(
        memory
            .snapshot()
            .map_err(|error| operational("relational memory snapshot failed", error))?
            .limit_bytes,
    )
    .map_err(|_| RecoveryError::InvalidCheckpoint)?;
    // Count serialized JSON bytes without allocating a throwaway Vec<u8> buffer
    let mut counter = BoundedCounter::new(limit, "relational cohort");
    serde_json::to_writer(&mut counter, &*cohort).map_err(|error| {
        if counter.exceeded() {
            executor_checkpoint::unavailable(CheckpointUnavailable::SizeLimit)
        } else {
            operational("relational cohort encoding failed", error)
        }
    })?;
    let retained_bytes = counter
        .written()
        .checked_mul(2)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let lease =
        reserve_executor_memory(memory, retained_bytes, "relational cohort admission failed")?;
    cohort.retained_memory = Some(lease);
    cohort.producer_memory = None;
    for (_, evidence) in &mut cohort.structural_evidence {
        evidence.release_capture_admission();
    }
    Ok(())
}

pub(super) fn json_value_retained_bytes(value: &Value) -> Option<u64> {
    let value_bytes = u64::try_from(4 * size_of::<Value>() + 2 * size_of::<usize>()).ok()?;
    let mut total = 0_u64;
    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        total = total.checked_add(value_bytes)?;
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                let bytes = u64::try_from(text.len()).ok()?.checked_mul(2)?;
                total = total.checked_add(bytes)?;
            }
            Value::Array(items) => stack.extend(items),
            Value::Object(entries) => {
                for (key, entry_value) in entries {
                    let key_bytes = u64::try_from(key.len()).ok()?.checked_mul(2)?;
                    total = total.checked_add(value_bytes)?.checked_add(key_bytes)?;
                    stack.push(entry_value);
                }
            }
        }
    }
    Some(total)
}

fn prepared_cohorts_have_complete_structural_evidence(
    prepared: &[PreparedRelationalCohort],
) -> bool {
    prepared.iter().all(|cohort| {
        let Ok(value) = serde_json::from_slice::<Value>(&cohort.report_bytes) else {
            return false;
        };
        let Some(checks) = value
            .get("application_evidence_checks")
            .and_then(Value::as_array)
        else {
            return true;
        };
        checks.iter().all(|check| {
            let structural = check.get("structurally_supported") == Some(&Value::Bool(true))
                || check.get("status").and_then(Value::as_str) == Some("structurally_supported");
            if !structural {
                return true;
            }
            check
                .get("candidate_index")
                .and_then(Value::as_u64)
                .and_then(|id| usize::try_from(id).ok())
                .is_some_and(|index| {
                    cohort
                        .structural_evidence
                        .binary_search_by_key(&index, |(candidate, _)| *candidate)
                        .is_ok()
                })
        })
    })
}

pub(super) fn save_applied(
    executor: &Executor<'_>,
    cursor: &mut SchedulerCursor,
    resume: &mut RecoveryResume<'_>,
) -> Result<(), RecoveryExecutionError> {
    let progress = cursor
        .active_relational
        .as_ref()
        .ok_or(RecoveryError::InvariantFailure)?;
    // Keep the previous generation when the optional late boundary cannot provide
    // all proofs. The next ordinary scheduler save can include the published Case
    if prepared_cohorts_have_complete_structural_evidence(&progress.prepared) {
        commit_boundary(executor, cursor, resume, Boundary::Applied {})?;
    }
    Ok(())
}

pub(super) fn save_boundary(
    executor: &Executor<'_>,
    cursor: &mut SchedulerCursor,
    resume: &mut RecoveryResume<'_>,
    memory: &MemoryBudget,
    session: &RelationalSearchSession<'_, '_>,
    search_cursor: &RelationalSearchCursor<GateAssessment>,
    gate: &CandidateGate<'_>,
) -> Result<(), RecoveryExecutionError> {
    if let Some(progress) = &cursor.active_relational
        && !prepared_cohorts_have_complete_structural_evidence(&progress.prepared)
    {
        resume.unrepresentable_or_error(
            executor,
            executor_checkpoint::unavailable(CheckpointUnavailable::SizeLimit),
        )?;
        return Ok(());
    }
    let limit = resume.executor_limit();
    let Some(cursor_buffer) = encode_cursor(executor, resume, memory, session, search_cursor)?
    else {
        return Ok(());
    };
    #[cfg(test)]
    let gate_limit = resume.inner_checkpoint_test_limit(
        crate::workbench::recovery_executor::resume::TestCheckpointPart::Gate,
    );
    #[cfg(not(test))]
    let gate_limit = limit;
    let Some(description) = checkpoint_or_fallback(
        gate.schema_plan_cache.checkpoint_description(
            executor
                .policy
                .record_schema_proposal_limits
                .discovery
                .record_limits,
            gate_limit,
        ),
        executor,
        resume,
    )?
    else {
        return Ok(());
    };
    let Some(gate_buffer) = checkpoint_or_fallback(
        executor_checkpoint::encode(&description, gate_limit, Some(memory)),
        executor,
        resume,
    )?
    else {
        return Ok(());
    };
    let history_buffer = if let Some(history) = session.history() {
        let Some(encoded) = checkpoint_or_fallback(
            executor_checkpoint::encode(history, limit, Some(memory)),
            executor,
            resume,
        )?
        else {
            return Ok(());
        };
        encoded
    } else {
        (Vec::new(), None)
    };
    let mut leases = reserve_exact(3, "relational checkpoint charge allocation failed")?;
    leases.push(cursor_buffer.1);
    leases.extend(gate_buffer.1);
    leases.extend(history_buffer.1);
    let search = ActiveSearch {
        cursor: cursor_buffer.0,
        gate: gate_buffer.0,
        history: history_buffer.0,
        candidates_examined: search_cursor.candidates_examined(),
        _memory: leases,
    };
    commit_boundary(executor, cursor, resume, Boundary::Search(search))
}

fn commit_boundary(
    executor: &Executor<'_>,
    cursor: &mut SchedulerCursor,
    resume: &mut RecoveryResume<'_>,
    boundary: Boundary,
) -> Result<(), RecoveryExecutionError> {
    cursor
        .active_relational
        .as_mut()
        .ok_or(RecoveryError::InvariantFailure)?
        .active = Some(boundary);
    let result = resume.save_incremental_or_fallback(executor, cursor);
    cursor
        .active_relational
        .as_mut()
        .ok_or(RecoveryError::InvariantFailure)?
        .active = None;
    result
}

fn encode_cursor(
    executor: &Executor<'_>,
    resume: &mut RecoveryResume<'_>,
    memory: &MemoryBudget,
    session: &RelationalSearchSession<'_, '_>,
    search_cursor: &RelationalSearchCursor<GateAssessment>,
) -> Result<Option<(Vec<u8>, MemoryLease)>, RecoveryExecutionError> {
    #[cfg(test)]
    let limit = resume.inner_checkpoint_test_limit(
        crate::workbench::recovery_executor::resume::TestCheckpointPart::Cursor,
    );
    #[cfg(not(test))]
    let limit = resume.executor_limit();
    let encoded = session.encode_checkpoint(search_cursor, limit, memory, |assessment, writer| {
        if assessment.status == GateStatus::StructurallySupported
            && assessment.structural_evidence.is_none()
        {
            // Structural evidence that could not fit in the capture budget cannot be checkpointed
            return Err(executor_checkpoint::unavailable(
                CheckpointUnavailable::SizeLimit,
            ));
        }
        validate_saved_assessment(None, assessment)
            .map_err(|_| RecoveryError::InvalidCheckpoint)?;
        serde_json::to_writer(writer, assessment)
            .map_err(|error| operational("relational assessment encoding failed", error))
    });
    match encoded {
        Ok(value) => Ok(Some(value)),
        Err(error @ RelationalCursorError::CheckpointTooLarge) => {
            resume.unrepresentable_or_error(
                executor,
                operational("relational cursor encoding failed", error),
            )?;
            Ok(None)
        }
        Err(RelationalCursorError::Assessment(error))
            if executor_checkpoint::unavailable_reason(&error)
                == Some(CheckpointUnavailable::SizeLimit) =>
        {
            resume.unrepresentable_or_error(executor, error)?;
            Ok(None)
        }
        Err(error) => Err(operational("relational cursor encoding failed", error)),
    }
}

fn checkpoint_or_fallback<T>(
    result: Result<T, RecoveryExecutionError>,
    executor: &Executor<'_>,
    resume: &mut RecoveryResume<'_>,
) -> Result<Option<T>, RecoveryExecutionError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if executor_checkpoint::unavailable_reason(&error)
                == Some(CheckpointUnavailable::SizeLimit) =>
        {
            resume.unrepresentable_or_error(executor, error)?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn restore_budget(
    plan: &RelationalTransformPlan,
    max_checkpoint: usize,
) -> Result<RelationalRestoreBudget, RecoveryExecutionError> {
    let verification = max_checkpoint
        .checked_mul(64)
        .and_then(|bytes| {
            plan.limits
                .max_work_bytes
                .checked_mul(4)
                .and_then(|work| bytes.checked_add(work))
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let schedule = plan
        .limits
        .max_locator_candidates
        .checked_mul(plan.limits.max_locator_candidates)
        .and_then(|pairs| pairs.checked_mul(4))
        .and_then(|pairs| {
            plan.limits
                .max_candidates
                .checked_mul(4)
                .and_then(|candidates| pairs.checked_add(candidates))
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    Ok(RelationalRestoreBudget::new(verification, schedule))
}

pub(super) fn cursor_error(
    error: RelationalCursorError<RecoveryExecutionError>,
    job: Option<&Job>,
) -> RecoveryExecutionError {
    if let Err(cancelled) = check_cancelled(job) {
        return cancelled;
    }
    match error {
        RelationalCursorError::Assessment(error) => error,
        other => operational("relational cursor restoration failed", other),
    }
}

pub(super) fn validate_saved_assessment(
    initial: Option<GateStatus>,
    assessment: &GateAssessment,
) -> Result<(), RelationalCursorError<RecoveryExecutionError>> {
    if initial.is_some_and(|status| status != assessment.status)
        || (assessment.status == GateStatus::ArtifactValidated)
            != assessment.accepted_schema.is_some()
        || (assessment.status == GateStatus::StructurallySupported)
            != assessment.structural_evidence.is_some()
    {
        return Err(RelationalCursorError::InvalidCheckpoint);
    }
    Ok(())
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use crate::workbench::recovery_executor::relational::{
        RelationalCohortKey, RelationalDiscoveryContext, RelationalLane,
    };
    use l2_workbench::protocol::Direction;

    fn cohort(check: &Value) -> PreparedRelationalCohort {
        PreparedRelationalCohort {
            context: RelationalDiscoveryContext {
                lane: RelationalLane::Normal,
                key: RelationalCohortKey {
                    source_id: "source".into(),
                    scope_json: "scope".into(),
                    endpoints_json: "{}".into(),
                    direction: Direction::FirstToSecond,
                    framing_rule_json: "framed".into(),
                    schema_json: "{}".into(),
                },
                sample_node_ids: Vec::new(),
                samples: Vec::new(),
                sessions_available: 2,
                omitted_sessions: 0,
                omitted_samples: 0,
                source_eligibility_omissions: 0,
                input_coverage_complete: true,
            },
            report_bytes: serde_json::to_vec(
                &serde_json::json!({"application_evidence_checks":[check]}),
            )
            .unwrap_or_default(),
            outputs: Vec::new(),
            decoded_frames: Vec::new(),
            accepted_schemas: Vec::new(),
            structural_evidence: Vec::new(),
            producer_rules: Vec::new(),
            producer_memory: None,
            published_rules: Vec::new(),
            history_used: false,
            application_coverage: None,
            report_details_complete: true,
            search_exhaustive_within_plan: false,
            candidate_limit_remaining: 0,
            locator_candidate_limit_remaining: 0,
            work_bytes_remaining: 0,
            reason: None,
            retained_memory: None,
        }
    }

    #[test]
    fn structural_claim_without_captured_evidence_is_not_checkpointable() {
        let structural = serde_json::json!({
            "candidate_index":0,"status":"structurally_supported","structurally_supported":true,
        });
        let pending = serde_json::json!({
            "candidate_index":0,"status":"pending","structurally_supported":false,
        });
        // Saving this cohort would produce a checkpoint that restore must reject
        assert!(!prepared_cohorts_have_complete_structural_evidence(&[
            cohort(&structural)
        ]));
        assert!(prepared_cohorts_have_complete_structural_evidence(&[
            cohort(&pending)
        ]));
    }

    #[test]
    fn assessment_value_charge_covers_strings_and_nesting() {
        let small = json_value_retained_bytes(&serde_json::json!({"a":1}));
        let large = json_value_retained_bytes(&serde_json::json!({"a":[{"b":"x".repeat(64)}]}));
        assert!(small.zip(large).is_some_and(|(small, large)| small < large));
    }
}
