use super::accounting::{
    charge, charge_context_comparisons, cursor_error, find_positive, membership_work,
    plan_clone_bytes, report_workspace_needed, validate_locator_limits, verify_published,
};
use super::candidate::{CandidateVerification, verify_candidate};
use super::report;
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError, RecoveryTask,
    relational::{
        PreparedRelationalCohort, charge_verification, check_cancelled,
        checkpoint::RelationalProgress, operational, record_gate::SchemaCacheRestoreContext,
        reserve_executor_memory, search,
    },
};
use l2_workbench::{
    job::{JsonMemoryAdmission, MemoryBudget, MemoryClass, admit_json},
    protocol::{
        RelationalParserScope, RelationalRecordSample, RelationalRestoreBudget,
        RelationalTransformEvaluationContext, RelationalTransformPlan,
        prepare_relational_session_partition, validate_relational_producer_parameters,
    },
    recovery::RecoveryError,
};
use serde_json::Value;
use std::io::{self, Write};

pub(in crate::workbench::recovery_executor::relational) fn validate_prepared(
    executor: &Executor<'_>,
    progress: &RelationalProgress,
    memory: &MemoryBudget,
    work: &mut RelationalRestoreBudget,
    maximum_checkpoint_bytes: usize,
    maximum_workspace_bytes: usize,
) -> Result<(), RecoveryExecutionError> {
    charge_context_comparisons(executor, progress, work)?;
    progress.validate(executor)?;
    let contexts = executor
        .relational_discoveries
        .get(&progress.candidate_id)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    if progress
        .prepared
        .iter()
        .zip(contexts)
        .any(|(cohort, expected)| cohort.context != *expected)
    {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    let candidate = executor
        .coordinator
        .candidate(progress.candidate_id)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let source_plan = match candidate.task() {
        RecoveryTask::RelationalTransformDiscovery => &executor.policy.relational_transform_plan,
        RecoveryTask::RelationalTransformDiscoveryIncremental => executor
            .policy
            .relational_incremental_plan
            .as_ref()
            .ok_or(RecoveryError::InvalidCheckpoint)?,
        _ => return Err(RecoveryError::InvalidCheckpoint.into()),
    };
    if source_plan.parser_scope != RelationalParserScope::AcrossSessions {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    if progress.prepared.is_empty() {
        return Ok(());
    }
    let plan_bytes = plan_clone_bytes(source_plan)?;
    charge(work, plan_bytes)?;
    let _base_plan_memory =
        reserve_executor_memory(memory, plan_bytes, "saved relational plan admission failed")?;
    let (_, base_plan) = executor.relational_task_plan(progress.candidate_id)?;
    let mut context = PreparedContext {
        executor,
        base_plan: &base_plan,
        memory,
        work,
        maximum_checkpoint_bytes,
        maximum_workspace_bytes,
    };
    let mut before = executor.coordinator.remaining_work_bytes();
    for cohort in &progress.prepared {
        validate_cohort(&mut context, cohort, before)?;
        before = cohort.work_bytes_remaining;
    }
    Ok(())
}

struct PreparedContext<'a, 'case> {
    executor: &'a Executor<'case>,
    base_plan: &'a RelationalTransformPlan,
    memory: &'a MemoryBudget,
    work: &'a mut RelationalRestoreBudget,
    maximum_checkpoint_bytes: usize,
    maximum_workspace_bytes: usize,
}

#[derive(Clone, Copy)]
struct CohortAccounting {
    before: usize,
    sample_bytes: usize,
    cohort_work_budget: usize,
}

fn validate_cohort(
    context: &mut PreparedContext<'_, '_>,
    cohort: &PreparedRelationalCohort,
    before: usize,
) -> Result<(), RecoveryExecutionError> {
    let executor = context.executor;
    let base_plan = context.base_plan;
    let memory = context.memory;
    let work = &mut *context.work;
    let maximum_checkpoint_bytes = context.maximum_checkpoint_bytes;
    let maximum_workspace_bytes = context.maximum_workspace_bytes;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    check_cancelled(job)?;
    let (_json_memory, value) = admit_report(cohort, memory, work, maximum_checkpoint_bytes)?;
    // The projection allowance also covers the cloned cohort plan and preflight report
    let report_workspace =
        report_workspace_needed(cohort, cohort.context.samples.len(), base_plan)?;
    if report_workspace > maximum_workspace_bytes {
        return Err(operational(
            "saved relational report workspace is too small",
            std::io::Error::other("report projection exceeds its configured limit"),
        ));
    }
    charge(work, report_workspace)?;
    let _report_workspace = reserve_executor_memory(
        memory,
        report_workspace,
        "saved relational report workspace admission failed",
    )?;
    let sample_memory = cohort
        .context
        .samples
        .iter()
        .try_fold(0_usize, |total, sample| {
            total
                .checked_add(4 * size_of::<RelationalRecordSample<'_>>())?
                .checked_add(sample.context.source.len().checked_mul(4)?)?
                .checked_add(sample.context.scope.len().checked_mul(4)?)
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    charge(work, sample_memory)?;
    let _sample_memory = reserve_executor_memory(
        memory,
        sample_memory,
        "saved relational sample admission failed",
    )?;
    let samples = search::samples_for_context(executor.case, &cohort.context)?;
    let (plan, cohort_work_budget, sample_bytes) =
        search::configure_cohort(&cohort.context, &samples, base_plan, before)?;
    if report::preflight(cohort, &plan, &value, sample_bytes, before)? {
        return Ok(());
    }
    let accounting = CohortAccounting {
        before,
        sample_bytes,
        cohort_work_budget,
    };
    validate_searched_cohort(context, cohort, &plan, &value, &samples, accounting)
}

fn admit_report(
    cohort: &PreparedRelationalCohort,
    memory: &MemoryBudget,
    work: &mut RelationalRestoreBudget,
    maximum_checkpoint_bytes: usize,
) -> Result<(JsonMemoryAdmission, Value), RecoveryExecutionError> {
    if cohort.report_bytes.len() > maximum_checkpoint_bytes {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    let report_work = cohort
        .report_bytes
        .len()
        .checked_mul(8)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    charge(work, report_work)?;
    let json_memory = admit_json(&cohort.report_bytes, memory, MemoryClass::Executor).map_err(
        |error| match error {
            l2_workbench::job::JsonMemoryError::InvalidJson { .. } => {
                RecoveryError::InvalidCheckpoint.into()
            }
            error => operational("saved relational report admission failed", error),
        },
    )?;
    let value: Value = serde_json::from_slice(&cohort.report_bytes)
        .map_err(|_| RecoveryError::InvalidCheckpoint)?;
    // Publication writes these exact bytes, so reject alternate or duplicate-key encodings
    let mut canonical = ExactWriter {
        expected: &cohort.report_bytes,
        offset: 0,
    };
    serde_json::to_writer(&mut canonical, &value).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    if canonical.offset != cohort.report_bytes.len() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    Ok((json_memory, value))
}

fn validate_searched_cohort(
    context: &mut PreparedContext<'_, '_>,
    cohort: &PreparedRelationalCohort,
    plan: &RelationalTransformPlan,
    value: &Value,
    samples: &[RelationalRecordSample<'_>],
    accounting: CohortAccounting,
) -> Result<(), RecoveryExecutionError> {
    let executor = context.executor;
    let memory = context.memory;
    let work = &mut *context.work;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    // The shared partition keeps the same complete-session split as discovery
    let partition = prepare_relational_session_partition(samples, plan.limits, job, memory, work)
        .map_err(cursor_error)?;
    let discovery = partition.0.as_slice();
    let heldout = partition.1.as_slice();
    let partition_count = discovery
        .len()
        .checked_add(heldout.len())
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    charge(
        work,
        partition_count
            .checked_mul(size_of::<l2_workbench::protocol::RelationalSessionId>())
            .ok_or(RecoveryError::InvalidCheckpoint)?,
    )?;
    let mut canonical_bytes = 0_usize;
    for (index, session) in discovery.iter().chain(heldout).enumerate() {
        if index.is_multiple_of(256) {
            check_cancelled(job)?;
        }
        canonical_bytes = canonical_bytes
            .checked_add(2 * size_of::<l2_workbench::protocol::RelationalSessionId>())
            .and_then(|bytes| bytes.checked_add(session.source.len().checked_mul(2)?))
            .and_then(|bytes| bytes.checked_add(session.scope.len().checked_mul(2)?))
            .ok_or(RecoveryError::InvalidCheckpoint)?;
    }
    charge(work, canonical_bytes)?;
    let _canonical_memory = reserve_executor_memory(
        memory,
        canonical_bytes,
        "saved session report admission failed",
    )?;
    let canonical = search::empty_gate_report(&RelationalTransformEvaluationContext {
        discovery_sessions: discovery,
        heldout_sessions: heldout,
        work_bytes_remaining: plan.limits.max_work_bytes,
    });
    charge_verification(
        work,
        membership_work(cohort, &canonical, value)?,
        "saved cohort verification work limit reached",
    )?;
    for rule in cohort
        .producer_rules
        .iter()
        .map(|(_, rule)| rule)
        .chain(&cohort.published_rules)
    {
        validate_locator_limits(rule, plan)?;
    }
    let session_count = partition_count;
    if cohort.outputs.iter().any(|output| {
        output.session_ids.len() > session_count
            || output.session_orders.len() > session_count
            || output.seed_samples.len() > session_count
    }) {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    report::searched(report::SearchedReport {
        cohort,
        plan,
        canonical: &canonical,
        value,
        sample_bytes: accounting.sample_bytes,
        cohort_work_budget: accounting.cohort_work_budget,
        before: accounting.before,
    })?;
    verify_published(cohort, &canonical)?;
    verify_producers(context, cohort, plan, value, samples, &canonical)
}

fn verify_producers(
    context: &mut PreparedContext<'_, '_>,
    cohort: &PreparedRelationalCohort,
    plan: &RelationalTransformPlan,
    value: &Value,
    samples: &[RelationalRecordSample<'_>],
    canonical: &l2_workbench::protocol::RelationalTransformReport,
) -> Result<(), RecoveryExecutionError> {
    let executor = context.executor;
    let memory = context.memory;
    let work = &mut *context.work;
    let maximum_checkpoint_bytes = context.maximum_checkpoint_bytes;
    let maximum_workspace_bytes = context.maximum_workspace_bytes;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    let rules = value
        .get("retained_rules")
        .and_then(Value::as_array)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    for (index, rule) in &cohort.producer_rules {
        validate_relational_producer_parameters(plan, rule, job, work).map_err(cursor_error)?;
        let saved_schema = cohort
            .accepted_schemas
            .iter()
            .find(|(candidate, _)| candidate == index)
            .map(|(_, schema)| schema);
        let structural_evidence = cohort
            .structural_evidence
            .iter()
            .find(|(candidate, _)| candidate == index)
            .map(|(_, evidence)| evidence);
        let evidence = find_positive(
            value,
            "application_evidence_checks",
            *index,
            "artifact_validated",
            "structurally_supported",
        )?;
        let aggregate = find_positive(
            value,
            "aggregate_parser_checks",
            *index,
            "accepted",
            "accepted",
        )?;
        let mut context = SchemaCacheRestoreContext::for_cohort(
            executor,
            &cohort.context,
            samples,
            canonical,
            plan.limits,
            maximum_checkpoint_bytes,
            maximum_workspace_bytes,
            memory,
            &mut *work,
            job,
        );
        verify_candidate(
            CandidateVerification {
                candidate_index: *index,
                rule,
                saved_outputs: &cohort.outputs,
                saved_frames: &cohort.decoded_frames,
                accepted_schema: saved_schema,
                structural_evidence,
                reported: rules.get(*index),
                reported_evidence: evidence,
                reported_aggregate: aggregate,
            },
            &mut context,
        )?;
    }
    Ok(())
}

struct ExactWriter<'a> {
    expected: &'a [u8],
    offset: usize,
}

impl Write for ExactWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self
            .offset
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("report length overflow"))?;
        if self.expected.get(self.offset..end) != Some(bytes) {
            return Err(io::Error::other("report is not canonical"));
        }
        self.offset = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
