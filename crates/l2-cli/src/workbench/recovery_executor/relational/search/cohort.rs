use super::gate::{CandidateGate, evaluation_error, records_history};
use super::producers::collect_producer_rules;
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError,
    relational::{
        AppliedOutput, DecodedFrameOutput, GateAssessment, PreparedRelationalCohort,
        RAW_RUN_FRAMING_RULE, RelationalDiscoveryContext, RelationalLane,
        application::{ApplicationCoverage, CandidateApplication},
        check_cancelled,
        history::RelationalReplayHistories,
        invalid_policy, operational,
        record_gate::{AcceptedRecordSchema, StructuralEvidence},
        report::{budget_report, insufficient_sessions_report, report_json, search_reason},
        reserve_exact,
    },
};
use l2_workbench::{
    artifact::ArtifactValidationPolicy,
    evidence::Case,
    job::{Job, MemoryLease},
    protocol::{
        RelationalCandidateEvaluationReport, RelationalRecordSample, RelationalReplayHistory,
        RelationalTransformEvaluationOptions, RelationalTransformPlan, RelationalTransformReport,
        RelationalTransformRule, infer_relational_transform_candidates_with_evaluator_and_history,
    },
    recovery::RecoveryError,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::workbench::recovery_executor::relational) struct CohortSearchResult {
    report_value: Value,
    application_coverage: Option<ApplicationCoverage>,
    report_details_complete: bool,
    exhaustive: bool,
    candidate_remaining: usize,
    locator_remaining: usize,
    used_work: usize,
    scanned_input_bytes: usize,
    reason: Option<&'static str>,
    outputs: Vec<AppliedOutput>,
    decoded_frames: Vec<DecodedFrameOutput>,
    accepted_schemas: Vec<(usize, AcceptedRecordSchema)>,
    structural_evidence: Vec<(usize, StructuralEvidence)>,
    producer_rules: Vec<(usize, RelationalTransformRule)>,
    producer_memory: Option<MemoryLease>,
    published_rules: Vec<RelationalTransformRule>,
    history_used: bool,
}

pub(in crate::workbench::recovery_executor::relational) struct CohortPreparation<'case> {
    pub(in crate::workbench::recovery_executor::relational) samples:
        Vec<RelationalRecordSample<'case>>,
    pub(in crate::workbench::recovery_executor::relational) plan: RelationalTransformPlan,
    pub(in crate::workbench::recovery_executor::relational) work_budget: usize,
    pub(in crate::workbench::recovery_executor::relational) sample_bytes: usize,
    pub(in crate::workbench::recovery_executor::relational) preflight: Option<CohortSearchResult>,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor::relational) struct FinishEvaluationContext<
    'ctx,
    'samples,
> {
    pub(in crate::workbench::recovery_executor::relational) context:
        &'ctx RelationalDiscoveryContext,
    pub(in crate::workbench::recovery_executor::relational) samples:
        &'ctx [RelationalRecordSample<'samples>],
    pub(in crate::workbench::recovery_executor::relational) search_plan:
        &'ctx RelationalTransformPlan,
    pub(in crate::workbench::recovery_executor::relational) cohort_work_budget: usize,
    pub(in crate::workbench::recovery_executor::relational) sample_bytes: usize,
    pub(in crate::workbench::recovery_executor::relational) artifact_validation_policy:
        ArtifactValidationPolicy,
    pub(in crate::workbench::recovery_executor::relational) job: Option<&'ctx Job>,
    pub(in crate::workbench::recovery_executor::relational) gate: &'ctx CandidateGate<'samples>,
    pub(in crate::workbench::recovery_executor::relational) history_complete: Option<bool>,
}

pub(in crate::workbench::recovery_executor::relational) fn prepare_contexts(
    executor: &Executor<'_>,
    contexts: Vec<RelationalDiscoveryContext>,
    base_plan: &RelationalTransformPlan,
    work_remaining: &mut usize,
    histories: &mut RelationalReplayHistories,
    job: Option<&Job>,
) -> Result<Vec<PreparedRelationalCohort>, RecoveryExecutionError> {
    let mut prepared = Vec::new();
    for context in contexts {
        check_cancelled(job)?;
        let cohort = prepare_cohort(
            executor,
            context,
            base_plan,
            work_remaining,
            Some(histories),
        )?;
        prepared
            .try_reserve(1)
            .map_err(|source| operational("relational report allocation failed", source))?;
        prepared.push(cohort);
    }
    Ok(prepared)
}

pub(in crate::workbench::recovery_executor::relational) fn prepare_cohort(
    executor: &Executor<'_>,
    context: RelationalDiscoveryContext,
    base_plan: &RelationalTransformPlan,
    work_remaining: &mut usize,
    histories: Option<&mut RelationalReplayHistories>,
) -> Result<PreparedRelationalCohort, RecoveryExecutionError> {
    let mut preparation =
        prepare_cohort_inputs(executor.case, &context, base_plan, *work_remaining)?;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    let result = if let Some(result) = preparation.preflight.take() {
        result
    } else {
        let history = if let Some(histories) = histories
            && records_history(executor)
        {
            let limits = executor.policy.relational_transform_plan.limits;
            if histories.can_record_context(&context, limits.max_cohorts, limits.max_total_bytes) {
                if let Some(memory) = &executor.memory
                    && !histories
                        .admit_capacity(memory, limits.max_total_bytes)
                        .map_err(|source| {
                            operational("relational history capacity admission failed", source)
                        })?
                {
                    return Err(RecoveryError::InvalidCheckpoint.into());
                }
                histories.for_context(&context, limits.max_cohorts, limits.max_total_bytes)
            } else {
                None
            }
        } else {
            None
        };
        evaluate_cohort(executor, &context, &preparation, job, history)?
    };
    finish_cohort(context, result, work_remaining)
}

pub(in crate::workbench::recovery_executor::relational) fn prepare_cohort_inputs<'case>(
    case: &'case Case,
    context: &RelationalDiscoveryContext,
    base_plan: &RelationalTransformPlan,
    work_remaining: usize,
) -> Result<CohortPreparation<'case>, RecoveryExecutionError> {
    let samples = samples_for_context(case, context)?;
    let (plan, work_budget, sample_bytes) =
        configure_cohort(context, &samples, base_plan, work_remaining)?;
    let preflight =
        preflight_report(context, &plan, sample_bytes, work_remaining).map(|(report, reason)| {
            preflight_result(
                report,
                plan.limits.max_candidates,
                plan.limits.max_locator_candidates.saturating_mul(2),
                reason,
            )
        });
    Ok(CohortPreparation {
        samples,
        plan,
        work_budget,
        sample_bytes,
        preflight,
    })
}

pub(in crate::workbench::recovery_executor::relational) fn preflight_report(
    context: &RelationalDiscoveryContext,
    plan: &RelationalTransformPlan,
    sample_bytes: usize,
    work_remaining: usize,
) -> Option<(Value, &'static str)> {
    if context.sessions_available < 2 {
        Some((
            insufficient_sessions_report(context, plan),
            "insufficient_independent_sessions",
        ))
    } else if sample_bytes >= work_remaining || plan.limits.max_work_bytes == 0 {
        Some((
            budget_report(context, plan, "coordinator_work_limit"),
            "coordinator_work_limit",
        ))
    } else {
        None
    }
}

pub(in crate::workbench::recovery_executor::relational) fn configure_cohort(
    context: &RelationalDiscoveryContext,
    samples: &[RelationalRecordSample<'_>],
    base_plan: &RelationalTransformPlan,
    work_remaining: usize,
) -> Result<(RelationalTransformPlan, usize, usize), RecoveryExecutionError> {
    let sample_bytes = sample_bytes(samples)?;
    let mut search_plan = base_plan.clone();
    if context.key.framing_rule_json == RAW_RUN_FRAMING_RULE {
        // Raw runs may place a stable payload marker after the seed prefix
        search_plan.limits.max_marker_offset = search_plan
            .limits
            .max_marker_offset
            .max(search_plan.limits.max_locator_offset);
    }
    // Input scans reserve half of the remaining allowance for validation and replay
    let shared_work_budget = work_remaining.saturating_sub(sample_bytes) / 2;
    let cohort_work_budget = search_plan.limits.max_work_bytes.min(shared_work_budget);
    // Keep half of the existing cohort allowance available for replay and parser checks
    search_plan.limits.max_work_bytes = cohort_work_budget / 2;
    Ok((search_plan, cohort_work_budget, sample_bytes))
}

pub(in crate::workbench::recovery_executor::relational) fn finish_cohort(
    context: RelationalDiscoveryContext,
    result: CohortSearchResult,
    work_remaining: &mut usize,
) -> Result<PreparedRelationalCohort, RecoveryExecutionError> {
    let report_bytes = serde_json::to_vec(&result.report_value)
        .map_err(|source| operational("relational report serialization failed", source))?;
    let spent = result
        .scanned_input_bytes
        .checked_add(result.used_work)
        .ok_or_else(|| invalid_policy("relational work total overflowed"))?;
    if spent > *work_remaining {
        return Err(invalid_policy("relational work admission was exceeded"));
    }
    *work_remaining -= spent;
    Ok(PreparedRelationalCohort {
        context,
        report_bytes,
        outputs: result.outputs,
        decoded_frames: result.decoded_frames,
        accepted_schemas: result.accepted_schemas,
        structural_evidence: result.structural_evidence,
        producer_rules: result.producer_rules,
        producer_memory: result.producer_memory,
        published_rules: result.published_rules,
        history_used: result.history_used,
        application_coverage: result.application_coverage,
        report_details_complete: result.report_details_complete,
        search_exhaustive_within_plan: result.exhaustive,
        candidate_limit_remaining: result.candidate_remaining,
        locator_candidate_limit_remaining: result.locator_remaining,
        work_bytes_remaining: *work_remaining,
        reason: result.reason.map(std::borrow::Cow::Borrowed),
        retained_memory: None,
    })
}

const fn preflight_result(
    report_value: Value,
    candidate_remaining: usize,
    locator_remaining: usize,
    reason: &'static str,
) -> CohortSearchResult {
    CohortSearchResult {
        report_value,
        report_details_complete: true,
        exhaustive: false,
        candidate_remaining,
        locator_remaining,
        used_work: 0,
        scanned_input_bytes: 0,
        application_coverage: None,
        reason: Some(reason),
        outputs: Vec::new(),
        decoded_frames: Vec::new(),
        accepted_schemas: Vec::new(),
        structural_evidence: Vec::new(),
        producer_rules: Vec::new(),
        producer_memory: None,
        published_rules: Vec::new(),
        history_used: false,
    }
}

fn evaluate_cohort(
    executor: &Executor<'_>,
    context: &RelationalDiscoveryContext,
    preparation: &CohortPreparation<'_>,
    job: Option<&Job>,
    mut history: Option<&mut RelationalReplayHistory>,
) -> Result<CohortSearchResult, RecoveryExecutionError> {
    let samples = &preparation.samples;
    let search_plan = &preparation.plan;
    let mut gate = CandidateGate::for_cohort(executor, context, samples, job)?;
    let evaluation = infer_relational_transform_candidates_with_evaluator_and_history(
        samples,
        search_plan,
        job,
        RelationalTransformEvaluationOptions {
            max_retained_output_bytes: search_plan.limits.max_total_bytes,
        },
        history.as_deref_mut(),
        |evaluation_context, candidate, discovery_outputs, heldout_outputs| {
            gate.evaluate(
                evaluation_context,
                candidate,
                discovery_outputs,
                heldout_outputs,
            )
        },
    )
    .map_err(evaluation_error)?;
    let history_complete = history.as_deref().map(RelationalReplayHistory::is_complete);
    finish_evaluation(
        FinishEvaluationContext {
            context,
            samples,
            search_plan,
            cohort_work_budget: preparation.work_budget,
            sample_bytes: preparation.sample_bytes,
            artifact_validation_policy: executor.policy.artifact_validation_policy,
            job,
            gate: &gate,
            history_complete,
        },
        evaluation,
    )
}

pub(in crate::workbench::recovery_executor::relational) fn finish_evaluation(
    context: FinishEvaluationContext<'_, '_>,
    evaluation: RelationalCandidateEvaluationReport<GateAssessment>,
) -> Result<CohortSearchResult, RecoveryExecutionError> {
    let FinishEvaluationContext {
        context,
        samples,
        search_plan,
        cohort_work_budget,
        sample_bytes,
        artifact_validation_policy,
        job,
        gate,
        history_complete,
    } = context;
    let RelationalCandidateEvaluationReport {
        report,
        evaluations,
        history_reused_rejections,
        history_reused_published,
        history_recording_omissions,
        ..
    } = evaluation;
    let applications = CandidateApplication::new(
        context,
        samples,
        search_plan,
        artifact_validation_policy,
        cohort_work_budget,
        &report,
        job,
    )?
    .apply(&report, evaluations, gate)?;
    let producers =
        collect_producer_rules(&report.candidates, &applications, gate.structural_admission)?;
    let published_rules = if history_complete.is_some() {
        fully_published_rules(&report, &applications.outputs)?
    } else {
        Vec::new()
    };
    let mut report_value = report_json(context, &report, search_plan, &applications);
    if context.lane == RelationalLane::Incremental {
        let fields = report_value
            .as_object_mut()
            .ok_or_else(|| invalid_policy("relational report is not an object"))?;
        add_history_search_fields(
            fields,
            history_reused_rejections,
            history_reused_published,
            history_recording_omissions,
            history_complete,
        );
    }
    Ok(CohortSearchResult {
        report_value,
        report_details_complete: true,
        exhaustive: report.search_exhaustive_within_plan,
        candidate_remaining: report.candidate_limit_remaining,
        locator_remaining: report.locator_candidate_limit_remaining,
        used_work: applications.used_work,
        scanned_input_bytes: sample_bytes,
        application_coverage: Some(applications.coverage),
        reason: applications.coverage.reason().or_else(|| {
            search_reason(
                report.search_exhaustive_within_plan,
                report.search_limits.first().copied(),
            )
        }),
        outputs: applications.outputs,
        decoded_frames: applications.decoded_frames,
        accepted_schemas: applications.accepted_schemas,
        structural_evidence: applications.structural_evidence,
        producer_rules: producers.0,
        producer_memory: producers.1,
        published_rules,
        history_used: history_complete.is_some(),
    })
}

fn sample_bytes(samples: &[RelationalRecordSample<'_>]) -> Result<usize, RecoveryExecutionError> {
    samples
        .iter()
        .try_fold(0_usize, |total, sample| {
            total.checked_add(sample.bytes.len())
        })
        .ok_or_else(|| invalid_policy("relational input byte count overflowed"))
}

pub(in crate::workbench::recovery_executor::relational) fn add_history_search_fields(
    fields: &mut serde_json::Map<String, Value>,
    reused_rejections: usize,
    reused_published: usize,
    recording_omissions: usize,
    complete_before_publication: Option<bool>,
) {
    fields.insert(
        "history_reused_rejections".to_owned(),
        serde_json::json!(reused_rejections),
    );
    fields.insert(
        "history_reused_published".to_owned(),
        serde_json::json!(reused_published),
    );
    fields.insert(
        "history_search_recording_omissions".to_owned(),
        serde_json::json!(recording_omissions),
    );
    fields.insert(
        "history_complete_before_publication".to_owned(),
        serde_json::json!(complete_before_publication),
    );
}

fn fully_published_rules(
    report: &RelationalTransformReport,
    outputs: &[AppliedOutput],
) -> Result<Vec<RelationalTransformRule>, RecoveryExecutionError> {
    let sessions = report
        .discovery_sessions
        .iter()
        .chain(&report.heldout_sessions)
        .map(|session| session.session)
        .collect::<BTreeSet<_>>();
    let mut by_candidate = BTreeMap::<usize, BTreeSet<u64>>::new();
    for output in outputs {
        by_candidate
            .entry(output.candidate_index)
            .or_default()
            .extend(output.session_ids.iter().copied());
    }
    let mut rules = reserve_exact(
        by_candidate.len(),
        "published relational rule allocation failed",
    )?;
    for (candidate_index, output_sessions) in by_candidate {
        if !sessions.is_empty() && output_sessions == sessions {
            let candidate = report
                .candidates
                .get(candidate_index)
                .ok_or(RecoveryError::InvariantFailure)?;
            rules.push(candidate.rule.clone());
        }
    }
    Ok(rules)
}

pub(in crate::workbench::recovery_executor::relational) fn samples_for_context<'a>(
    case: &'a Case,
    context: &RelationalDiscoveryContext,
) -> Result<Vec<RelationalRecordSample<'a>>, RecoveryExecutionError> {
    let mut samples = reserve_exact(
        context.sample_node_ids.len(),
        "relational sample allocation failed",
    )?;
    for stored in &context.samples {
        let node = case
            .node(stored.node_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        let blob_id = node
            .blob
            .as_deref()
            .ok_or(RecoveryError::InvariantFailure)?;
        let blob = case.blob(blob_id).ok_or(RecoveryError::InvariantFailure)?;
        samples.push(RelationalRecordSample {
            sample: stored.node_id,
            context: stored.context.clone(),
            session_order: stored.session_order,
            bytes: &blob.bytes,
        });
    }
    Ok(samples)
}
