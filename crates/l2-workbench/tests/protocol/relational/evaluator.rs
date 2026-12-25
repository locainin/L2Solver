use super::fixtures::{
    aggregate_outputs, aggregate_rule_output, borrow_samples, is_target_retention_rule,
    ordered_outputs, payload_output_mappings_are_valid, relational_retention_plan,
    relational_retention_sessions, same_message_plan, same_message_sessions, validates_exact_der,
};
use crate::support::TestResult;
use l2_workbench::{
    derivation::CounterByteOrder,
    job::{Counter, Job},
    protocol::{
        RelationalAppliedOutput, RelationalCandidateEvaluation,
        RelationalCandidateEvaluationReport, RelationalCounterReset, RelationalEvaluationError,
        RelationalSearchLimit, RelationalTransformCandidate, RelationalTransformEvaluationContext,
        RelationalTransformEvaluationOptions, RelationalTransformPlan, RelationalTransformRule,
        RelationalTransformStatus, infer_relational_transform_candidates,
        infer_relational_transform_candidates_with_evaluator,
        infer_relational_transform_candidates_with_job,
    },
};

#[test]
fn retention_keeps_later_structural_rule_across_payload_starts_and_configurations() -> TestResult<()>
{
    let records = relational_retention_sessions()?;
    let samples = borrow_samples(&records)?;
    let plan = relational_retention_plan();
    let report = infer_relational_transform_candidates(&samples, &plan)?;
    assert!(
        report.search_exhaustive_within_plan
            && report.omitted_candidates_exact
            && report.omitted_candidates > 0
            && report
                .search_limits
                .contains(&RelationalSearchLimit::RetainedCandidates)
    );
    assert_eq!(
        (report.candidates.len(), report.candidate_limit_remaining),
        (
            plan.limits.max_retained_candidates,
            plan.limits.max_candidates - report.candidates_examined
        )
    );

    let mut pairs = Vec::new();
    for c in &report.candidates {
        if !pairs
            .iter()
            .any(|(s, p)| *s == c.rule.seed_locator && *p == c.rule.payload_locator)
        {
            pairs.push((c.rule.seed_locator.clone(), c.rule.payload_locator.clone()));
        }
    }
    assert_eq!(pairs.len(), 8);
    for (seed, payload) in &pairs {
        let group: Vec<_> = report
            .candidates
            .iter()
            .filter(|c| c.rule.seed_locator == *seed && c.rule.payload_locator == *payload)
            .collect();
        let [first, second] = group.as_slice() else {
            return Err("expected two configs per locator pair".into());
        };
        assert!(
            first.rule.operation != second.rule.operation
                || first.rule.counter_reset != second.rule.counter_reset
        );
    }

    let target = report
        .candidates
        .iter()
        .find(|c| is_target_retention_rule(c, 10))
        .ok_or("valid rule omitted")?;
    let wrong = report
        .candidates
        .iter()
        .find(|c| is_target_retention_rule(c, 9))
        .ok_or("wrong rule omitted")?;
    assert_eq!(
        (target.status, wrong.status),
        (
            RelationalTransformStatus::AwaitingAcrossSessionValidation,
            RelationalTransformStatus::AwaitingAcrossSessionValidation,
        )
    );
    assert!(validates_exact_der(&aggregate_rule_output(
        &samples,
        &target.rule,
        plan.limits
    )?));
    assert!(!validates_exact_der(&aggregate_rule_output(
        &samples,
        &wrong.rule,
        plan.limits
    )?));
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetentionGateAssessment {
    ArtifactValidated,
    Unresolved,
}

#[derive(Default)]
struct RetentionEvaluatorState {
    first_unresolved_rule: Option<RelationalTransformRule>,
    validated_after_unresolved: bool,
}

fn evaluate_retention_candidate(
    context: &RelationalTransformEvaluationContext<'_>,
    candidate: &RelationalTransformCandidate,
    discovery_outputs: &[RelationalAppliedOutput],
    heldout_outputs: &[RelationalAppliedOutput],
    state: &mut RetentionEvaluatorState,
) -> Result<RelationalCandidateEvaluation<RetentionGateAssessment>, std::io::Error> {
    let all = ordered_outputs(discovery_outputs, heldout_outputs);
    assert!(all.iter().all(|o| payload_output_mappings_are_valid(o)));
    let expected = context.discovery_sessions.len() + context.heldout_sessions.len();
    let is_complete = all.len() == expected
        && candidate.status == RelationalTransformStatus::AwaitingAcrossSessionValidation;
    let output_valid = aggregate_outputs(&all)
        .map(|bytes| validates_exact_der(&bytes))
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let assessment = if is_complete && output_valid {
        state.validated_after_unresolved |= state.first_unresolved_rule.is_some();
        RetentionGateAssessment::ArtifactValidated
    } else {
        if state.first_unresolved_rule.is_none() && is_target_retention_rule(candidate, 9) {
            state.first_unresolved_rule = Some(candidate.rule.clone());
        }
        RetentionGateAssessment::Unresolved
    };
    Ok(RelationalCandidateEvaluation {
        priority: match assessment {
            RetentionGateAssessment::ArtifactValidated => 3,
            RetentionGateAssessment::Unresolved => 1,
        },
        work_bytes: 0,
        assessment,
    })
}

fn assert_priority_evaluation(
    evaluated: &RelationalCandidateEvaluationReport<RetentionGateAssessment>,
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    state: &RetentionEvaluatorState,
) -> TestResult<()> {
    let rep = &evaluated.report;
    assert!(
        rep.search_exhaustive_within_plan
            && rep.omitted_candidates_exact
            && rep.omitted_candidates > 0
            && state.validated_after_unresolved
            && evaluated.output_capture_complete
            && evaluated.output_bytes_retained <= options.max_retained_output_bytes
    );
    assert_eq!(
        (rep.candidates.len(), evaluated.evaluations.len()),
        (plan.limits.max_retained_candidates, rep.candidates.len())
    );

    let (t_idx, target) = rep
        .candidates
        .iter()
        .enumerate()
        .find(|(_, c)| is_target_retention_rule(c, 10))
        .ok_or("missing winning rule")?;
    let t_eval = evaluated.evaluations.get(t_idx).ok_or("missing eval")?;
    assert_eq!(
        (t_eval.assessment, target.status),
        (
            RetentionGateAssessment::ArtifactValidated,
            RelationalTransformStatus::AwaitingAcrossSessionValidation
        )
    );
    let cap = t_eval.outputs.as_ref().ok_or("missing captured output")?;
    assert!(validates_exact_der(&aggregate_outputs(&ordered_outputs(
        &cap.discovery,
        &cap.heldout
    ))?));

    let u_rule = state
        .first_unresolved_rule
        .as_ref()
        .ok_or("missing deferred rule")?;
    let (u_idx, unresolved) = rep
        .candidates
        .iter()
        .enumerate()
        .find(|(_, c)| c.rule == *u_rule)
        .ok_or("deferred rule missing")?;
    let u_eval = evaluated
        .evaluations
        .get(u_idx)
        .ok_or("missing deferred eval")?;
    assert_eq!(
        (unresolved.status, u_eval.assessment),
        (
            RelationalTransformStatus::AwaitingAcrossSessionValidation,
            RetentionGateAssessment::Unresolved
        )
    );
    Ok(())
}

#[test]
fn evaluator_priority_output_capture_and_shared_work_budgets() -> TestResult<()> {
    let records = relational_retention_sessions()?;
    let samples = borrow_samples(&records)?;
    let mut plan = relational_retention_plan();
    plan.limits.max_retained_candidates = 3;
    plan.counter_resets = vec![RelationalCounterReset::Continuous];
    plan.counter_byte_orders = vec![CounterByteOrder::BigEndian];
    let options = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: plan.limits.max_total_bytes,
    };
    let mut state = RetentionEvaluatorState::default();
    let evaluated = infer_relational_transform_candidates_with_evaluator(
        &samples,
        &plan,
        None,
        options,
        |ctx, c, d, h| evaluate_retention_candidate(ctx, c, d, h, &mut state),
    )?;
    assert_priority_evaluation(&evaluated, &plan, options, &state)?;

    // Output capture respects global byte budget
    let mut cap_plan = relational_retention_plan();
    cap_plan.limits.max_retained_candidates = 2;
    let capped = infer_relational_transform_candidates_with_evaluator(
        &samples,
        &cap_plan,
        None,
        RelationalTransformEvaluationOptions {
            max_retained_output_bytes: 1,
        },
        |_, _, _, _| {
            Ok::<_, std::io::Error>(RelationalCandidateEvaluation {
                priority: 1,
                work_bytes: 0,
                assessment: RetentionGateAssessment::Unresolved,
            })
        },
    )?;
    assert_eq!(
        (capped.report.candidates.len(), capped.evaluations.len()),
        (2, 2)
    );
    assert!(
        capped.output_bytes_retained <= 1
            && !capped.output_capture_complete
            && capped.output_capture_omissions > 0
            && capped.evaluations.iter().all(|e| e.outputs.is_none())
    );

    // Evaluator work must fit remaining shared budget
    let mut seen = false;
    let err = infer_relational_transform_candidates_with_evaluator(
        &samples,
        &relational_retention_plan(),
        None,
        RelationalTransformEvaluationOptions::default(),
        |ctx, _, _, _| {
            seen = true;
            Ok::<_, std::io::Error>(RelationalCandidateEvaluation {
                priority: 0,
                work_bytes: ctx.work_bytes_remaining.saturating_add(1),
                assessment: (),
            })
        },
    );
    assert!(seen);
    assert!(
        matches!(err, Err(RelationalEvaluationError::EvaluatorWorkLimit { requested, remaining }) if remaining > 0 && requested == remaining.saturating_add(1))
    );
    Ok(())
}

#[test]
fn work_candidate_and_locator_limits_prevent_false_exhaustiveness() -> TestResult<()> {
    // 1. Positive residual work insufficient for fit prevents exhaustive negative
    let sm_recs = same_message_sessions()?;
    let mut work_plan = same_message_plan();
    work_plan.limits.max_work_bytes = 1;
    work_plan.limits.max_candidates = 4_096;
    let job = Job::new("budget-limited relational search");
    let w_rep = infer_relational_transform_candidates_with_job(
        &borrow_samples(&sm_recs)?,
        &work_plan,
        Some(&job),
    )?;
    assert!(
        w_rep.candidates_examined > 0
            && w_rep.work_bytes_remaining == 1
            && !w_rep.search_exhaustive_within_plan
            && !w_rep.omitted_candidates_exact
            && w_rep
                .search_limits
                .contains(&RelationalSearchLimit::WorkBytes)
            && !w_rep
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
    );
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CandidatesRejected),
        Some(&0)
    );

    // 2. Candidate limit preserves known retention omissions
    let ret_recs = relational_retention_sessions()?;
    let ret_samples = borrow_samples(&ret_recs)?;
    let mut c_plan = relational_retention_plan();
    c_plan.limits.max_candidates = 4;
    c_plan.limits.max_retained_candidates = 1;
    let c_rep = infer_relational_transform_candidates(&ret_samples, &c_plan)?;
    assert_eq!(
        (
            c_rep.candidates_examined,
            c_rep.candidates.len(),
            c_rep.candidate_limit_remaining,
            c_rep.omitted_candidates,
            c_rep.search_limit,
        ),
        (4, 1, 0, 4, Some(RelationalSearchLimit::RetainedCandidates))
    );
    assert!(
        !c_rep.search_exhaustive_within_plan
            && !c_rep.omitted_candidates_exact
            && c_rep
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
    );

    // 3. Incomplete locator search does not become exact after retention omissions
    let mut l_plan = relational_retention_plan();
    l_plan.limits.max_locator_candidates = 8;
    l_plan.limits.max_candidates = 128;
    l_plan.limits.max_retained_candidates = 1;
    let l_rep = infer_relational_transform_candidates(&ret_samples, &l_plan)?;
    assert!(
        !l_rep.search_exhaustive_within_plan
            && !l_rep.omitted_candidates_exact
            && l_rep
                .search_limits
                .contains(&RelationalSearchLimit::LocatorCount)
            && l_rep
                .search_limits
                .contains(&RelationalSearchLimit::RetainedCandidates)
    );
    Ok(())
}
