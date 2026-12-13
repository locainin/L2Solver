use super::{
    RelationalCandidateEvaluation, RelationalParserScope, RelationalTransformEvaluationOptions,
    SeedShape, TestResult, anchored_search_plan, anchored_session_records, samples_from_records,
};
use l2_workbench::{
    job::MemoryBudget,
    protocol::{
        RelationalCursorError, RelationalRestoreBudget, RelationalSearchSession,
        RelationalSearchStep, infer_relational_transform_candidates_with_evaluator_and_history,
    },
};
use std::convert::Infallible;

const fn eval_u8() -> RelationalCandidateEvaluation<u8> {
    RelationalCandidateEvaluation {
        priority: 1,
        work_bytes: 0,
        assessment: 7_u8,
    }
}

#[test]
fn resuming_preserves_anchor_ranking_prefix_work_and_candidate_order() -> TestResult<()> {
    let records = anchored_session_records(SeedShape::default_with_markers(false))?;
    let samples = samples_from_records(&records, 201)?;
    let mut plan = anchored_search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.limits.max_candidates = 256;
    plan.limits.max_retained_candidates = 8;
    let options = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: 16 * 1024,
    };

    let mut baseline_calls = Vec::new();
    let baseline = infer_relational_transform_candidates_with_evaluator_and_history(
        &samples,
        &plan,
        None,
        options,
        None,
        |_, c, _, _| {
            baseline_calls.push(c.rule.clone());
            Ok::<_, Infallible>(eval_u8())
        },
    )?;
    assert!(
        baseline.report.prefix_probes_examined > 0 && baseline.report.prefix_probe_work_bytes > 0
    );

    let (mut observed_calls, mut cursor, mut pauses, mut restored_memory) =
        (Vec::new(), None, 0, None);
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let actual = loop {
        match session.step(cursor, 11, |_, c, _, _| {
            observed_calls.push(c.rule.clone());
            Ok::<_, Infallible>(eval_u8())
        })? {
            RelationalSearchStep::Complete(report) => break report,
            RelationalSearchStep::Paused(saved) => {
                pauses += 1;
                if pauses == 1 {
                    let mem = MemoryBudget::new(64 * 1024 * 1024);
                    let (bytes, _lease) =
                        session.encode_checkpoint(&saved, 4 * 1024 * 1024, &mem, |v, w| {
                            serde_json::to_writer(w, v)
                        })?;
                    drop((saved, session));
                    session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
                    let (restored, lease) = session.restore_checkpoint(
                        &bytes,
                        4 * 1024 * 1024,
                        &MemoryBudget::new(64 * 1024 * 1024),
                        &mut RelationalRestoreBudget::new(usize::MAX, usize::MAX),
                        |_, _, _, v, _| {
                            serde_json::from_value::<u8>(v)
                                .map_err(RelationalCursorError::Assessment)
                        },
                    )?;
                    restored_memory = Some(lease);
                    cursor = Some(restored);
                } else {
                    cursor = Some(saved);
                }
            }
        }
    };
    assert!(pauses > 1 && restored_memory.is_some());
    assert_eq!((actual, observed_calls), (baseline, baseline_calls));
    Ok(())
}

#[test]
fn anchored_search_handles_a_locator_limit_with_no_absolute_payloads() -> TestResult<()> {
    let records = anchored_session_records(SeedShape::default_with_markers(false))?;
    let samples = samples_from_records(&records, 201)?;
    let mut plan = anchored_search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.limits.max_locator_candidates = 1;
    plan.limits.max_candidates = 256;
    let report = infer_relational_transform_candidates_with_evaluator_and_history(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
        |_, _, _, _| {
            Ok::<_, Infallible>(RelationalCandidateEvaluation {
                priority: 0,
                work_bytes: 0,
                assessment: (),
            })
        },
    )?;
    assert!(
        report.report.prefix_probe_hypotheses_examined > 0
            && !report.report.search_exhaustive_within_plan
    );
    Ok(())
}
