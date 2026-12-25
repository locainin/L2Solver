use super::{
    ArtifactValidationFormat, CounterByteOrder, CounterWidth, RelationalCandidateEvaluation,
    RelationalCounterReset, RelationalOperationTemplate, RelationalParserScope,
    RelationalTransformEvaluationOptions, RelationalTransformPlan, RelationalTransformStatus,
    SeedCounterOrder, TestResult, borrow_samples, same_message_plan, same_message_sessions,
    search_plan, synthetic_sessions,
};
use l2_workbench::protocol::{
    RelationalCandidateEvaluationReport, RelationalRecordSample, RelationalReplayHistory,
    RelationalSha256CounterXor, RelationalTransformRule,
    infer_relational_transform_candidates_with_evaluator_and_history,
};
use std::convert::Infallible;

#[path = "history/checkpoint_validation.rs"]
mod checkpoint_validation;

fn search(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    history: Option<&mut RelationalReplayHistory>,
) -> TestResult<(
    RelationalCandidateEvaluationReport<()>,
    Vec<RelationalTransformRule>,
)> {
    let mut evaluated = Vec::new();
    let report = infer_relational_transform_candidates_with_evaluator_and_history(
        samples,
        plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        history,
        |_, candidate, _, _| {
            evaluated.push(candidate.rule.clone());
            Ok::<_, Infallible>(RelationalCandidateEvaluation {
                priority: 1,
                work_bytes: 0,
                assessment: (),
            })
        },
    )?;
    Ok((report, evaluated))
}

fn wide_same_message_plan() -> RelationalTransformPlan {
    let mut plan = same_message_plan();
    plan.limits.max_candidates = 2_048;
    plan
}

fn set_op(rule: &mut RelationalTransformRule, f: impl FnOnce(&mut RelationalSha256CounterXor)) {
    let RelationalOperationTemplate::Sha256CounterXor(ref mut op) = rule.operation;
    f(op);
}

fn checkpoint_history() -> TestResult<(RelationalReplayHistory, RelationalTransformRule)> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let mut history = RelationalReplayHistory::new(1024 * 1024);
    let (first, _) = search(&samples, &wide_same_message_plan(), Some(&mut history))?;
    let published = first
        .report
        .candidates
        .iter()
        .find(|c| c.status == RelationalTransformStatus::HeldoutConstraintsSatisfied)
        .ok_or("checkpoint fixture has no fully supported rule")?
        .rule
        .clone();
    assert!(history.register_published_rule(&published));
    Ok((history, published))
}

fn eight_byte_sample_rule() -> TestResult<RelationalTransformRule> {
    let records = same_message_sessions()?;
    let (report, _) = search(&borrow_samples(&records)?, &same_message_plan(), None)?;
    let mut rule = report
        .report
        .candidates
        .first()
        .ok_or("missing rule")?
        .rule
        .clone();
    set_op(&mut rule, |op| op.counter_width = CounterWidth::EightBytes);
    Ok(rule)
}

#[test]
fn saved_history_roundtrips_and_rejects_corrupted_headers_or_duplicates() -> TestResult<()> {
    let (history, published) = checkpoint_history()?;
    let (storage, complete) = (history.storage_bytes(), history.is_complete());
    let encoded = serde_json::to_vec(&history)?;
    let original = serde_json::to_value(&history)?;
    drop(history);

    let mut restored: RelationalReplayHistory = serde_json::from_slice(&encoded)?;
    assert_eq!(
        (restored.storage_bytes(), restored.is_complete()),
        (storage, complete)
    );
    let records = same_message_sessions()?;
    let (report, evaluated) = search(
        &borrow_samples(&records)?,
        &wide_same_message_plan(),
        Some(&mut restored),
    )?;
    assert!(report.history_reused_rejections > 0 && report.history_reused_published > 0);
    assert!(!evaluated.contains(&published));

    for (field, value) in [
        ("version", serde_json::json!(999)),
        ("max_bytes", serde_json::json!(0)),
        ("entry_capacity", serde_json::json!(usize::MAX)),
    ] {
        let mut changed = original.clone();
        *changed.get_mut(field).ok_or("missing history field")? = value;
        assert!(serde_json::from_value::<RelationalReplayHistory>(changed).is_err());
    }
    let mut repeated = original;
    let entries = repeated
        .get_mut("entries")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing history entries")?;
    entries.push(entries.first().ok_or("history has no saved rule")?.clone());
    let count = entries.len();
    *repeated
        .get_mut("entry_capacity")
        .ok_or("missing history capacity")? = serde_json::json!(count);
    *repeated
        .get_mut("max_bytes")
        .ok_or("missing history byte limit")? = serde_json::json!(2 * 1024 * 1024);
    assert!(serde_json::from_value::<RelationalReplayHistory>(repeated).is_err());
    Ok(())
}

#[test]
fn widened_search_reuses_completed_rejections_without_counting_them_as_attempts() -> TestResult<()>
{
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let mut normal = same_message_plan();
    normal.limits.max_candidates = 128;
    let mut deep = normal.clone();
    deep.limits.max_candidates = 2_048;
    deep.limits.max_seed_bytes += 1;
    deep.limits.max_sessions += 1;
    deep.limits.max_records_per_session += 1;
    let mut history = RelationalReplayHistory::new(1024 * 1024);

    let (first, _) = search(&samples, &normal, Some(&mut history))?;
    let (continued, _) = search(&samples, &deep, Some(&mut history))?;
    let (fresh, _) = search(&samples, &deep, None)?;

    assert!(first.report.candidates_examined > 0 && continued.history_reused_rejections > 0);
    assert_eq!(
        (
            continued.history_reused_published,
            continued.history_recording_omissions
        ),
        (0, 0)
    );
    assert!(history.is_complete());
    assert!(continued.report.candidates_examined < fresh.report.candidates_examined);
    assert_eq!(
        continued.report.candidate_limit_remaining,
        deep.limits.max_candidates - continued.report.candidates_examined
    );
    assert_eq!(
        continued.report.candidates_examined + continued.history_reused_rejections,
        fresh.report.candidates_examined,
        "cached rejections must cover candidates without claiming new replay attempts"
    );
    assert_eq!(
        continued.report.search_exhaustive_within_plan,
        fresh.report.search_exhaustive_within_plan
    );
    Ok(())
}

#[test]
fn only_exactly_published_rules_are_skipped_and_unpublished_support_is_retried() -> TestResult<()> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let plan = wide_same_message_plan();
    let mut history = RelationalReplayHistory::new(1024 * 1024);
    let (first, _) = search(&samples, &plan, Some(&mut history))?;
    let valid = first
        .report
        .candidates
        .iter()
        .find(|c| c.status == RelationalTransformStatus::HeldoutConstraintsSatisfied)
        .ok_or("expected a fully supported frozen rule")?
        .rule
        .clone();

    // Distinct locator bytes and each transform parameter must stay distinct
    let mutators: [fn(&mut RelationalTransformRule); 6] = [
        |r| r.seed_locator.marker.push(0xff),
        |r| r.payload_locator.marker.push(0xff),
        |r| r.seed_locator.value_offset += 1,
        |r| set_op(r, |op| op.initial_counter += 1),
        |r| {
            set_op(r, |op| {
                op.counter_width = CounterWidth::TwoBytes;
                op.counter_byte_order = CounterByteOrder::LittleEndian;
                op.seed_order = SeedCounterOrder::CounterThenSeed;
            });
        },
        |r| {
            r.counter_reset = RelationalCounterReset::PerRecord;
            r.parser_scope = RelationalParserScope::AcrossSessions;
            r.parser_format = ArtifactValidationFormat::Png;
        },
    ];
    for mutate in mutators {
        let mut variant = valid.clone();
        mutate(&mut variant);
        assert!(history.register_published_rule(&variant));
    }

    let (unpublished, unpublished_eval) = search(&samples, &plan, Some(&mut history))?;
    assert!(unpublished_eval.contains(&valid));
    assert!(history.register_published_rule(&valid));
    let (published, published_eval) = search(&samples, &plan, Some(&mut history))?;
    assert_eq!(
        published.history_reused_published,
        unpublished.history_reused_published + 1
    );
    assert!(!published_eval.contains(&valid));
    assert_eq!(
        published.report.candidates_examined + 1,
        unpublished.report.candidates_examined
    );
    Ok(())
}

#[test]
fn heldout_contradictions_reuse_while_work_limited_and_mixed_unresolved_retry() -> TestResult<()> {
    // 1. Held-out contradictions are reused after a completed replay
    let bad_records = synthetic_sessions(true)?;
    let bad_samples = borrow_samples(&bad_records)?;
    let mut big_history = RelationalReplayHistory::new(16 * 1024 * 1024);
    let (first, _) = search(&bad_samples, &search_plan(), Some(&mut big_history))?;
    let rejected = first
        .report
        .candidates
        .iter()
        .find(|c| c.status == RelationalTransformStatus::ContradictedByHeldoutSession)
        .ok_or("expected a held-out contradiction")?
        .rule
        .clone();
    let (second, evaluated) = search(&bad_samples, &search_plan(), Some(&mut big_history))?;
    assert!(second.history_reused_rejections > 0 && !evaluated.contains(&rejected));

    // 2. Work-limited candidates are retried after the budget increases
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let mut limited = same_message_plan();
    limited.limits.max_work_bytes = 1;
    let mut history = RelationalReplayHistory::new(1024 * 1024);
    let (first, _) = search(&samples, &limited, Some(&mut history))?;
    let (retry, _) = search(&samples, &limited, Some(&mut history))?;
    assert!(first.report.candidates_examined > 0);
    assert_eq!(
        (
            retry.history_reused_rejections,
            retry.report.candidates_examined
        ),
        (0, first.report.candidates_examined)
    );
    let (widened, _) = search(&samples, &same_message_plan(), Some(&mut history))?;
    assert_eq!(
        (
            widened.history_reused_rejections,
            widened.report.candidates_examined
        ),
        (0, retry.report.candidates_examined)
    );
    assert!(widened.report.work_bytes > retry.report.work_bytes);
    assert!(
        widened
            .report
            .candidates
            .iter()
            .any(|c| c.status == RelationalTransformStatus::HeldoutConstraintsSatisfied)
    );
    Ok(())
}

#[test]
fn mixed_contradiction_and_unresolved_sessions_are_replayed() -> TestResult<()> {
    let mut records = same_message_sessions()?;
    let mut extra_one = records.first().ok_or("missing first session")?.clone();
    extra_one.0 = 5;
    let mut extra_two = records.get(1).ok_or("missing second session")?.clone();
    extra_two.0 = 6;
    records.extend([extra_one, extra_two]);
    *records
        .get_mut(1)
        .ok_or("missing discovery session")?
        .2
        .get_mut(4)
        .ok_or("missing ciphertext")? ^= 0xff;
    let samples = borrow_samples(&records)?;
    let mut full_plan = same_message_plan();
    full_plan.limits.max_sessions = 6;

    // Find a budget that completes two discovery sessions but leaves a third unresolved
    let mut target = None;
    for budget in [300, 400, 500, 600, 800, 1_000] {
        let mut limited = full_plan.clone();
        limited.limits.max_work_bytes = budget;
        let mut history = RelationalReplayHistory::new(1024 * 1024);
        let (report, _) = search(&samples, &limited, Some(&mut history))?;
        if let Some(candidate) = report.report.candidates.iter().find(|c| {
            c.status == RelationalTransformStatus::DiscoveryContradicted
                && !c.discovery.unresolved_sessions.is_empty()
                && !c.discovery.contradicted_sessions.is_empty()
        }) {
            target = Some((candidate.rule.clone(), history));
            break;
        }
    }
    let (rule, mut history) = target.ok_or("no mixed contradiction and unresolved fit found")?;
    let (_, evaluated) = search(&samples, &full_plan, Some(&mut history))?;
    assert!(evaluated.contains(&rule), "the unresolved rule was skipped");
    Ok(())
}

#[test]
fn bounded_and_distinct_cohort_histories_preserve_storage_and_isolation() -> TestResult<()> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let plan = same_message_plan();

    // 1. Zero-capacity history declines entries without suppressing future attempts
    let mut zero = RelationalReplayHistory::new(0);
    let (first, _) = search(&samples, &plan, Some(&mut zero))?;
    let (second, _) = search(&samples, &plan, Some(&mut zero))?;
    assert!(first.history_recording_omissions > 0 && !zero.is_complete());
    assert_eq!(
        (
            second.history_reused_rejections,
            second.report.candidates_examined
        ),
        (0, first.report.candidates_examined)
    );
    let first_candidate = first
        .report
        .candidates
        .first()
        .ok_or("zero-capacity search produced no candidates")?;
    assert!(!zero.register_published_rule(&first_candidate.rule));

    // 2. Partially full history stays within its byte bound and replays unrecorded rules
    let mut partial = RelationalReplayHistory::new(1_024);
    let (p1, _) = search(&samples, &plan, Some(&mut partial))?;
    assert!(
        p1.history_recording_omissions > 0
            && !partial.is_complete()
            && partial.storage_bytes() <= 1_024
    );
    let (p2, _) = search(&samples, &plan, Some(&mut partial))?;
    assert!(p2.history_reused_rejections > 0 && p2.history_recording_omissions > 0);
    assert_eq!(
        p2.report.candidates_examined + p2.history_reused_rejections,
        p1.report.candidates_examined
    );
    assert!(partial.storage_bytes() <= 1_024);
    let p1_candidate = p1
        .report
        .candidates
        .first()
        .ok_or("partial-history search produced no candidates")?;
    let mut oversized = p1_candidate.rule.clone();
    oversized.seed_locator.marker = vec![0; 2_048];
    assert!(!partial.register_published_rule(&oversized) && partial.storage_bytes() <= 1_024);
    Ok(())
}

#[test]
fn distinct_cohort_histories_stay_isolated_from_each_other() -> TestResult<()> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let plan = same_message_plan();

    // Populate and exercise the first cohort's history so isolation is non-vacuous
    let mut first_history = RelationalReplayHistory::new(1024 * 1024);
    let (first_run, _) = search(&samples, &plan, Some(&mut first_history))?;
    assert!(first_run.report.candidates_examined > 0);
    for candidate in &first_run.report.candidates {
        assert!(first_history.register_published_rule(&candidate.rule));
    }
    assert!(first_history.storage_bytes() > 0);
    let (repeat_first, _) = search(&samples, &plan, Some(&mut first_history))?;
    assert!(
        repeat_first.history_reused_rejections > 0 || repeat_first.history_reused_published > 0,
        "populated history must reuse prior cohort results"
    );

    let mut changed_records = records.clone();
    let last_byte = changed_records
        .last_mut()
        .ok_or("missing sample record")?
        .2
        .last_mut()
        .ok_or("missing sample byte")?;
    *last_byte ^= 1;
    let changed_samples = borrow_samples(&changed_records)?;
    let (cold, _) = search(&changed_samples, &plan, None)?;
    assert!(cold.report.candidates_examined > 0);

    // A dedicated history for the mutated cohort evaluates cold and matches uncached results
    let mut changed_history = RelationalReplayHistory::new(1024 * 1024);
    let (changed, _) = search(&changed_samples, &plan, Some(&mut changed_history))?;
    assert_eq!(
        (
            changed.history_reused_rejections,
            changed.history_reused_published,
            changed.report.candidates_examined,
            changed.report.candidates.len(),
        ),
        (
            0,
            0,
            cold.report.candidates_examined,
            cold.report.candidates.len(),
        )
    );
    // Searching the mutated cohort with a separate history leaves the first cohort history intact
    let (repeat_after, _) = search(&samples, &plan, Some(&mut first_history))?;
    assert_eq!(
        (
            repeat_after.history_reused_rejections,
            repeat_after.history_reused_published,
            repeat_after.report.candidates_examined,
        ),
        (
            repeat_first.history_reused_rejections,
            repeat_first.history_reused_published,
            repeat_first.report.candidates_examined,
        )
    );
    // Passing the original cohort's history to the mutated cohort reuses stale rejections,
    // demonstrating why callers must keep histories scoped per immutable cohort
    let (stale, _) = search(&changed_samples, &plan, Some(&mut first_history))?;
    assert!(
        stale.history_reused_rejections > 0 || stale.history_reused_published > 0,
        "original history had no reusable entries to isolate"
    );
    Ok(())
}

#[test]
fn history_storage_bounds_support_growth_and_reject_shrinking_below_used() -> TestResult<()> {
    let mut rule = eight_byte_sample_rule()?;
    let capacity = 128 * 1024;
    let mut full = RelationalReplayHistory::new(capacity);
    let mut stored = 0_u64;
    loop {
        set_op(&mut rule, |op| op.initial_counter = stored);
        if !full.register_published_rule(&rule) {
            break;
        }
        stored += 1;
    }
    let approx = std::mem::size_of::<RelationalTransformRule>()
        + 2 * std::mem::size_of::<usize>()
        + rule.seed_locator.marker.len()
        + rule.payload_locator.marker.len();
    assert!(
        stored >= u64::try_from(capacity / approx * 9 / 10)? && full.storage_bytes() <= capacity
    );

    let mut rule = eight_byte_sample_rule()?;
    let mut history = RelationalReplayHistory::new(0);
    assert_eq!(history.maximum_bytes(), 0);
    assert!(history.set_max_bytes(4_096) && history.maximum_bytes() == 4_096);
    assert!(history.register_published_rule(&rule));
    let used = history.storage_bytes();
    assert!(used > 0 && !history.set_max_bytes(used - 1) && history.maximum_bytes() == 4_096);

    set_op(&mut rule, |op| op.initial_counter += 1);
    assert!(history.register_published_rule(&rule));
    assert!(history.set_max_bytes(history.storage_bytes()));
    assert_eq!(history.maximum_bytes(), history.storage_bytes());
    set_op(&mut rule, |op| op.initial_counter += 1);
    assert!(!history.register_published_rule(&rule) && !history.is_complete());
    assert!(history.set_max_bytes(8_192));
    assert!(history.register_published_rule(&rule) && !history.is_complete());
    assert!(history.storage_bytes() <= 8_192);
    Ok(())
}
