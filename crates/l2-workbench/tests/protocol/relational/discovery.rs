use super::fixtures::{
    PAYLOAD_MARKER, SEED_MARKER, borrow_samples, candidate_ranges_are_disjoint, der_sample,
    find_synthetic_per_record, marker_candidates, overlapping_same_message_sessions,
    same_message_plan, same_message_sessions, search_plan, session_samples, synthetic_sessions,
};
use crate::support::TestResult;
use l2_workbench::{
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    protocol::{
        ByteRange, RelationalCounterReset, RelationalFitStatus, RelationalOperationTemplate,
        RelationalParserScope, RelationalSearchLimit, RelationalTransformStatus,
        apply_relational_transform_rule, infer_relational_transform_candidates,
    },
};

#[test]
fn learns_replays_and_falsifies_session_relative_seed_and_payload_rules() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = search_plan();
    let report = infer_relational_transform_candidates(&samples, &plan)?;
    let cand = find_synthetic_per_record(&report.candidates)?;
    assert_eq!(
        (
            report.discovery_sessions.len(),
            report.heldout_sessions.len(),
            cand.discovery.status,
            cand.heldout.status,
            cand.status,
            report.candidate_limit_remaining,
        ),
        (
            2,
            2,
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalTransformStatus::HeldoutConstraintsSatisfied,
            plan.limits.max_candidates - report.candidates_examined,
        )
    );
    assert_eq!(cand.discovery.supported_sessions, report.discovery_sessions);
    assert_eq!(cand.heldout.supported_sessions, report.heldout_sessions);
    let RelationalOperationTemplate::Sha256CounterXor(op) = cand.rule.operation;
    assert_eq!(
        (
            op.counter_width,
            op.counter_byte_order,
            op.seed_order,
            op.initial_counter
        ),
        (
            CounterWidth::EightBytes,
            CounterByteOrder::LittleEndian,
            SeedCounterOrder::CounterThenSeed,
            3
        )
    );

    let s1 = session_samples(&samples, 1);
    let applied =
        apply_relational_transform_rule(&s1, &cand.rule, plan.limits, plan.limits.max_work_bytes)?;
    assert_eq!(applied.session.session, 1);
    assert_eq!(applied.bytes, der_sample(1));
    assert!(applied.work_bytes >= applied.bytes.len());
    let mut next_out = 0_usize;
    for m in &applied.payload_mappings {
        let sel = s1.iter().find(|s| s.sample == m.sample).ok_or("sample")?;
        let src_len = m
            .source_range
            .end
            .checked_sub(m.source_range.start)
            .ok_or("rev")?;
        assert_eq!(
            (
                m.source_range.start,
                m.source_range.end,
                m.output_range.start,
                m.output_range.end - m.output_range.start
            ),
            (
                cand.rule.payload_locator.value_offset,
                sel.bytes.len(),
                next_out,
                src_len
            )
        );
        next_out = m.output_range.end;
    }
    assert_eq!(next_out, applied.bytes.len());
    Ok(())
}

#[test]
fn retains_single_session_hypotheses_heldout_contradictions_and_limit_exhaustion() -> TestResult<()>
{
    // 1. Single-session hypothesis makes no held-out claim
    let ok_records = synthetic_sessions(false)?;
    let single_recs: Vec<_> = ok_records
        .iter()
        .filter(|(s, _, _)| *s == 1)
        .cloned()
        .collect();
    let single_rep =
        infer_relational_transform_candidates(&borrow_samples(&single_recs)?, &search_plan())?;
    assert_eq!(
        (
            single_rep.discovery_sessions.len(),
            single_rep.heldout_sessions.len()
        ),
        (1, 0)
    );
    let single_c = find_synthetic_per_record(&single_rep.candidates)?;
    assert_eq!(
        (
            single_c.discovery.status,
            single_c.heldout.status,
            single_c.heldout.checks.len(),
            single_c.status
        ),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::NotEvaluated,
            0,
            RelationalTransformStatus::DiscoveryOnlyHypothesis,
        )
    );

    // 2. Held-out contradiction is retained with falsification details
    let bad_records = synthetic_sessions(true)?;
    let bad_report =
        infer_relational_transform_candidates(&borrow_samples(&bad_records)?, &search_plan())?;
    let cand = find_synthetic_per_record(&bad_report.candidates)?;
    assert_eq!(
        (
            cand.discovery.status,
            cand.heldout.status,
            cand.status,
            cand.heldout.checks.len()
        ),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::Contradicted,
            RelationalTransformStatus::ContradictedByHeldoutSession,
            bad_report.heldout_sessions.len(),
        )
    );
    assert!(cand.heldout.checks.iter().any(|c| {
        c.status == RelationalFitStatus::Contradicted
            && c.session.session == 4
            && c.falsification.is_some()
    }));

    // 3. Candidate limit exhaustion marks search incomplete with omitted candidates
    let mut plan = search_plan();
    plan.limits.max_candidates = 1;
    let limited = infer_relational_transform_candidates(&borrow_samples(&ok_records)?, &plan)?;
    assert_eq!(
        (
            limited.candidates_examined,
            limited.candidate_limit_remaining
        ),
        (1, 0)
    );
    assert!(!limited.search_exhaustive_within_plan && limited.omitted_candidates > 0);
    Ok(())
}

#[test]
fn discovers_disjoint_and_rejects_overlapping_same_message_ranges() -> TestResult<()> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let plan = same_message_plan();
    let report = infer_relational_transform_candidates(&samples, &plan)?;
    let cand = marker_candidates(&report.candidates, SEED_MARKER, 1, 2, PAYLOAD_MARKER, 4)
        .find(|c| {
            c.rule.payload_locator.marker_offset == 3
                && c.rule.counter_reset == RelationalCounterReset::Continuous
                && c.status == RelationalTransformStatus::HeldoutConstraintsSatisfied
        })
        .ok_or("same-message evidence did not retain the disjoint seed and payload rule")?;
    assert_eq!(
        (
            report.discovery_sessions.len(),
            report.heldout_sessions.len()
        ),
        (2, 2)
    );
    assert_eq!(cand.discovery.supported_sessions, report.discovery_sessions);
    assert_eq!(cand.heldout.supported_sessions, report.heldout_sessions);
    let sample_len = samples.first().map_or(0, |s| s.bytes.len());
    assert!(
        report
            .candidates
            .iter()
            .all(|c| candidate_ranges_are_disjoint(&c.rule, sample_len))
    );

    let s1 = session_samples(&samples, 1);
    let applied =
        apply_relational_transform_rule(&s1, &cand.rule, plan.limits, plan.limits.max_work_bytes)?;
    assert_eq!(
        (applied.session.session, applied.bytes.as_slice()),
        (1, der_sample(1).as_slice())
    );
    let first_s = s1.first().ok_or("missing sample")?;
    let [mapping] = applied.payload_mappings.as_slice() else {
        return Err("expected one payload mapping".into());
    };
    assert_eq!(
        (mapping.sample, mapping.source_range, mapping.output_range),
        (
            first_s.sample,
            ByteRange {
                start: 4,
                end: first_s.bytes.len()
            },
            ByteRange {
                start: 0,
                end: applied.bytes.len()
            },
        )
    );

    // Overlapping same-message ranges are never retained
    let ov_records = overlapping_same_message_sessions();
    let ov_samples = borrow_samples(&ov_records)?;
    let mut ov_plan = same_message_plan();
    ov_plan.parser_scope = RelationalParserScope::AcrossSessions;
    ov_plan.limits.max_marker_offset = 2;
    ov_plan.limits.max_locator_offset = 3;
    ov_plan.limits.max_seed_bytes = 2;
    ov_plan.limits.max_candidates = 128;
    let ov_rep = infer_relational_transform_candidates(&ov_samples, &ov_plan)?;
    let ov_len = ov_samples.first().map_or(0, |s| s.bytes.len());
    assert!(ov_rep.candidates_examined > 0);
    assert!(
        ov_rep
            .candidates
            .iter()
            .all(|c| candidate_ranges_are_disjoint(&c.rule, ov_len))
    );
    assert!(
        !marker_candidates(&ov_rep.candidates, SEED_MARKER, 1, 2, PAYLOAD_MARKER, 1).any(|c| c
            .rule
            .seed_locator
            .marker_offset
            == 0
            && c.rule.payload_locator.marker_offset == 2)
    );
    Ok(())
}

#[test]
fn one_byte_order_aliases_dedup_while_counter_resets_stay_distinct() -> TestResult<()> {
    let records = same_message_sessions()?;
    let samples = borrow_samples(&records)?;
    let mut single_plan = same_message_plan();
    single_plan.limits.max_locator_candidates = 8;
    single_plan.limits.max_candidates = 512;
    single_plan.limits.max_retained_candidates = 8;
    single_plan.limits.max_work_bytes = 64 * 1024 * 1024;

    let exact_limit =
        infer_relational_transform_candidates(&samples, &single_plan)?.candidates_examined;
    single_plan.limits.max_candidates = exact_limit;
    let mut both_orders = single_plan.clone();
    both_orders
        .counter_byte_orders
        .push(CounterByteOrder::LittleEndian);

    let single = infer_relational_transform_candidates(&samples, &single_plan)?;
    let both = infer_relational_transform_candidates(&samples, &both_orders)?;
    assert!(single.candidates_examined > 0 && single.candidates_examined == exact_limit);
    assert_eq!(
        (
            both.candidates_examined,
            both.work_bytes,
            both.candidate_limit_remaining,
            single.candidate_limit_remaining,
            both.omitted_candidates,
            both.omitted_candidates_exact,
            both.equivalent_candidate_aliases,
            single.equivalent_candidate_aliases,
            both.search_exhaustive_within_plan,
        ),
        (
            single.candidates_examined,
            single.work_bytes,
            0,
            0,
            single.omitted_candidates,
            single.omitted_candidates_exact,
            single.candidates_examined,
            0,
            single.search_exhaustive_within_plan,
        )
    );
    assert_eq!(
        (&both.candidates, &both.search_limits),
        (&single.candidates, &single.search_limits)
    );
    assert!(both.candidates.len() <= both_orders.limits.max_retained_candidates);
    assert!(
        !both
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );

    // Counter reset strategies stay separate even with one payload per session
    let mut cont_plan = single_plan;
    cont_plan.limits.max_candidates = 512;
    cont_plan.limits.max_retained_candidates = 32;
    let mut both_resets = cont_plan.clone();
    both_resets
        .counter_resets
        .push(RelationalCounterReset::PerRecord);
    let cont = infer_relational_transform_candidates(&samples, &cont_plan)?;
    let resets = infer_relational_transform_candidates(&samples, &both_resets)?;
    assert_eq!(
        (
            resets.candidates_examined,
            resets.work_bytes,
            resets.equivalent_candidate_aliases
        ),
        (cont.candidates_examined * 2, cont.work_bytes * 2, 0)
    );
    for reset in [
        RelationalCounterReset::Continuous,
        RelationalCounterReset::PerRecord,
    ] {
        assert!(
            resets
                .candidates
                .iter()
                .any(|c| c.rule.counter_reset == reset)
        );
    }
    Ok(())
}
