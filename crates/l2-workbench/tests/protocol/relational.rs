use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationOutcome, ArtifactValidator},
    derivation::{
        CounterByteOrder, CounterWidth, OperandRef, Operation, Recipe, SeedCounterOrder, run,
    },
    job::{Counter, Job},
    protocol::{
        ByteOrder, ByteRange, Direction, MessageContext, RelationalAppliedOutput,
        RelationalCandidateEvaluation, RelationalCandidateEvaluationReport, RelationalCounterReset,
        RelationalEvaluationError, RelationalFalsification, RelationalFitStatus,
        RelationalLengthField, RelationalOperationTemplate, RelationalParserScope,
        RelationalRecordSample, RelationalSearchLimit, RelationalTransformCandidate,
        RelationalTransformEvaluationContext, RelationalTransformEvaluationOptions,
        RelationalTransformLimits, RelationalTransformPlan, RelationalTransformRule,
        RelationalTransformStatus, apply_relational_transform_rule,
        infer_relational_transform_candidates,
        infer_relational_transform_candidates_with_evaluator,
        infer_relational_transform_candidates_with_job,
    },
};
use std::error::Error;

#[path = "relational/search/cursor.rs"]
mod cursor;
#[path = "relational/search/history.rs"]
mod history;

const SEED_MARKER: u8 = 0x31;
const PAYLOAD_MARKER: u8 = 0x82;
const DECOY_MARKER: u8 = 0xee;
const SEED_LENGTH: usize = 8;
type OwnedRecord = (u32, Direction, Vec<u8>);
type TestResult<T> = Result<T, Box<dyn Error>>;

fn session_samples<'a>(
    samples: &[RelationalRecordSample<'a>],
    session: u64,
) -> Vec<RelationalRecordSample<'a>> {
    samples
        .iter()
        .filter(|s| s.context.session == session)
        .cloned()
        .collect()
}

fn marker_candidates(
    candidates: &[RelationalTransformCandidate],
    seed_marker: u8,
    seed_off: usize,
    seed_len: usize,
    payload_marker: u8,
    payload_off: usize,
) -> impl Iterator<Item = &RelationalTransformCandidate> {
    candidates.iter().filter(move |c| {
        c.rule.seed_locator.marker == [seed_marker]
            && c.rule.seed_locator.value_offset == seed_off
            && c.rule.seed_locator.value_length == Some(seed_len)
            && c.rule.payload_locator.marker == [payload_marker]
            && c.rule.payload_locator.value_offset == payload_off
    })
}

fn base_plan(limits: RelationalTransformLimits) -> RelationalTransformPlan {
    RelationalTransformPlan {
        limits,
        parser_scope: RelationalParserScope::EachSession,
        parser_formats: vec![ArtifactValidationFormat::Der],
        counter_widths: vec![CounterWidth::OneByte],
        counter_byte_orders: vec![CounterByteOrder::BigEndian],
        seed_orders: vec![SeedCounterOrder::SeedThenCounter],
        initial_counters: vec![0],
        counter_resets: vec![RelationalCounterReset::Continuous],
    }
}

fn sha256_xor_encrypt(
    bytes: &[u8],
    seed: &[u8],
    initial_counter: u64,
    counter_width: CounterWidth,
    counter_byte_order: CounterByteOrder,
    seed_order: SeedCounterOrder,
) -> TestResult<Vec<u8>> {
    let recipe = Recipe {
        steps: vec![Operation::Sha256CounterXor {
            seed: OperandRef::from(seed.to_vec()),
            initial_counter,
            counter_width,
            counter_byte_order,
            seed_order,
        }],
        constraints: Vec::new(),
    };
    Ok(run(bytes, &recipe)?.output)
}

#[test]
fn learns_replays_and_falsifies_session_relative_seed_and_payload_rules() -> TestResult<()> {
    // 1. Frozen sessions: discovery + held-out support + exact replay mappings
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = search_plan();
    let report = infer_relational_transform_candidates(&samples, &plan)?;
    let cand = marker_candidates(
        &report.candidates,
        SEED_MARKER,
        1,
        SEED_LENGTH,
        PAYLOAD_MARKER,
        1,
    )
    .find(|c| c.rule.counter_reset == RelationalCounterReset::PerRecord)
    .ok_or("no relational rule located each session's own seed and payload bytes")?;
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
            3,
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
        assert_eq!(m.source_range.start, cand.rule.payload_locator.value_offset);
        assert_eq!(m.source_range.end, sel.bytes.len());
        assert_eq!(m.output_range.start, next_out);
        assert_eq!(m.output_range.end - m.output_range.start, src_len);
        next_out = m.output_range.end;
    }
    assert_eq!(next_out, applied.bytes.len());
    Ok(())
}

#[test]
fn retains_a_single_session_hypothesis_without_claiming_heldout_support() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let single_recs = records
        .into_iter()
        .filter(|(s, _, _)| *s == 1)
        .collect::<Vec<_>>();
    let single_rep =
        infer_relational_transform_candidates(&borrow_samples(&single_recs)?, &search_plan())?;
    assert_eq!(
        (
            single_rep.discovery_sessions.len(),
            single_rep.heldout_sessions.len()
        ),
        (1, 0)
    );
    let single_c = marker_candidates(
        &single_rep.candidates,
        SEED_MARKER,
        1,
        SEED_LENGTH,
        PAYLOAD_MARKER,
        1,
    )
    .find(|c| c.rule.counter_reset == RelationalCounterReset::PerRecord)
    .ok_or("single-session hypothesis missing")?;
    assert_eq!(
        single_c.discovery.status,
        RelationalFitStatus::ConstraintsSatisfied
    );
    assert_eq!(single_c.heldout.status, RelationalFitStatus::NotEvaluated);
    assert_eq!(single_c.heldout.checks.len(), 0);
    assert_eq!(
        single_c.status,
        RelationalTransformStatus::DiscoveryOnlyHypothesis
    );
    Ok(())
}

#[test]
fn retains_heldout_contradictions_and_reports_candidate_limit_exhaustion() -> TestResult<()> {
    let bad_records = synthetic_sessions(true)?;
    let bad_samples = borrow_samples(&bad_records)?;
    let bad_report = infer_relational_transform_candidates(&bad_samples, &search_plan())?;
    let cand = bad_report
        .candidates
        .iter()
        .find(|c| {
            c.rule.seed_locator.marker == [SEED_MARKER]
                && c.rule.seed_locator.value_offset == 1
                && c.rule.seed_locator.value_length == Some(SEED_LENGTH)
                && c.rule.payload_locator.marker == [PAYLOAD_MARKER]
                && c.rule.payload_locator.value_offset == 1
                && c.rule.counter_reset == RelationalCounterReset::PerRecord
        })
        .ok_or("the discovery rule was not retained for held-out evaluation")?;
    assert_eq!(
        cand.discovery.status,
        RelationalFitStatus::ConstraintsSatisfied
    );
    assert_eq!(cand.heldout.status, RelationalFitStatus::Contradicted);
    assert_eq!(
        cand.status,
        RelationalTransformStatus::ContradictedByHeldoutSession
    );
    assert!(cand.heldout.checks.iter().any(|c| {
        c.status == RelationalFitStatus::Contradicted
            && c.session.session == 4
            && c.falsification.is_some()
    }));
    assert_eq!(cand.heldout.checks.len(), bad_report.heldout_sessions.len());

    let ok_records = synthetic_sessions(false)?;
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
    let cand = report
        .candidates
        .iter()
        .find(|c| {
            c.rule.seed_locator.marker == [SEED_MARKER]
                && c.rule.seed_locator.value_offset == 1
                && c.rule.seed_locator.value_length == Some(2)
                && c.rule.payload_locator.marker == [PAYLOAD_MARKER]
                && c.rule.payload_locator.marker_offset == 3
                && c.rule.payload_locator.value_offset == 4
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
    assert_eq!(mapping.sample, first_s.sample);
    assert_eq!(
        mapping.source_range,
        ByteRange {
            start: 4,
            end: first_s.bytes.len()
        }
    );
    assert_eq!(
        mapping.output_range,
        ByteRange {
            start: 0,
            end: applied.bytes.len()
        }
    );
    Ok(())
}

#[test]
fn does_not_retain_overlapping_same_message_ranges() -> TestResult<()> {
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
    assert!(!ov_rep.candidates.iter().any(|c| {
        c.rule.seed_locator.marker == [SEED_MARKER]
            && c.rule.seed_locator.marker_offset == 0
            && c.rule.seed_locator.value_offset == 1
            && c.rule.seed_locator.value_length == Some(2)
            && c.rule.payload_locator.marker == [PAYLOAD_MARKER]
            && c.rule.payload_locator.marker_offset == 2
            && c.rule.payload_locator.value_offset == 1
    }));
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
    assert_eq!(both.candidates_examined, single.candidates_examined);
    assert_eq!(both.work_bytes, single.work_bytes);
    assert_eq!(
        (
            both.candidate_limit_remaining,
            single.candidate_limit_remaining
        ),
        (0, 0)
    );
    assert_eq!(both.candidates, single.candidates);
    assert!(both.candidates.len() <= both_orders.limits.max_retained_candidates);
    assert_eq!(
        (both.omitted_candidates, both.omitted_candidates_exact),
        (single.omitted_candidates, single.omitted_candidates_exact)
    );
    assert_eq!(
        (
            both.equivalent_candidate_aliases,
            single.equivalent_candidate_aliases
        ),
        (single.candidates_examined, 0)
    );
    assert_eq!(
        (both.search_exhaustive_within_plan, &both.search_limits),
        (single.search_exhaustive_within_plan, &single.search_limits)
    );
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
    assert_eq!(resets.candidates_examined, cont.candidates_examined * 2);
    assert_eq!(resets.work_bytes, cont.work_bytes * 2);
    assert!(
        resets
            .candidates
            .iter()
            .any(|c| c.rule.counter_reset == RelationalCounterReset::Continuous)
    );
    assert!(
        resets
            .candidates
            .iter()
            .any(|c| c.rule.counter_reset == RelationalCounterReset::PerRecord)
    );
    assert_eq!(resets.equivalent_candidate_aliases, 0);
    Ok(())
}

#[test]
fn length_prefixed_seeds_prioritize_recognize_widths_reject_mutations_and_retain() -> TestResult<()>
{
    let encodings = [
        (CounterWidth::OneByte, ByteOrder::BigEndian),
        (CounterWidth::TwoBytes, ByteOrder::BigEndian),
        (CounterWidth::TwoBytes, ByteOrder::LittleEndian),
        (CounterWidth::FourBytes, ByteOrder::BigEndian),
        (CounterWidth::FourBytes, ByteOrder::LittleEndian),
        (CounterWidth::EightBytes, ByteOrder::BigEndian),
        (CounterWidth::EightBytes, ByteOrder::LittleEndian),
    ];
    for (width, byte_order) in encodings {
        let enc = SeedLengthEncoding { width, byte_order };
        let records = length_prefixed_seed_sessions(enc, None)?;
        let report = infer_relational_transform_candidates(
            &borrow_samples(&records)?,
            &length_prefixed_seed_plan(),
        )?;
        assert_eq!(report.candidates_examined, 1);
        let c = report.candidates.first().ok_or("first candidate missing")?;
        assert_eq!(c.rule.seed_locator.value_offset, 1 + width.byte_length());
        assert_eq!(c.rule.seed_locator.value_length, Some(SEED_LENGTH));
        assert_eq!(
            c.rule.seed_locator.declared_length,
            Some(RelationalLengthField {
                offset: 1,
                width,
                byte_order
            })
        );
        assert_eq!(c.rule.payload_locator.value_offset, 1);
        assert_eq!(
            c.status,
            RelationalTransformStatus::HeldoutConstraintsSatisfied
        );
    }
    Ok(())
}

#[test]
fn length_prefixed_seeds_reject_mutations_and_retain_under_bounded_locators() -> TestResult<()> {
    // Mutated and truncated held-out length prefixes are falsified and rejected on replay
    let one_be = SeedLengthEncoding {
        width: CounterWidth::OneByte,
        byte_order: ByteOrder::BigEndian,
    };
    for mutation in [
        HeldoutPrefixMutation::Changed,
        HeldoutPrefixMutation::Truncated,
    ] {
        let records = length_prefixed_seed_sessions(one_be, Some(mutation))?;
        let samples = borrow_samples(&records)?;
        let plan = length_prefixed_seed_plan();
        let report = infer_relational_transform_candidates(&samples, &plan)?;
        let c = report.candidates.first().ok_or("first candidate missing")?;
        assert_eq!(
            (
                c.rule.seed_locator.value_offset,
                c.rule.seed_locator.declared_length.is_some()
            ),
            (2, true)
        );
        assert_eq!(
            (c.discovery.status, c.heldout.status, c.status),
            (
                RelationalFitStatus::ConstraintsSatisfied,
                RelationalFitStatus::Contradicted,
                RelationalTransformStatus::ContradictedByHeldoutSession,
            )
        );
        let check = c
            .heldout
            .checks
            .iter()
            .find(|ch| ch.session.session == 4)
            .ok_or("session 4 missing")?;
        let expected_obs = match mutation {
            HeldoutPrefixMutation::Changed => Some(u64::try_from(SEED_LENGTH - 1)?),
            HeldoutPrefixMutation::Truncated => None,
        };
        assert_eq!(
            check.falsification,
            Some(RelationalFalsification::SeedLengthMismatch {
                expected: SEED_LENGTH,
                observed: expected_obs
            })
        );
        assert!(
            apply_relational_transform_rule(
                &session_samples(&samples, 4),
                &c.rule,
                plan.limits,
                plan.limits.max_work_bytes
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn bounded_seed_locator_retention_keeps_later_declared_length_evidence() -> TestResult<()> {
    // Bounded locator retention still keeps later declared-length evidence
    let two_be = SeedLengthEncoding {
        width: CounterWidth::TwoBytes,
        byte_order: ByteOrder::BigEndian,
    };
    let records = length_prefixed_seed_sessions(two_be, None)?;
    let mut plan = length_prefixed_seed_plan();
    plan.limits.max_locator_candidates = 8;
    plan.limits.max_candidates = 4096;
    plan.limits.max_retained_candidates = 128;
    let rep = infer_relational_transform_candidates(&borrow_samples(&records)?, &plan)?;
    let kept = marker_candidates(
        &rep.candidates,
        SEED_MARKER,
        3,
        SEED_LENGTH,
        PAYLOAD_MARKER,
        1,
    )
    .find(|c| {
        c.rule.seed_locator.declared_length
            == Some(RelationalLengthField {
                offset: 1,
                width: CounterWidth::TwoBytes,
                byte_order: ByteOrder::BigEndian,
            })
    })
    .ok_or("bounded retention discarded the later length-backed seed locator")?;
    assert_eq!(
        kept.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert!(
        !rep.search_exhaustive_within_plan
            && rep
                .search_limits
                .contains(&RelationalSearchLimit::LocatorCount)
    );
    Ok(())
}

#[test]
fn pair_schedules_reach_late_sparse_and_unaligned_locators_within_budget() -> TestResult<()> {
    // 1. Fair pair schedule reaches later seed before exhausting earlier rows
    let fair_recs = fair_pair_schedule_sessions()?;
    let mut fair_plan = ranked_pair_schedule_plan(1026, 17);
    fair_plan.limits.max_total_bytes = 1024;
    fair_plan.limits.max_locator_offset = 62;
    fair_plan.limits.max_retained_candidates = 64;
    let fair_rep = infer_relational_transform_candidates(&borrow_samples(&fair_recs)?, &fair_plan)?;
    let fair_t = marker_candidates(&fair_rep.candidates, 0x2f, 1, 1, PAYLOAD_MARKER, 1)
        .next()
        .ok_or("fair target missing")?;
    assert_eq!(
        fair_t.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert_eq!(
        fair_rep.candidates_examined,
        fair_plan.limits.max_candidates
    );
    assert!(!fair_rep.search_exhaustive_within_plan && !fair_rep.omitted_candidates_exact);
    assert!(
        fair_rep
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );

    // 2. Sparse relative start cue reaches rank-51 / offset-130 pair
    let sparse_recs = sparse_aligned_rank_pair_schedule_sessions()?;
    let mut sparse_plan = ranked_pair_schedule_plan(1_170, 53);
    sparse_plan.limits.max_locator_offset = 130;
    sparse_plan.limits.max_locator_candidates = 512;
    sparse_plan.limits.max_record_bytes = 256;
    sparse_plan.limits.max_total_bytes = 4_096;
    let sparse_rep =
        infer_relational_transform_candidates(&borrow_samples(&sparse_recs)?, &sparse_plan)?;
    let sparse_t = marker_candidates(&sparse_rep.candidates, 0x43, 130, 1, 0x82, 130)
        .next()
        .ok_or("sparse target missing")?;
    assert_eq!(
        sparse_t.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert_eq!(
        sparse_rep.candidates_examined,
        sparse_plan.limits.max_candidates
    );
    assert!(
        !sparse_rep.search_exhaustive_within_plan
            && sparse_rep
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
    );

    // 3. Unaligned late locator pair remains reachable via fallback
    let un_recs = ranked_pair_schedule_sessions(0x40, 0x4b, 0x92, 7)?;
    let un_plan = ranked_pair_schedule_plan(1_500, 13);
    let un_rep = infer_relational_transform_candidates(&borrow_samples(&un_recs)?, &un_plan)?;
    let un_t = marker_candidates(&un_rep.candidates, 0x4b, 6, 1, 0x92, 7)
        .next()
        .ok_or("unaligned target missing")?;
    assert_eq!(
        un_t.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert_eq!(un_rep.candidates_examined, un_plan.limits.max_candidates);
    assert!(!un_rep.search_exhaustive_within_plan && !un_rep.omitted_candidates_exact);
    Ok(())
}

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
    );
    assert_eq!(report.candidates.len(), plan.limits.max_retained_candidates);
    assert_eq!(
        report.candidate_limit_remaining,
        plan.limits.max_candidates - report.candidates_examined
    );
    assert!(
        report
            .search_limits
            .contains(&RelationalSearchLimit::RetainedCandidates)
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
        let group = report
            .candidates
            .iter()
            .filter(|c| c.rule.seed_locator == *seed && c.rule.payload_locator == *payload)
            .collect::<Vec<_>>();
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
        target.status,
        RelationalTransformStatus::AwaitingAcrossSessionValidation
    );
    assert_eq!(
        wrong.status,
        RelationalTransformStatus::AwaitingAcrossSessionValidation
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
        && matches!(
            candidate.status,
            RelationalTransformStatus::AwaitingAcrossSessionValidation
        );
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
    );
    assert_eq!(
        (rep.candidates.len(), evaluated.evaluations.len()),
        (plan.limits.max_retained_candidates, rep.candidates.len())
    );
    assert!(state.validated_after_unresolved && evaluated.output_capture_complete);
    assert!(evaluated.output_bytes_retained <= options.max_retained_output_bytes);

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
    );
    assert!(capped.evaluations.iter().all(|e| e.outputs.is_none()));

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
    assert!(w_rep.candidates_examined > 0 && w_rep.work_bytes_remaining == 1);
    assert!(!w_rep.search_exhaustive_within_plan && !w_rep.omitted_candidates_exact);
    assert!(
        w_rep
            .search_limits
            .contains(&RelationalSearchLimit::WorkBytes)
    );
    assert!(
        !w_rep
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
            c_rep.omitted_candidates
        ),
        (4, 1, 0, 4)
    );
    assert!(!c_rep.search_exhaustive_within_plan && !c_rep.omitted_candidates_exact);
    assert_eq!(
        c_rep.search_limit,
        Some(RelationalSearchLimit::RetainedCandidates)
    );
    assert!(
        c_rep
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );

    // 3. Incomplete locator search does not become exact after retention omissions
    let mut l_plan = relational_retention_plan();
    l_plan.limits.max_locator_candidates = 8;
    l_plan.limits.max_candidates = 128;
    l_plan.limits.max_retained_candidates = 1;
    let l_rep = infer_relational_transform_candidates(&ret_samples, &l_plan)?;
    assert!(!l_rep.search_exhaustive_within_plan && !l_rep.omitted_candidates_exact);
    assert!(
        l_rep
            .search_limits
            .contains(&RelationalSearchLimit::LocatorCount)
    );
    assert!(
        l_rep
            .search_limits
            .contains(&RelationalSearchLimit::RetainedCandidates)
    );
    Ok(())
}

fn ordered_outputs<'a>(
    discovery: &'a [RelationalAppliedOutput],
    heldout: &'a [RelationalAppliedOutput],
) -> Vec<&'a RelationalAppliedOutput> {
    let mut outputs = discovery.iter().chain(heldout).collect::<Vec<_>>();
    outputs.sort_unstable_by_key(|o| o.session_order);
    outputs
}

fn aggregate_outputs(outputs: &[&RelationalAppliedOutput]) -> TestResult<Vec<u8>> {
    let len = outputs
        .iter()
        .try_fold(0_usize, |acc, o| acc.checked_add(o.bytes.len()))
        .ok_or("overflow")?;
    let mut agg = Vec::with_capacity(len);
    for o in outputs {
        agg.extend_from_slice(&o.bytes);
    }
    Ok(agg)
}

fn payload_output_mappings_are_valid(output: &RelationalAppliedOutput) -> bool {
    let mut expected = 0_usize;
    for m in &output.payload_mappings {
        let Some(src) = m.source_range.end.checked_sub(m.source_range.start) else {
            return false;
        };
        let Some(out) = m.output_range.end.checked_sub(m.output_range.start) else {
            return false;
        };
        if m.sample == 0
            || m.output_range.start != expected
            || out == 0
            || src != out
            || output
                .bytes
                .get(m.output_range.start..m.output_range.end)
                .is_none()
        {
            return false;
        }
        expected = m.output_range.end;
    }
    !output.payload_mappings.is_empty() && expected == output.bytes.len()
}

fn candidate_ranges_are_disjoint(rule: &RelationalTransformRule, sample_len: usize) -> bool {
    let Some(seed_end) = rule
        .seed_locator
        .value_length
        .and_then(|l| rule.seed_locator.value_offset.checked_add(l))
    else {
        return false;
    };
    let payload_end = rule
        .payload_locator
        .value_length
        .and_then(|l| rule.payload_locator.value_offset.checked_add(l))
        .unwrap_or(sample_len);
    seed_end <= rule.payload_locator.value_offset || payload_end <= rule.seed_locator.value_offset
}

fn same_message_plan() -> RelationalTransformPlan {
    base_plan(RelationalTransformLimits {
        max_cohorts: 4,
        max_sessions: 4,
        max_records_per_session: 2,
        max_record_bytes: 128,
        max_total_bytes: 1024,
        max_marker_bytes: 1,
        max_marker_offset: 3,
        max_seed_bytes: 2,
        max_locator_offset: 4,
        max_locator_candidates: 32,
        max_candidates: 256,
        max_retained_candidates: 256,
        max_work_bytes: 1024 * 1024,
    })
}

fn length_prefixed_seed_plan() -> RelationalTransformPlan {
    base_plan(RelationalTransformLimits {
        max_cohorts: 4,
        max_sessions: 4,
        max_records_per_session: 2,
        max_record_bytes: 128,
        max_total_bytes: 1024,
        max_marker_bytes: 1,
        max_marker_offset: 0,
        max_seed_bytes: SEED_LENGTH,
        max_locator_offset: 18,
        max_locator_candidates: 2048,
        max_candidates: 1,
        max_retained_candidates: 4,
        max_work_bytes: 1024 * 1024,
    })
}

fn relational_retention_plan() -> RelationalTransformPlan {
    RelationalTransformPlan {
        parser_scope: RelationalParserScope::AcrossSessions,
        counter_widths: vec![CounterWidth::OneByte, CounterWidth::TwoBytes],
        counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
        seed_orders: vec![
            SeedCounterOrder::SeedThenCounter,
            SeedCounterOrder::CounterThenSeed,
        ],
        counter_resets: vec![
            RelationalCounterReset::Continuous,
            RelationalCounterReset::PerRecord,
        ],
        ..base_plan(RelationalTransformLimits {
            max_cohorts: 4,
            max_sessions: 4,
            max_records_per_session: 1,
            max_record_bytes: 128,
            max_total_bytes: 1024,
            max_marker_bytes: 1,
            max_marker_offset: 0,
            max_seed_bytes: SEED_LENGTH,
            max_locator_offset: 10,
            max_locator_candidates: 2048,
            max_candidates: 30_000,
            max_retained_candidates: 16,
            max_work_bytes: 32 * 1024 * 1024,
        })
    }
}

fn search_plan() -> RelationalTransformPlan {
    RelationalTransformPlan {
        counter_widths: vec![
            CounterWidth::OneByte,
            CounterWidth::TwoBytes,
            CounterWidth::EightBytes,
        ],
        counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
        seed_orders: vec![
            SeedCounterOrder::SeedThenCounter,
            SeedCounterOrder::CounterThenSeed,
        ],
        initial_counters: vec![0, 1, 3],
        counter_resets: vec![
            RelationalCounterReset::Continuous,
            RelationalCounterReset::PerRecord,
        ],
        ..base_plan(RelationalTransformLimits {
            max_cohorts: 8,
            max_sessions: 8,
            max_records_per_session: 16,
            max_record_bytes: 256,
            max_total_bytes: 16 * 1024,
            max_marker_bytes: 1,
            max_marker_offset: 0,
            max_seed_bytes: SEED_LENGTH,
            max_locator_offset: 4,
            max_locator_candidates: 2_000,
            max_candidates: 20_000,
            max_retained_candidates: 256,
            max_work_bytes: 32 * 1024 * 1024,
        })
    }
}

fn ranked_pair_schedule_plan(
    max_candidates: usize,
    records_per_session: usize,
) -> RelationalTransformPlan {
    RelationalTransformPlan {
        seed_orders: vec![
            SeedCounterOrder::CounterThenSeed,
            SeedCounterOrder::SeedThenCounter,
        ],
        counter_resets: vec![RelationalCounterReset::PerRecord],
        ..base_plan(RelationalTransformLimits {
            max_cohorts: 1,
            max_sessions: 4,
            max_records_per_session: records_per_session,
            max_record_bytes: 128,
            max_total_bytes: 2_048,
            max_marker_bytes: 1,
            max_marker_offset: 0,
            max_seed_bytes: 1,
            max_locator_offset: 10,
            max_locator_candidates: 256,
            max_candidates,
            max_retained_candidates: 512,
            max_work_bytes: 16 * 1024 * 1024,
        })
    }
}

fn relational_retention_sessions() -> TestResult<Vec<OwnedRecord>> {
    let plaintext = der_sample(1);
    let boundaries = [15_usize, 30, 45, plaintext.len()];
    let mut records = Vec::new();
    let mut start = 0_usize;
    for session in 1_u8..=4 {
        let end = *boundaries
            .get(usize::from(session - 1))
            .ok_or("missing boundary")?;
        let chunk = plaintext.get(start..end).ok_or("invalid chunk")?;
        start = end;
        let seed: Vec<u8> = (0_u8..u8::try_from(SEED_LENGTH)?)
            .map(|i| session.wrapping_mul(31).wrapping_add(i.wrapping_mul(23)))
            .collect();
        let ct = encrypt_continuous(chunk, &seed)?;
        let mut msg = vec![u8::try_from(SEED_LENGTH)?];
        msg.extend_from_slice(&seed);
        msg.push(DECOY_MARKER);
        msg.extend_from_slice(&ct);
        records.push((u32::from(session), Direction::FirstToSecond, msg));
    }
    Ok(records)
}

fn is_target_retention_rule(c: &RelationalTransformCandidate, payload_offset: usize) -> bool {
    let RelationalOperationTemplate::Sha256CounterXor(op) = c.rule.operation;
    c.rule.seed_locator.value_offset == 1
        && c.rule.seed_locator.value_length == Some(SEED_LENGTH)
        && c.rule.seed_locator.declared_length.is_some()
        && c.rule.payload_locator.value_offset == payload_offset
        && c.rule.counter_reset == RelationalCounterReset::Continuous
        && op.initial_counter == 0
        && op.counter_width == CounterWidth::OneByte
        && op.counter_byte_order == CounterByteOrder::BigEndian
        && op.seed_order == SeedCounterOrder::SeedThenCounter
}

fn aggregate_rule_output(
    samples: &[RelationalRecordSample<'_>],
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> TestResult<Vec<u8>> {
    let mut outputs = Vec::new();
    for session in 1..=4 {
        let out = apply_relational_transform_rule(
            &session_samples(samples, session),
            rule,
            limits,
            limits.max_work_bytes,
        )?;
        outputs.push((out.session_order, out.bytes));
    }
    outputs.sort_unstable_by_key(|(o, _)| *o);
    let len = outputs
        .iter()
        .try_fold(0_usize, |acc, (_, b)| acc.checked_add(b.len()))
        .ok_or("overflow")?;
    let mut agg = Vec::with_capacity(len);
    for (_, b) in outputs {
        agg.extend_from_slice(&b);
    }
    Ok(agg)
}

fn validates_exact_der(bytes: &[u8]) -> bool {
    matches!(
        ArtifactValidator::default().validate_as(ArtifactValidationFormat::Der, bytes),
        ArtifactValidationOutcome::Validated { range, .. } if range.offset == 0 && range.length == bytes.len()
    )
}

#[derive(Clone, Copy)]
enum HeldoutPrefixMutation {
    Changed,
    Truncated,
}

#[derive(Clone, Copy)]
struct SeedLengthEncoding {
    width: CounterWidth,
    byte_order: ByteOrder,
}

fn encode_seed_length(length: usize, enc: SeedLengthEncoding) -> TestResult<Vec<u8>> {
    let length = u64::try_from(length)?;
    let bytes = match enc.byte_order {
        ByteOrder::BigEndian => length.to_be_bytes(),
        ByteOrder::LittleEndian => length.to_le_bytes(),
    };
    let w = enc.width.byte_length();
    let slice = match enc.byte_order {
        ByteOrder::BigEndian => bytes.get(8 - w..),
        ByteOrder::LittleEndian => bytes.get(..w),
    }
    .ok_or("invalid width")?;
    Ok(slice.to_vec())
}

fn session_noise(session: u8) -> Vec<u8> {
    let mut state = u32::from(session).wrapping_mul(0x9e37_79b9);
    (0..16)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            u8::try_from((state & 0xff) | 0x20).unwrap_or(0x20)
        })
        .collect()
}

fn length_prefixed_seed_sessions(
    enc: SeedLengthEncoding,
    mutation: Option<HeldoutPrefixMutation>,
) -> TestResult<Vec<OwnedRecord>> {
    let mut records = Vec::new();
    for s in 1_u8..=4 {
        let seed: Vec<u8> = (0_u8..u8::try_from(SEED_LENGTH)?)
            .map(|i| s.wrapping_mul(37).wrapping_add(i.wrapping_mul(19)))
            .collect();
        let mut msg = vec![SEED_MARKER];
        msg.extend(encode_seed_length(SEED_LENGTH, enc)?);
        msg.extend_from_slice(&seed);
        msg.extend(session_noise(s));
        let payload = tagged(PAYLOAD_MARKER, &encrypt_continuous(&der_sample(s), &seed)?);
        if s == 4 {
            match mutation {
                Some(HeldoutPrefixMutation::Changed) => {
                    let changed = encode_seed_length(SEED_LENGTH - 1, enc)?;
                    if let Some(p) = msg.get_mut(1..1 + enc.width.byte_length()) {
                        p.copy_from_slice(&changed);
                    }
                }
                Some(HeldoutPrefixMutation::Truncated) => msg.truncate(1),
                None => {}
            }
        }
        records.push((u32::from(s), Direction::FirstToSecond, msg));
        records.push((u32::from(s), Direction::SecondToFirst, payload));
    }
    Ok(records)
}

fn same_message_sessions() -> TestResult<Vec<OwnedRecord>> {
    (1_u8..=4)
        .map(|s| {
            let seed = [
                s.wrapping_mul(17).wrapping_add(3),
                s.wrapping_mul(29).wrapping_add(11),
            ];
            let ct = encrypt_continuous(&der_sample(s), &seed)?;
            let mut msg = Vec::with_capacity(4 + ct.len());
            msg.push(SEED_MARKER);
            msg.extend_from_slice(&seed);
            msg.push(PAYLOAD_MARKER);
            msg.extend_from_slice(&ct);
            Ok((u32::from(s), Direction::FirstToSecond, msg))
        })
        .collect()
}

fn overlapping_same_message_sessions() -> Vec<OwnedRecord> {
    (1_u8..=4)
        .map(|s| {
            (
                u32::from(s),
                Direction::FirstToSecond,
                vec![SEED_MARKER, s, PAYLOAD_MARKER, 0x41, 0x42],
            )
        })
        .collect()
}

fn synthetic_sessions(corrupt_last_heldout: bool) -> TestResult<Vec<OwnedRecord>> {
    let mut owned = Vec::<OwnedRecord>::new();
    for sn in 1_u8..=4 {
        let session = u32::from(sn);
        let seed: Vec<u8> = (0_u8..u8::try_from(SEED_LENGTH)?)
            .map(|i| sn.wrapping_mul(17).wrapping_add(i.wrapping_mul(29)))
            .collect();
        let split = match session {
            1 => [19, 43],
            2 => [7, 37],
            3 => [31, 52],
            _ => [13, 46],
        };
        let ct = encrypt_per_record(&der_sample(sn), &seed, split)?;
        let mut chunks = [
            ct.get(..split[0]).ok_or("split 0")?.to_vec(),
            ct.get(split[0]..split[1]).ok_or("split 1")?.to_vec(),
            ct.get(split[1]..).ok_or("split 2")?.to_vec(),
        ];
        if corrupt_last_heldout
            && session == 4
            && let Some(b) = chunks.first_mut().and_then(|chunk| chunk.first_mut())
        {
            *b ^= 0x04;
        }
        let [p0, p1, p2] = chunks.map(|c| tagged(PAYLOAD_MARKER, &c));
        let seed_rec = tagged(SEED_MARKER, &seed);
        let decoy = tagged(DECOY_MARKER, &[sn, 0x55, 0xaa]);
        let (f2s, s2f) = (Direction::FirstToSecond, Direction::SecondToFirst);
        if session % 2 == 0 {
            owned.extend([
                (session, f2s, seed_rec),
                (session, s2f, p0),
                (session, f2s, decoy),
            ]);
        } else {
            owned.extend([
                (session, s2f, p0),
                (session, f2s, decoy),
                (session, f2s, seed_rec),
            ]);
        }
        owned.extend([(session, s2f, p1), (session, s2f, p2)]);
    }
    Ok(owned)
}

fn borrow_samples(records: &[OwnedRecord]) -> TestResult<Vec<RelationalRecordSample<'_>>> {
    records
        .iter()
        .enumerate()
        .map(|(i, (session, direction, bytes))| {
            Ok(RelationalRecordSample {
                sample: u64::try_from(i + 1)?,
                context: MessageContext {
                    source: "synthetic-source".to_owned(),
                    scope: "synthetic-scope".to_owned(),
                    session: u64::from(*session),
                    direction: *direction,
                },
                session_order: u64::from(*session),
                bytes,
            })
        })
        .collect()
}

fn fair_pair_schedule_sessions() -> TestResult<Vec<OwnedRecord>> {
    let mut records = Vec::new();
    for sn in 1_u8..=4 {
        let s = u32::from(sn);
        for m in 0x20_u8..=0x2f {
            records.push((s, Direction::FirstToSecond, vec![m, m.wrapping_add(sn)]));
        }
        let ct = encrypt_continuous(&der_sample(sn), &[0x2f_u8.wrapping_add(sn)])?;
        records.push((s, Direction::SecondToFirst, tagged(PAYLOAD_MARKER, &ct)));
    }
    Ok(records)
}

fn ranked_pair_schedule_sessions(
    first_seed: u8,
    target_seed_marker: u8,
    payload_marker: u8,
    payload_off: usize,
) -> TestResult<Vec<OwnedRecord>> {
    let pad = payload_off
        .checked_sub(1)
        .ok_or("payload offset must follow marker")?;
    let mut records = Vec::new();
    for sn in 1_u8..=4 {
        let s = u32::from(sn);
        let target = target_seed_marker.wrapping_add(sn);
        for m in first_seed..=target_seed_marker {
            let msg = if m == target_seed_marker {
                vec![m, 0x55, 0x55, 0x55, 0x55, 0x55, target]
            } else {
                vec![m, m.wrapping_add(sn)]
            };
            records.push((s, Direction::FirstToSecond, msg));
        }
        let ct = encrypt_continuous(&der_sample(sn), &[target])?;
        let mut payload = Vec::with_capacity(payload_off + ct.len());
        payload.push(payload_marker);
        payload.extend(std::iter::repeat_n(0x55, pad));
        payload.extend_from_slice(&ct);
        records.push((s, Direction::SecondToFirst, payload));
    }
    Ok(records)
}

fn sparse_aligned_rank_pair_schedule_sessions() -> TestResult<Vec<OwnedRecord>> {
    let mut records = Vec::new();
    for sn in 1_u8..=4 {
        let s = u32::from(sn);
        let target = 0x43_u8.wrapping_add(sn);
        for m in 0x10_u8..=0x42 {
            records.push((s, Direction::FirstToSecond, vec![m, m.wrapping_add(sn)]));
        }
        let mut seed_msg = vec![0x55; 131];
        if let Some(first) = seed_msg.first_mut() {
            *first = 0x43;
        }
        if let Some(last) = seed_msg.get_mut(130) {
            *last = target;
        }
        records.push((s, Direction::FirstToSecond, seed_msg));

        let ct = encrypt_continuous(&der_sample(sn), &[target])?;
        let mut payload = vec![0x55; 130 + ct.len()];
        if let Some(first) = payload.first_mut() {
            *first = 0x82;
        }
        if let Some(tail) = payload.get_mut(130..) {
            tail.copy_from_slice(&ct);
        }
        records.push((s, Direction::SecondToFirst, payload));
    }
    Ok(records)
}

fn tagged(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(body.len() + 1);
    record.push(marker);
    record.extend_from_slice(body);
    record
}

fn der_sample(session: u8) -> Vec<u8> {
    let mut bytes = vec![0x04, 60];
    bytes.extend((0_u8..60).map(|i| session.wrapping_add(i.wrapping_mul(13))));
    bytes
}

fn encrypt_per_record(bytes: &[u8], seed: &[u8], splits: [usize; 2]) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in [
        bytes.get(..splits[0]).ok_or("split 0")?,
        bytes.get(splits[0]..splits[1]).ok_or("split 1")?,
        bytes.get(splits[1]..).ok_or("split 2")?,
    ] {
        out.extend_from_slice(&sha256_xor_encrypt(
            chunk,
            seed,
            3,
            CounterWidth::EightBytes,
            CounterByteOrder::LittleEndian,
            SeedCounterOrder::CounterThenSeed,
        )?);
    }
    Ok(out)
}

fn encrypt_continuous(bytes: &[u8], seed: &[u8]) -> TestResult<Vec<u8>> {
    sha256_xor_encrypt(
        bytes,
        seed,
        0,
        CounterWidth::OneByte,
        CounterByteOrder::BigEndian,
        SeedCounterOrder::SeedThenCounter,
    )
}
