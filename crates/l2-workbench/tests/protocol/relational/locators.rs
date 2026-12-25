use super::fixtures::{
    HeldoutPrefixMutation, OwnedRecord, PAYLOAD_MARKER, SEED_LENGTH, SEED_MARKER,
    SeedLengthEncoding, borrow_samples, length_prefixed_seed_plan, length_prefixed_seed_sessions,
    marker_candidates, padded_pair_schedule_sessions, ranked_pair_schedule_plan, session_samples,
};
use crate::support::TestResult;
use l2_workbench::{
    derivation::CounterWidth,
    protocol::{
        ByteOrder, RelationalFalsification, RelationalFitStatus, RelationalLengthField,
        RelationalSearchLimit, RelationalTransformPlan, RelationalTransformStatus,
        apply_relational_transform_rule, infer_relational_transform_candidates,
    },
};

#[test]
fn length_prefixed_seeds_recognize_widths_reject_mutations_and_retain_under_bounds()
-> TestResult<()> {
    // 1. All supported integer widths and byte orders are prioritized first
    for (width, byte_order) in [
        (CounterWidth::OneByte, ByteOrder::BigEndian),
        (CounterWidth::TwoBytes, ByteOrder::BigEndian),
        (CounterWidth::TwoBytes, ByteOrder::LittleEndian),
        (CounterWidth::FourBytes, ByteOrder::BigEndian),
        (CounterWidth::FourBytes, ByteOrder::LittleEndian),
        (CounterWidth::EightBytes, ByteOrder::BigEndian),
        (CounterWidth::EightBytes, ByteOrder::LittleEndian),
    ] {
        let enc = SeedLengthEncoding { width, byte_order };
        let records = length_prefixed_seed_sessions(enc, None)?;
        let report = infer_relational_transform_candidates(
            &borrow_samples(&records)?,
            &length_prefixed_seed_plan(),
        )?;
        assert_eq!(report.candidates_examined, 1);
        let c = report.candidates.first().ok_or("first candidate missing")?;
        assert_eq!(
            (
                c.rule.seed_locator.value_offset,
                c.rule.seed_locator.value_length,
                c.rule.seed_locator.declared_length,
                c.rule.payload_locator.value_offset,
                c.status,
            ),
            (
                1 + width.byte_length(),
                Some(SEED_LENGTH),
                Some(RelationalLengthField {
                    offset: 1,
                    width,
                    byte_order
                }),
                1,
                RelationalTransformStatus::HeldoutConstraintsSatisfied,
            )
        );
    }
    Ok(())
}

#[test]
fn mutated_and_truncated_heldout_length_prefixes_are_falsified() -> TestResult<()> {
    // 2. Mutated and truncated held-out length prefixes are falsified and rejected on replay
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
                c.rule.seed_locator.declared_length.is_some(),
                c.discovery.status,
                c.heldout.status,
                c.status,
            ),
            (
                2,
                true,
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
        let observed = match mutation {
            HeldoutPrefixMutation::Changed => Some(u64::try_from(SEED_LENGTH - 1)?),
            HeldoutPrefixMutation::Truncated => None,
        };
        assert_eq!(
            check.falsification,
            Some(RelationalFalsification::SeedLengthMismatch {
                expected: SEED_LENGTH,
                observed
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
fn bounded_locator_retention_keeps_later_declared_length_evidence() -> TestResult<()> {
    // 3. Bounded locator retention still keeps later declared-length evidence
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

fn assert_budgeted_pair_hit(
    records: &[OwnedRecord],
    plan: &RelationalTransformPlan,
    target: (u8, usize, u8, usize),
    check_limit: bool,
    check_inexact: bool,
) -> TestResult<()> {
    let rep = infer_relational_transform_candidates(&borrow_samples(records)?, plan)?;
    let hit = marker_candidates(&rep.candidates, target.0, target.1, 1, target.2, target.3)
        .next()
        .ok_or("expected budgeted pair target missing")?;
    assert_eq!(
        hit.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert_eq!(rep.candidates_examined, plan.limits.max_candidates);
    assert!(!rep.search_exhaustive_within_plan);
    if check_inexact {
        assert!(!rep.omitted_candidates_exact);
    }
    if check_limit {
        assert!(
            rep.search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
        );
    }
    Ok(())
}

#[test]
fn pair_schedules_reach_late_sparse_and_unaligned_locators_within_budget() -> TestResult<()> {
    // 1. Fair pair schedule reaches later seed before exhausting earlier rows
    let fair_recs = padded_pair_schedule_sessions(0x20, 0x2f, 1, PAYLOAD_MARKER, 1)?;
    let mut fair_plan = ranked_pair_schedule_plan(1026, 17);
    fair_plan.limits.max_total_bytes = 1024;
    fair_plan.limits.max_locator_offset = 62;
    fair_plan.limits.max_retained_candidates = 64;
    assert_budgeted_pair_hit(
        &fair_recs,
        &fair_plan,
        (0x2f, 1, PAYLOAD_MARKER, 1),
        true,
        true,
    )?;

    // 2. Sparse relative start cue reaches rank-51 / offset-130 pair
    let sparse_recs = padded_pair_schedule_sessions(0x10, 0x43, 130, 0x82, 130)?;
    let mut sparse_plan = ranked_pair_schedule_plan(1_170, 53);
    sparse_plan.limits.max_locator_offset = 130;
    sparse_plan.limits.max_locator_candidates = 512;
    sparse_plan.limits.max_record_bytes = 256;
    sparse_plan.limits.max_total_bytes = 4_096;
    assert_budgeted_pair_hit(
        &sparse_recs,
        &sparse_plan,
        (0x43, 130, 0x82, 130),
        true,
        false,
    )?;

    // 3. Unaligned late locator pair remains reachable via fallback
    let un_recs = padded_pair_schedule_sessions(0x40, 0x4b, 6, 0x92, 7)?;
    let un_plan = ranked_pair_schedule_plan(1_500, 13);
    assert_budgeted_pair_hit(&un_recs, &un_plan, (0x4b, 6, 0x92, 7), false, true)
}
