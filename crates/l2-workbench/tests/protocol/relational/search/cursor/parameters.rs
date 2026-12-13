use super::{
    Job, RelationalCursorError, RelationalParserScope, RelationalReplayHistory,
    RelationalRestoreBudget, RelationalSearchSession, RelationalSearchStep,
    RelationalTransformEvaluationOptions, TestResult, across_plan, borrow_samples,
    checkpoint_fixture, evaluate,
};
use l2_workbench::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    protocol::{
        Direction, RelationalCounterReset, RelationalOperationTemplate, RelationalTransformRule,
        validate_relational_producer_parameters,
    },
};
use std::convert::Infallible;

fn candidate_rule(bytes: &[u8]) -> TestResult<RelationalTransformRule> {
    let checkpoint: serde_json::Value = serde_json::from_slice(bytes)?;
    let rule = checkpoint
        .pointer("/payload/search/candidates/0/candidate/rule")
        .ok_or("fixture has no candidate rule")?
        .clone();
    Ok(serde_json::from_value(rule)?)
}

fn set_op(
    rule: &mut RelationalTransformRule,
    f: impl FnOnce(&mut l2_workbench::protocol::RelationalSha256CounterXor),
) {
    let RelationalOperationTemplate::Sha256CounterXor(ref mut op) = rule.operation;
    f(op);
}

#[test]
fn history_hits_can_reach_valid_parameters_past_the_ranking_window() -> TestResult<()> {
    let mut records = Vec::new();
    for session in 1_u8..=4 {
        for (dir, marker) in [
            (Direction::FirstToSecond, 0x31),
            (Direction::SecondToFirst, 0x82),
        ] {
            let mut bytes = vec![marker, session];
            bytes.resize(64, 0x77);
            records.push((u32::from(session), dir, bytes));
        }
    }
    let samples = borrow_samples(&records)?;
    let mut plan = across_plan(1, None);
    plan.limits.max_locator_candidates = 2;
    plan.limits.max_locator_offset = 1;
    plan.limits.max_seed_bytes = 1;
    plan.counter_widths = vec![CounterWidth::OneByte];
    plan.counter_byte_orders = vec![CounterByteOrder::BigEndian];
    plan.seed_orders = vec![SeedCounterOrder::SeedThenCounter];
    plan.counter_resets = vec![RelationalCounterReset::Continuous];
    plan.initial_counters = vec![255, 0];
    let options = RelationalTransformEvaluationOptions::default();
    let mut history = RelationalReplayHistory::new(256 * 1024);
    let mut retained = None;

    // The first parameter exhausts its counter; later runs reuse those exact rejections
    for _ in 0..16 {
        let mut session =
            RelationalSearchSession::new(&samples, &plan, None, options, Some(&mut history))?;
        let mut cursor = None;
        for _ in 0..128 {
            let step = session.step(cursor, 16, |_, candidate, _, _| {
                retained = Some(candidate.rule.clone());
                Ok::<_, Infallible>(evaluate(candidate))
            })?;
            match step {
                RelationalSearchStep::Paused(saved) if retained.is_none() => cursor = Some(saved),
                RelationalSearchStep::Complete(_) | RelationalSearchStep::Paused(_) => break,
            }
        }
        if retained.is_some() {
            break;
        }
    }
    let rule = retained.ok_or("history reuse never reached the later parameter")?;
    let RelationalOperationTemplate::Sha256CounterXor(op) = rule.operation;
    assert_eq!(op.initial_counter, 0);
    assert!(history.is_complete());
    let mut work = RelationalRestoreBudget::new(1024, 0);
    validate_relational_producer_parameters(&plan, &rule, None, &mut work)?;
    assert!(work.verification_work_bytes() > 0);
    Ok(())
}

#[test]
fn producer_parameter_validation_accepts_allowed_and_rejects_incompatible_rules() -> TestResult<()>
{
    let (_, mut plan, _, bytes, _lease) = checkpoint_fixture()?;
    let base_rule = candidate_rule(&bytes)?;

    // 1. Allowed parameters beyond the ranking window are accepted
    let mut wide_plan = plan.clone();
    wide_plan.limits.max_candidates = 1;
    wide_plan.counter_widths = vec![CounterWidth::EightBytes];
    wide_plan.counter_byte_orders = vec![CounterByteOrder::BigEndian];
    wide_plan.seed_orders = vec![SeedCounterOrder::SeedThenCounter];
    wide_plan.counter_resets = vec![RelationalCounterReset::Continuous];
    wide_plan.initial_counters = vec![0, 1];
    let mut wide_rule = base_rule.clone();
    set_op(&mut wide_rule, |op| {
        op.counter_width = CounterWidth::EightBytes;
        op.counter_byte_order = CounterByteOrder::BigEndian;
        op.seed_order = SeedCounterOrder::SeedThenCounter;
        op.initial_counter = 1;
    });
    wide_rule.counter_reset = RelationalCounterReset::Continuous;
    let mut work = RelationalRestoreBudget::new(1024, 0);
    validate_relational_producer_parameters(&wide_plan, &wide_rule, None, &mut work)?;
    assert!(work.verification_work_bytes() > 0);

    // 2. Incompatible parameters are rejected and consume verification work
    plan.counter_widths = vec![CounterWidth::OneByte];
    plan.counter_byte_orders = vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian];
    plan.seed_orders = vec![SeedCounterOrder::SeedThenCounter];
    plan.counter_resets = vec![RelationalCounterReset::Continuous];
    plan.initial_counters = vec![0, 256];
    plan.parser_formats = vec![ArtifactValidationFormat::Der];
    let mut valid = base_rule;
    set_op(&mut valid, |op| {
        op.counter_width = CounterWidth::OneByte;
        op.counter_byte_order = CounterByteOrder::BigEndian;
        op.seed_order = SeedCounterOrder::SeedThenCounter;
        op.initial_counter = 0;
    });
    valid.counter_reset = RelationalCounterReset::Continuous;
    valid.parser_format = ArtifactValidationFormat::Der;
    let mut work = RelationalRestoreBudget::new(10_000, 0);
    validate_relational_producer_parameters(&plan, &valid, None, &mut work)?;

    let mutators: [fn(&mut RelationalTransformRule); 8] = [
        |r| r.parser_scope = RelationalParserScope::EachSession,
        |r| r.parser_format = ArtifactValidationFormat::Png,
        |r| r.counter_reset = RelationalCounterReset::PerRecord,
        |r| set_op(r, |op| op.counter_width = CounterWidth::TwoBytes),
        |r| {
            set_op(r, |op| {
                op.counter_byte_order = CounterByteOrder::LittleEndian;
            });
        },
        |r| set_op(r, |op| op.seed_order = SeedCounterOrder::CounterThenSeed),
        |r| set_op(r, |op| op.initial_counter = 1),
        |r| set_op(r, |op| op.initial_counter = 256),
    ];
    for mutate in mutators {
        let mut wrong = valid.clone();
        mutate(&mut wrong);
        let before = work.verification_work_bytes();
        assert!(matches!(
            validate_relational_producer_parameters(&plan, &wrong, None, &mut work),
            Err(RelationalCursorError::InvalidCheckpoint)
        ));
        assert!(work.verification_work_bytes() > before);
    }
    Ok(())
}

#[test]
fn producer_validation_respects_work_cancellation_and_invalid_plans() -> TestResult<()> {
    let (_, mut plan, _, bytes, _lease) = checkpoint_fixture()?;
    let mut rule = candidate_rule(&bytes)?;
    let job = Job::new("parameter validation");

    let mut denied = RelationalRestoreBudget::new(0, 0);
    assert!(matches!(
        validate_relational_producer_parameters(&plan, &rule, Some(&job), &mut denied),
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert_eq!(denied.verification_work_bytes(), 0);

    job.request_cancel();
    let mut cancelled = RelationalRestoreBudget::new(10_000, 0);
    assert!(matches!(
        validate_relational_producer_parameters(&plan, &rule, Some(&job), &mut cancelled),
        Err(RelationalCursorError::Search(_))
    ));
    assert_eq!(cancelled.verification_work_bytes(), 0);

    let mut work = RelationalRestoreBudget::new(10_000, 0);
    plan.initial_counters = vec![0, 0];
    assert!(matches!(
        validate_relational_producer_parameters(&plan, &rule, None, &mut work),
        Err(RelationalCursorError::Search(_))
    ));
    let charged = work.verification_work_bytes();
    assert!(charged > 0);
    plan.initial_counters = vec![0];
    plan.parser_scope = RelationalParserScope::EachSession;
    rule.parser_scope = RelationalParserScope::EachSession;
    assert!(matches!(
        validate_relational_producer_parameters(&plan, &rule, None, &mut work),
        Err(RelationalCursorError::Search(_))
    ));
    assert!(work.verification_work_bytes() > charged);
    Ok(())
}
