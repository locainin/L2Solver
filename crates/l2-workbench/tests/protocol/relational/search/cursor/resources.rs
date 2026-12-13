use super::{
    CHECKPOINT_LIMIT, RelationalCursorError, RelationalParserScope, RelationalSearchSession,
    RelationalTransformEvaluationOptions, TestResult, ample_memory, borrow_samples,
    checkpoint_fixture, decode_assessment, output_checkpoint_fixture, search_plan,
    synthetic_sessions,
};
use l2_workbench::{
    job::{MemoryBudget, MemoryClass, MemoryError},
    protocol::RelationalRestoreBudget,
};

#[test]
fn preparation_allowance_is_checked_before_reserving_live_session_memory() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    let required = RelationalSearchSession::preparation_memory_bytes(&samples, &plan)
        .ok_or("preparation bound overflowed")?;
    assert!(required > 0);
    assert!(matches!(
        MemoryBudget::new(required - 1).try_reserve(MemoryClass::Executor, required),
        Err(MemoryError::Limit { .. })
    ));
    let memory = MemoryBudget::new(required);
    let lease = memory.try_reserve(MemoryClass::Executor, required)?;
    let session = RelationalSearchSession::new(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
    )?;
    assert_eq!(memory.snapshot()?.used(MemoryClass::Executor), required);
    drop((session, lease));
    assert_eq!(memory.snapshot()?.used(MemoryClass::Executor), 0);
    plan.limits.max_locator_candidates = usize::MAX;
    assert!(RelationalSearchSession::preparation_memory_bytes(&samples, &plan).is_none());
    Ok(())
}

#[test]
fn retained_output_and_assessment_restore_share_bounded_work_meters() -> TestResult<()> {
    let (records, plan, options, bytes, _encoded_lease) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let memory = ample_memory();
    let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;

    let mut denied = RelationalRestoreBudget::new(0, 100_000);
    assert!(matches!(
        restored.restore_checkpoint(
            &bytes,
            CHECKPOINT_LIMIT,
            &memory,
            &mut denied,
            decode_assessment
        ),
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert_eq!(denied.verification_work_bytes(), 0);

    let mut allowed = RelationalRestoreBudget::new(plan.limits.max_work_bytes, 100_000);
    let (_cursor, _lease) = restored.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut allowed,
        decode_assessment,
    )?;
    assert!(allowed.verification_work_bytes() > 0);
    assert!(allowed.verification_work_bytes() <= plan.limits.max_work_bytes);

    let (records, plan, options, bytes, _lease) = checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut work = RelationalRestoreBudget::new(1, 100_000);
    let mut calls = 0;
    let result = session.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut work,
        |_, _, _, value, budget| {
            calls += 1;
            if !budget.try_charge_verification(1) || !budget.try_charge_verification(1) {
                return Err(RelationalCursorError::RestoreWorkLimit);
            }
            serde_json::from_value::<usize>(value).map_err(RelationalCursorError::Assessment)
        },
    );
    assert!(matches!(
        result,
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert_eq!(
        (
            calls,
            work.verification_work_bytes(),
            work.remaining_verification_work_bytes()
        ),
        (1, 1, 0)
    );
    Ok(())
}
