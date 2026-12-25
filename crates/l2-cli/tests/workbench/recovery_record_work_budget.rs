use super::{
    RecoveryExecutionOutcome, RecoveryOmission, RecoveryPlan, finish_executor, normal_policy,
    test_support,
};
use l2_workbench::recovery::{
    EnqueueOutcome, RecoveryCandidateState, RecoveryResource, RecoveryResult, RecoveryTask,
};
use std::error::Error;

type TestResult<T> = Result<T, Box<dyn Error>>;

fn run_exhausted_record_work(
    global_work_limit: Option<usize>,
    record_phase_limit: usize,
) -> TestResult<(u64, RecoveryExecutionOutcome)> {
    let (mut case, input_node_id) = test_support::record_case()?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    if let Some(limit) = global_work_limit {
        policy.resources.max_work_bytes = limit;
    }
    policy.record_phase_work_limit = record_phase_limit;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let task = RecoveryTask::AssembleRecords(test_support::test_schema());
    let enqueue =
        executor
            .coordinator
            .enqueue_nodes(executor.case, &[input_node_id], task.clone())?;
    let candidate_id = match &enqueue {
        EnqueueOutcome::Queued(candidate_id) => *candidate_id,
        _ => return Err("record candidate was not queued".into()),
    };
    executor.record_enqueue(enqueue, &task, &[input_node_id])?;
    assert_eq!(executor.coordinator.pop_next()?, Some(candidate_id));

    let global_remaining_before = executor.coordinator.remaining_work_bytes();
    assert!(!executor.charge_work(candidate_id, &task, &[input_node_id], 1)?);
    let candidate = executor
        .coordinator
        .candidate(candidate_id)
        .ok_or("record candidate is missing")?;
    assert!(matches!(
        candidate.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::WorkBytes,
                limit: 0,
                used: 0,
                requested: 1,
            },
            ..
        }
    ));
    assert_eq!(
        executor.coordinator.remaining_work_bytes(),
        global_remaining_before
    );
    let outcome = finish_executor(executor)?;
    assert_eq!(outcome.resources.work_charged_bytes, 0);
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::AssembleRecords(_),
            input_node_ids,
            resource: RecoveryResource::WorkBytes,
            limit: 0,
            used: 0,
            requested: 1,
        } if input_node_ids == &[input_node_id]
    )));
    Ok((input_node_id, outcome))
}

#[test]
fn record_work_exhaustion_enforces_global_and_phase_budgets() -> TestResult<()> {
    let (_, global) = run_exhausted_record_work(Some(0), 1)?;
    assert_eq!(global.candidate_count, 1);
    assert_eq!(global.resources.work_remaining_bytes, 0);
    assert_eq!(global.resources.max_record_phase_work, 1);
    assert_eq!(global.resources.record_phase_work_charged, 0);
    assert_eq!(global.resources.record_phase_work_remaining, 1);

    let (_, phase) = run_exhausted_record_work(None, 0)?;
    assert!(phase.resources.work_remaining_bytes > 0);
    assert_eq!(phase.resources.max_record_phase_work, 0);
    assert_eq!(phase.resources.record_phase_work_charged, 0);
    assert_eq!(phase.resources.record_phase_work_remaining, 0);
    Ok(())
}
