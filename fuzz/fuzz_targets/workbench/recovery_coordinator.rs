use super::support::{add_bytes_node, add_derived_edge, fail, recovery_policy, require};
use l2_workbench::{
    evidence::Case,
    recovery::{
        EnqueueOutcome, RecoveryCoordinator, RecoveryError, RecoveryResource,
        RecoveryResourcePolicy, RecoveryResult, RecoveryTask,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoordinatorObservation {
    queued: EnqueueOutcome,
    merged: EnqueueOutcome,
    cycle: EnqueueOutcome,
    candidates_after_merge: usize,
    candidates_after_cycle: usize,
    origins_after_merge: usize,
    charged_work: usize,
    rejected_other_case: bool,
    contextual_first: EnqueueOutcome,
    contextual_repeat: EnqueueOutcome,
    contextual_alias: EnqueueOutcome,
    contextual_candidate_count: usize,
}

pub(super) fn exercise(input: &[u8]) {
    let first = coordinator_observation(input);
    let second = coordinator_observation(input);
    require(first == second);
}

fn coordinator_observation(input: &[u8]) -> CoordinatorObservation {
    let mut case = Case::new();
    let bytes = input.get(..input.len().min(64)).unwrap_or_default();
    let first_node = add_bytes_node(&mut case, "recovery_input", bytes);
    let alias_node = add_bytes_node(&mut case, "recovery_input", bytes);
    let policy = recovery_policy(bytes.len());
    let mut coordinator = RecoveryCoordinator::new(policy);
    let task = RecoveryTask::StructuralValidation;
    let Ok(queued @ EnqueueOutcome::Queued(candidate_id)) =
        coordinator.enqueue(&case, first_node, task.clone())
    else {
        fail();
    };
    let merged = match coordinator.enqueue(&case, alias_node, task) {
        Ok(outcome @ EnqueueOutcome::Merged(id)) if id == candidate_id => outcome,
        _ => fail(),
    };
    require(coordinator.candidate_count() == 1);

    let Some(candidate) = coordinator.candidate(candidate_id) else {
        fail();
    };
    let Some(input) = candidate.inputs().first() else {
        fail();
    };
    require(input.origin_node_ids().contains(&first_node));
    require(input.origin_node_ids().contains(&alias_node));
    let origins_after_merge = input.origin_node_ids().len();
    let Ok(input_blob) = coordinator.input_blob(&case, candidate_id) else {
        fail();
    };
    require(input_blob.bytes.as_slice() == bytes);

    match coordinator.pop_next() {
        Ok(Some(id)) if id == candidate_id => {}
        _ => fail(),
    }
    if coordinator
        .finish(&case, candidate_id, RecoveryResult::Unsupported)
        .is_err()
    {
        fail();
    }
    require(matches!(coordinator.pop_next(), Ok(None)));

    let (rejected_other_case, charged) =
        check_case_identity_and_work_budget(&mut coordinator, policy, bytes);

    let (cycle, candidates_after_cycle) = exercise_cycle(bytes);
    let (contextual_first, contextual_repeat, contextual_alias, contextual_candidate_count) =
        exercise_context_identity(bytes);
    CoordinatorObservation {
        queued,
        merged,
        cycle,
        candidates_after_merge: coordinator.candidate_count(),
        candidates_after_cycle,
        origins_after_merge,
        charged_work: charged,
        rejected_other_case,
        contextual_first,
        contextual_repeat,
        contextual_alias,
        contextual_candidate_count,
    }
}

fn check_case_identity_and_work_budget(
    coordinator: &mut RecoveryCoordinator,
    policy: RecoveryResourcePolicy,
    bytes: &[u8],
) -> (bool, usize) {
    let mut other_case = Case::new();
    let other_node = add_bytes_node(&mut other_case, "recovery_input", bytes);
    let rejected_other_case = matches!(
        coordinator.enqueue(&other_case, other_node, RecoveryTask::StructuralValidation),
        Err(RecoveryError::DifferentCase)
    );
    require(rejected_other_case);

    let l2_workbench::recovery::BudgetCheck::WithinBudget =
        coordinator.charge_case_work(bytes.len())
    else {
        fail();
    };
    let charged = coordinator.work_bytes_charged();
    require(charged <= policy.max_work_bytes);
    let Some(over_budget) = policy
        .max_work_bytes
        .checked_sub(charged)
        .and_then(|remaining| remaining.checked_add(1))
    else {
        fail();
    };
    match coordinator.charge_case_work(over_budget) {
        l2_workbench::recovery::BudgetCheck::Exhausted {
            resource,
            limit,
            used,
            requested,
        } => {
            require(resource == RecoveryResource::WorkBytes);
            require(limit == policy.max_work_bytes);
            require(used == charged);
            require(requested == over_budget);
        }
        l2_workbench::recovery::BudgetCheck::WithinBudget => fail(),
    }
    require(coordinator.work_bytes_charged() == charged);
    (rejected_other_case, charged)
}

fn exercise_context_identity(
    bytes: &[u8],
) -> (EnqueueOutcome, EnqueueOutcome, EnqueueOutcome, usize) {
    let mut case = Case::new();
    let first_node = add_bytes_node(&mut case, "framing_origin", bytes);
    let alias_node = add_bytes_node(&mut case, "framing_origin", bytes);
    let mut coordinator = RecoveryCoordinator::new(recovery_policy(bytes.len()));
    let task = RecoveryTask::FramingDiscovery;
    let Ok(first @ EnqueueOutcome::Queued(first_id)) =
        coordinator.enqueue(&case, first_node, task.clone())
    else {
        fail();
    };
    let repeat = match coordinator.enqueue(&case, first_node, task.clone()) {
        Ok(outcome @ EnqueueOutcome::Merged(id)) if id == first_id => outcome,
        _ => fail(),
    };
    let alias = match coordinator.enqueue(&case, alias_node, task) {
        Ok(outcome @ EnqueueOutcome::Queued(id)) if id != first_id => outcome,
        _ => fail(),
    };
    require(coordinator.candidate_count() == 2);

    let Some(first_candidate) = coordinator.candidate(first_id) else {
        fail();
    };
    let Some(first_input) = first_candidate.inputs().first() else {
        fail();
    };
    require(first_input.origin_node_ids() == [first_node]);
    let EnqueueOutcome::Queued(alias_id) = alias else {
        fail();
    };
    let Some(alias_candidate) = coordinator.candidate(alias_id) else {
        fail();
    };
    let Some(alias_input) = alias_candidate.inputs().first() else {
        fail();
    };
    require(alias_input.origin_node_ids() == [alias_node]);
    (first, repeat, alias, coordinator.candidate_count())
}

fn exercise_cycle(bytes: &[u8]) -> (EnqueueOutcome, usize) {
    let mut case = Case::new();
    let input_node = add_bytes_node(&mut case, "recursive_input", bytes);
    let result_node = add_bytes_node(&mut case, "recursive_result", bytes);
    let child_node = add_bytes_node(&mut case, "recursive_child", bytes);
    add_derived_edge(&mut case, result_node, input_node);
    add_derived_edge(&mut case, child_node, result_node);

    let mut coordinator = RecoveryCoordinator::new(recovery_policy(bytes.len()));
    let task = RecoveryTask::RecursiveExpansion;
    let Ok(EnqueueOutcome::Queued(candidate_id)) =
        coordinator.enqueue(&case, input_node, task.clone())
    else {
        fail();
    };
    match coordinator.pop_next() {
        Ok(Some(id)) if id == candidate_id => {}
        _ => fail(),
    }
    if coordinator
        .finish(
            &case,
            candidate_id,
            RecoveryResult::Derived {
                evidence_node_id: result_node,
            },
        )
        .is_err()
    {
        fail();
    }
    let cycle = match coordinator.enqueue_derived(candidate_id, &case, &[child_node], task) {
        Ok(
            outcome @ EnqueueOutcome::CycleSkipped {
                candidate_id: found,
            },
        ) if found == candidate_id => outcome,
        _ => fail(),
    };
    require(coordinator.candidate_count() == 1);
    (cycle, coordinator.candidate_count())
}
