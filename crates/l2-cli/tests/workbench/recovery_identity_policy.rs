use l2_workbench::recovery::proposals::{
    TRANSFORM_PROPOSAL_OPERATION_COUNT, transform_proposal_operations,
};
use std::error::Error;

#[test]
fn candidate_identity_budget_covers_every_closed_default_template() -> Result<(), Box<dyn Error>> {
    let templates = super::candidate_task_identity_templates();
    let maximum = super::maximum_task_identity_bytes(&templates)?;

    assert_ne!(templates.len(), 0);
    for task in &templates {
        assert!(super::serialized_task_identity_bytes(task)? <= maximum);
    }
    assert_eq!(
        super::candidate_task_identity_byte_budget(3)?,
        maximum
            .checked_mul(3)
            .ok_or_else(|| { std::io::Error::other("candidate identity test budget overflow") })?
    );
    assert!(super::candidate_task_identity_byte_budget(usize::MAX).is_err());

    Ok(())
}

#[test]
fn proposal_identity_budget_covers_the_canonical_operation_set() -> Result<(), Box<dyn Error>> {
    let tasks = transform_proposal_operations()
        .map(l2_workbench::recovery::RecoveryTask::transform)
        .collect::<Vec<_>>();
    assert_eq!(tasks.len(), TRANSFORM_PROPOSAL_OPERATION_COUNT);

    let maximum = tasks
        .iter()
        .map(super::serialized_task_identity_bytes)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .ok_or("transform proposal templates are empty")?;
    let association_count = 4;
    let budget = super::transform_proposal_identity_byte_budget(association_count)?;
    for task in &tasks {
        let total = super::serialized_task_identity_bytes(task)?
            .checked_mul(association_count)
            .ok_or_else(|| std::io::Error::other("proposal identity test budget overflow"))?;
        assert!(total <= budget);
    }
    assert_eq!(
        budget,
        maximum
            .checked_mul(association_count)
            .ok_or_else(|| std::io::Error::other("proposal identity test budget overflow"))?
    );

    Ok(())
}

#[test]
fn adaptive_candidate_budget_allows_independent_tasks_per_node() -> Result<(), Box<dyn Error>> {
    let policy = super::normal_policy(&l2_workbench::evidence::Case::new())?;
    let plan = super::super::RecoveryPlan {
        discover_transforms: true,
        ..Default::default()
    };
    let tasks = super::task_templates_for_node(&plan, "tcp_byte_run", false);
    assert!(policy.resources.max_candidates >= tasks.len() * l2_workbench::evidence::MAX_NODES);
    Ok(())
}

#[test]
fn adaptive_learning_respects_profile_and_memory() -> Result<(), Box<dyn Error>> {
    use crate::arguments::RecoveryProfile;
    let case = l2_workbench::evidence::Case::new();
    let messages = |profile, memory| {
        super::policy_for_profile(&case, profile, memory)
            .map(|policy| policy.record_schema_proposal_limits.discovery.max_messages)
    };
    let small = messages(RecoveryProfile::Normal, 128 << 20)?;
    let large = messages(RecoveryProfile::Normal, 2 << 30)?;
    assert!(large > small);
    assert!(large <= l2_workbench::evidence::MAX_NODES);
    assert!(messages(RecoveryProfile::Fast, 2 << 30)? < small);
    Ok(())
}

#[test]
fn adaptive_frontier_and_pair_checks_grow_with_capacity() -> Result<(), Box<dyn Error>> {
    use crate::arguments::RecoveryProfile;
    let case = l2_workbench::evidence::Case::new();
    let policy = |memory| super::policy_for_profile(&case, RecoveryProfile::Normal, memory);
    let small = policy(128 << 20)?;
    let large = policy(2 << 30)?;
    assert!(large.resources.max_frontier > small.resources.max_frontier);
    assert!(large.resources.max_frontier <= large.resources.max_candidates);
    assert!(
        large.record_schema_proposal_limits.max_pair_checks
            > small.record_schema_proposal_limits.max_pair_checks
    );
    Ok(())
}

#[test]
fn larger_uniform_search_preserves_nested_search_limits() -> Result<(), Box<dyn Error>> {
    use crate::arguments::RecoveryProfile;
    let case = l2_workbench::evidence::Case::new();
    let limits = |profile, memory| {
        super::policy_for_profile(&case, profile, memory)
            .map(|policy| policy.nested_record_limits())
    };
    let defaults = l2_workbench::protocol::RecordSchemaProposalLimits::default();
    let normal = limits(RecoveryProfile::Normal, 4 << 30)?;
    assert_eq!(normal.max_pair_checks, defaults.max_pair_checks);
    assert_eq!(
        normal.discovery.max_messages,
        defaults.discovery.max_messages
    );
    let fast = limits(RecoveryProfile::Fast, 4 << 30)?;
    assert!(fast.max_pair_checks < normal.max_pair_checks);
    assert!(fast.discovery.max_messages < normal.discovery.max_messages);
    Ok(())
}

#[test]
#[cfg(target_pointer_width = "64")]
fn paged_frontier_can_hold_every_admitted_task() -> Result<(), Box<dyn Error>> {
    use crate::arguments::RecoveryProfile;
    use l2_workbench::evidence::Case;

    let mut case = Case::new();
    case.enable_paged_relationships();
    // A single frame can have several siblings queued before any can run
    // Every one of those IDs already owns a distinct candidate slot
    for profile in [
        RecoveryProfile::Fast,
        RecoveryProfile::Normal,
        RecoveryProfile::Deep,
    ] {
        let limits = super::policy_for_profile(&case, profile, 512 << 20)?.resources;
        assert_eq!(limits.max_frontier, limits.max_candidates);
        // An admitted graph of distinct one-task inputs can exhaust an old
        // fixed scheduler limit before every node receives its first check
        assert!(limits.max_candidates >= case.node_limit());
        assert!(
            limits.max_candidate_task_identity_bytes
                >= super::candidate_task_identity_byte_budget(limits.max_candidates)?
        );
    }
    Ok(())
}
