//! One materialized seed can learn from a bounded adjacent page observation

use super::*;
use crate::workbench::recovery_executor::checkpoint;

pub(super) fn check_restart(
    executor: &mut Executor<'_>,
    cursor: &mut SchedulerCursor,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
) -> TestResult {
    const LIMIT: usize = 4 * 1024 * 1024;
    while !executor
        .coordinator
        .peek_next_id()
        .and_then(|id| executor.coordinator.candidate(id))
        .is_some_and(|item| matches!(item.task(), RecoveryTask::RecordDiscovery))
    {
        assert!(step(executor, cursor)?);
    }
    // Recreate the view before discovery and retain the committed report after it
    let mut replays = Vec::new();
    for _ in 0..2 {
        let mut state = Vec::new();
        checkpoint::write(executor, cursor, &mut state, LIMIT)?;
        replays.push((executor.case.try_clone()?, state));
        step(executor, cursor)?;
    }
    while step(executor, cursor)? {}
    let original = l2_workbench::sha256(&executor.case.to_json()?);
    if report(executor.case)?.1.get("paged_training").is_some() {
        let (case, state) = replays.first().ok_or("missing discovery checkpoint")?;
        reject_unlinked_seed(case, state, plan, policy, LIMIT)?;
    }
    for (mut case, state) in replays {
        let (mut replay, mut position) =
            checkpoint::read(&mut case, plan, policy, &state, LIMIT, None)?;
        while step(&mut replay, &mut position)? {}
        assert_eq!(
            replay.coordinator.work_bytes_charged(),
            executor.coordinator.work_bytes_charged()
        );
        assert_eq!(replay.omissions, executor.omissions);
        assert_eq!(l2_workbench::sha256(&replay.case.to_json()?), original);
    }
    Ok(())
}

fn reject_unlinked_seed(
    case: &Case,
    state: &[u8],
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    limit: usize,
) -> TestResult {
    // Preserve every byte and node identifier, but sever the witness path
    let mut wire: Value = serde_json::from_slice(&case.to_json()?)?;
    let edge = wire
        .get_mut("edges")
        .and_then(Value::as_array_mut)
        .and_then(|edges| {
            edges
                .iter_mut()
                .find(|edge| edge.get("relation").and_then(Value::as_str) == Some("materialized"))
        })
        .ok_or("missing materialized frame link")?;
    *edge.get_mut("relation").ok_or("missing relation")? = json!("unrelated");
    let mut altered = Case::from_json(&serde_json::to_vec(&wire)?)?;
    if let Ok((mut replay, mut position)) =
        checkpoint::read(&mut altered, plan, policy, state, limit, None)
    {
        assert!(step(&mut replay, &mut position).is_err());
    }
    assert!(
        !altered
            .nodes()
            .iter()
            .any(|node| node.kind == "recovery_record_discovery_report")
    );
    Ok(())
}

fn report(case: &Case) -> TestResult<(u64, Value)> {
    let node = case
        .nodes()
        .iter()
        .find(|node| node.kind == "recovery_record_discovery_report")
        .ok_or("missing single-seed record report")?;
    Ok((node.id, decode_json_node(case, node.id)?))
}

fn sample_count(outcome: &RecoveryExecutionOutcome) -> usize {
    outcome
        .omissions
        .iter()
        .map(|item| match item {
            RecoveryOmission::RecordDiscoveryLearningSample { reason_counts, .. } => reason_counts
                .get("learning_paged_context")
                .copied()
                .unwrap_or_default(),
            RecoveryOmission::RecordDiscoveryInputs { reason_counts, .. } => {
                assert!(!reason_counts.contains_key("paged_record_context"));
                0
            }
            _ => 0,
        })
        .sum()
}

#[test]
fn single_seed_can_apply_an_unpromoted_decoded_run() -> TestResult {
    let (case, _, outcome) = paged_case(1, 1, 12, &merged_context_policy())?;
    let (report_id, body) = report(&case)?;
    assert_eq!(
        body.pointer("/application/paged_inputs/selected"),
        Some(&json!(11))
    );
    let payload = (0x9d..=0xa8).collect::<Vec<_>>();
    assert!(case.blobs().iter().any(|blob| blob.bytes == payload));
    assert_eq!(sample_count(&outcome), 10);
    assert_eq!(
        body.pointer("/input_omissions/learning_budget_omitted_frame_count"),
        Some(&json!(10))
    );
    assert_eq!(
        body.pointer("/partition/training_message_count"),
        Some(&json!(2))
    );
    assert_eq!(
        body.pointer("/schema_proposal/training_message_count"),
        Some(&json!(2))
    );
    assert_eq!(
        body.pointer("/application/learning_sampled_frame_count"),
        Some(&json!(2))
    );
    assert_eq!(
        body.pointer("/application/eligible_frame_count"),
        Some(&json!(12))
    );
    let sample = body
        .get("paged_training")
        .ok_or("missing page provenance")?;
    assert_eq!(sample.get("frame_index"), Some(&json!(1)));
    assert_eq!(
        sample.get("stream_range"),
        Some(&json!({"start":4,"end":8}))
    );
    let edges = case.edges()?;
    for (field, kind) in [
        ("input_node", "decoding_output"),
        ("receipt_node", "custom_protocol_framing_receipt"),
    ] {
        let target = sample
            .get(field)
            .and_then(Value::as_u64)
            .ok_or("missing training source")?;
        assert_eq!(case.node(target).map(|node| node.kind.as_str()), Some(kind));
        assert!(
            edges
                .iter()
                .any(|edge| edge.from == report_id && edge.to == target)
        );
    }
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == "custom_protocol_frame")
            .count(),
        1
    );
    Ok(())
}

#[test]
fn learning_capacity_still_applies_to_the_borrowed_message() -> TestResult {
    for (maximum, bytes) in [(1, 8), (2, 7)] {
        let mut policy = merged_context_policy();
        policy.record_schema_proposal_limits.discovery.max_messages = maximum;
        policy
            .record_schema_proposal_limits
            .discovery
            .record_limits
            .max_input_bytes = bytes;
        let (case, _, outcome) = paged_case(1, 1, 12, &policy)?;
        let (_, body) = report(&case)?;
        assert!(body.get("paged_training").is_none());
        assert_eq!(
            body.pointer("/application/learning_sampled_frame_count"),
            Some(&json!(1))
        );
        assert_eq!(body.get("result"), Some(&json!("no_candidates")));
        assert_eq!(sample_count(&outcome), 11);
    }
    Ok(())
}

#[test]
fn second_message_can_finish_the_entire_learning_sample() -> TestResult {
    let (case, _, outcome) = paged_case(1, 1, 2, &merged_context_policy())?;
    let (_, body) = report(&case)?;
    assert_eq!(sample_count(&outcome), 0);
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|item| matches!(item, RecoveryOmission::RecordDiscoveryLearningSample { .. }))
    );
    assert_eq!(
        body.pointer("/input_omissions/learning_budget_omitted_frame_count"),
        Some(&json!(0))
    );
    assert_eq!(
        body.pointer("/application/eligible_frame_count"),
        Some(&json!(2))
    );
    Ok(())
}
