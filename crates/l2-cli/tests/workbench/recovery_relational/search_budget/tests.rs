use super::*;

#[test]
fn history_completeness_precedes_registration() {
    let mut history = l2_workbench::protocol::RelationalReplayHistory::new(0);
    let mut report = serde_json::Map::new();
    super::super::search::add_history_search_fields(
        &mut report,
        0,
        0,
        0,
        Some(history.is_complete()),
    );

    // A newly published rule may exceed the remaining history after this report is formed
    assert!(!history.register_published_rule(&expected_session_relative_rule()));
    assert!(!history.is_complete());
    assert_eq!(
        report.get("history_complete_before_publication"),
        Some(&Value::Bool(true))
    );
    assert!(report.get("history_complete").is_none());
    assert!(report.get("history_recording_omissions").is_none());
    assert_eq!(
        report.get("history_search_recording_omissions"),
        Some(&serde_json::json!(0))
    );
}

#[test]
fn deep_profile_starts_with_normal_plan() -> TestResult {
    let fixture = build_session_relative_fixture()?;
    let normal = policy_for_profile(&fixture.case, RecoveryProfile::Normal, 64 * 1024 * 1024)?;
    let deep = policy_for_profile(&fixture.case, RecoveryProfile::Deep, 64 * 1024 * 1024)?;
    assert_eq!(
        deep.relational_transform_plan, normal.relational_transform_plan,
        "deep recovery must first use the same cohort, search, and work limits as normal"
    );
    let extra = deep
        .relational_incremental_plan
        .ok_or("deep recovery omitted its wider second domain")?;
    assert!(extra.limits.max_sessions > normal.relational_transform_plan.limits.max_sessions);
    assert!(
        extra.limits.max_records_per_session
            > normal
                .relational_transform_plan
                .limits
                .max_records_per_session
    );
    assert!(
        extra.limits.max_locator_candidates
            > normal
                .relational_transform_plan
                .limits
                .max_locator_candidates
    );
    assert!(extra.limits.max_candidates > normal.relational_transform_plan.limits.max_candidates);
    Ok(())
}

#[test]
fn insufficient_work_omission() -> TestResult {
    let mut case = Case::new();
    let first = case.add_bytes_node("frame", b"first", Vec::new(), serde_json::json!({}))?;
    let second = case.add_bytes_node("frame", b"second", Vec::new(), serde_json::json!({}))?;
    let plan = super::super::super::RecoveryPlan::default();
    let policy = policy_for_profile(&case, RecoveryProfile::Normal, 64 * 1024 * 1024)?;
    let executor = super::super::super::test_support::build_executor(&mut case, &plan, &policy)?;
    let samples = [(first, 1_u64), (second, 2_u64)].map(|(node_id, session)| StoredSample {
        node_id,
        context: MessageContext {
            source: "source".to_owned(),
            scope: "scope".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        },
        session_order: session,
        direction_node_id: session,
        episode_node_id: session,
        stream_offset: 0,
    });
    let context = super::super::RelationalDiscoveryContext {
        lane: super::super::RelationalLane::Incremental,
        key: super::super::RelationalCohortKey {
            source_id: "source".to_owned(),
            scope_json: "scope".to_owned(),
            endpoints_json: "{}".to_owned(),
            direction: Direction::FirstToSecond,
            framing_rule_json: "framed".to_owned(),
            schema_json: "{}".to_owned(),
        },
        sample_node_ids: vec![first, second],
        samples: samples.to_vec(),
        sessions_available: 2,
        omitted_sessions: 0,
        omitted_samples: 0,
        source_eligibility_omissions: 0,
        input_coverage_complete: true,
    };
    for available in [1, 12, 13, 14] {
        let mut work_remaining = available;
        let result = super::super::search::prepare_cohort(
            &executor,
            context.clone(),
            &policy.relational_transform_plan,
            &mut work_remaining,
            None,
        )?;
        assert_eq!(result.reason.as_deref(), Some("coordinator_work_limit"));
        assert_eq!(work_remaining, available);
        assert!(result.outputs.is_empty());
    }
    Ok(())
}

#[test]
fn preflight_skips_history_charge() -> TestResult {
    let mut case = Case::new();
    let node_id = case.add_bytes_node("frame", b"sample", Vec::new(), serde_json::json!({}))?;
    let plan = super::super::super::RecoveryPlan::default();
    let mut policy = policy_for_profile(&case, RecoveryProfile::Normal, 64 * 1024 * 1024)?;
    let maximum = 16 * 1024;
    policy.relational_transform_plan.limits.max_total_bytes = maximum;
    policy.relational_transform_plan.limits.max_candidates = 1;
    policy
        .relational_transform_plan
        .limits
        .max_locator_candidates = 1;
    policy.relational_transform_plan.limits.max_work_bytes = 4096;
    policy.relational_incremental_plan = Some(policy.relational_transform_plan.clone());
    let memory = MemoryBudget::new(64 * 1024 * 1024);
    let executor = super::super::super::new_executor(
        &mut case,
        &plan,
        policy.clone(),
        true,
        None,
        Some(&memory),
    )?;
    let baseline = memory.snapshot()?.used_bytes;
    let contexts = [("first", 1_u64), ("second", 2_u64)]
        .into_iter()
        .map(
            |(source, session)| super::super::RelationalDiscoveryContext {
                lane: super::super::RelationalLane::Normal,
                key: super::super::RelationalCohortKey {
                    source_id: source.to_owned(),
                    scope_json: "scope".to_owned(),
                    endpoints_json: "{}".to_owned(),
                    direction: Direction::FirstToSecond,
                    framing_rule_json: "framed".to_owned(),
                    schema_json: "{}".to_owned(),
                },
                sample_node_ids: vec![node_id],
                samples: vec![StoredSample {
                    node_id,
                    context: MessageContext {
                        source: source.to_owned(),
                        scope: "scope".to_owned(),
                        session,
                        direction: Direction::FirstToSecond,
                    },
                    session_order: 0,
                    direction_node_id: node_id,
                    episode_node_id: node_id,
                    stream_offset: 0,
                }],
                sessions_available: 1,
                omitted_sessions: 0,
                omitted_samples: 0,
                source_eligibility_omissions: 0,
                input_coverage_complete: true,
            },
        )
        .collect();
    let mut work_remaining = executor.coordinator.remaining_work_bytes();
    let mut histories = RelationalReplayHistories::default();
    let prepared = super::super::search::prepare_contexts(
        &executor,
        contexts,
        &policy.relational_transform_plan,
        &mut work_remaining,
        &mut histories,
        None,
    )?;

    assert_eq!(prepared.len(), 2);
    assert_eq!(memory.snapshot()?.used_bytes, baseline);
    Ok(())
}

#[test]
fn missing_history_skips_charge() -> TestResult {
    use crate::workbench::recovery_executor::{
        RecoveryPlan, new_executor,
        relational::{RelationalCohortKey, RelationalDiscoveryContext, RelationalLane, search},
    };

    let mut case = Case::new();
    let first = case.add_bytes_node("frame", b"first", Vec::new(), serde_json::json!({}))?;
    let second = case.add_bytes_node("frame", b"second", Vec::new(), serde_json::json!({}))?;
    let plan = RecoveryPlan::default();
    let mut policy = policy_for_profile(&case, RecoveryProfile::Normal, 64 * 1024 * 1024)?;
    let maximum = 16 * 1024;
    let limits = &mut policy.relational_transform_plan.limits;
    limits.max_total_bytes = maximum;
    limits.max_candidates = 1;
    limits.max_locator_candidates = 1;
    limits.max_work_bytes = 4096;
    policy.relational_incremental_plan = Some(policy.relational_transform_plan.clone());
    let memory = MemoryBudget::new(64 * 1024 * 1024);
    let executor = new_executor(&mut case, &plan, policy.clone(), true, None, Some(&memory))?;
    let source = "x".repeat(maximum);
    let samples = [(first, 1_u64), (second, 2_u64)]
        .into_iter()
        .map(|(node_id, session)| StoredSample {
            node_id,
            context: MessageContext {
                source: source.clone(),
                scope: "scope".to_owned(),
                session,
                direction: Direction::FirstToSecond,
            },
            session_order: session,
            direction_node_id: node_id,
            episode_node_id: node_id,
            stream_offset: 0,
        })
        .collect::<Vec<_>>();
    let context = RelationalDiscoveryContext {
        lane: RelationalLane::Normal,
        key: RelationalCohortKey {
            source_id: source,
            scope_json: "scope".to_owned(),
            endpoints_json: "{}".to_owned(),
            direction: Direction::FirstToSecond,
            framing_rule_json: "framed".to_owned(),
            schema_json: "{}".to_owned(),
        },
        sample_node_ids: vec![first, second],
        samples,
        sessions_available: 2,
        omitted_sessions: 0,
        omitted_samples: 0,
        source_eligibility_omissions: 0,
        input_coverage_complete: true,
    };
    let mut work_remaining = executor.coordinator.remaining_work_bytes();
    let mut histories = RelationalReplayHistories::default();
    let snapshot = memory.snapshot()?;
    let held_bytes = snapshot.limit_bytes - snapshot.used_bytes - u64::try_from(maximum * 2 - 1)?;
    let held = memory.try_reserve(MemoryClass::Executor, held_bytes)?;
    let before = memory.snapshot()?;
    let prepared = search::prepare_contexts(
        &executor,
        vec![context],
        &policy.relational_transform_plan,
        &mut work_remaining,
        &mut histories,
        None,
    )?;

    assert_eq!(prepared.len(), 1);
    assert!(
        !prepared
            .first()
            .ok_or("missing prepared cohort")?
            .history_used
    );
    let after = memory.snapshot()?;
    assert_eq!(after.used_bytes, before.used_bytes);
    assert_eq!(after.peak_bytes, before.peak_bytes);
    assert_eq!(after.rejected, before.rejected);
    drop(held);
    Ok(())
}

#[test]
fn screening_budget_retains_rule() -> TestResult {
    let fixture = build_session_relative_fixture()?;
    let (owned_samples, stored_samples) = fixture_samples(&fixture.case, &fixture.episode_nodes)?;
    let samples = relational_samples(&owned_samples);
    let policy = policy_for_profile(&fixture.case, RecoveryProfile::Normal, 64 * 1024 * 1024)?;
    let mut plan = policy.relational_transform_plan;
    plan.limits.max_work_bytes = 32 * 1024 * 1024;

    let expected_rule = expected_session_relative_rule();
    assert_eq!(
        replay_expected_rule(&samples, &expected_rule, plan.limits)?,
        4
    );
    let search = search_candidates(
        &samples,
        &stored_samples,
        policy.record_schema_proposal_limits,
        policy.artifact_validation_policy,
        &plan,
    )?;

    let first_screen = search.first_gate_screen;
    assert!(
        first_screen.work_used > 0,
        "the first candidate did not screen records"
    );
    let first_screen_limit = first_screen.remaining_before / MAX_RETAINED_RELATIONAL_APPLICATIONS;
    assert!(
        first_screen.work_used <= first_screen_limit,
        "the first record gate exceeded the allocation for its scope"
    );
    assert!(
        search.evaluation.report.work_bytes <= plan.limits.max_work_bytes,
        "screening exceeded the existing cohort search budget"
    );

    let retained_index = search
        .evaluation
        .report
        .candidates
        .iter()
        .position(|candidate| equivalent_rule(&candidate.rule, &expected_rule, &samples))
        .ok_or_else(|| {
            format!(
                "equivalent rule missing: candidates={}, work_bytes={}, first_work={}/{}",
                search.evaluation.report.candidates_examined,
                search.evaluation.report.work_bytes,
                first_screen.work_used,
                first_screen.remaining_before,
            )
        })?;
    let retained_status = search
        .evaluation
        .evaluations
        .get(retained_index)
        .map(|item| item.assessment.status.as_str());
    assert_eq!(
        retained_status,
        Some("artifact_validated"),
        "the retained equivalent rule must pass exact artifact validation"
    );
    Ok(())
}
