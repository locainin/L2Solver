use super::*;

#[test]
fn malformed_heldout_is_rejected() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::CorruptData)?;
    let session = run.sessions.get(2).ok_or("held-out session is missing")?;
    let final_data_index = u64::try_from(
        session
            .messages
            .len()
            .checked_sub(2)
            .ok_or("missing data")?,
    )?;
    let frame = run
        .case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.details.get("input_node").and_then(Value::as_u64) == Some(session.run_node)
                && node.details.get("frame_index").and_then(Value::as_u64) == Some(final_data_index)
        })
        .ok_or("malformed data frame is missing")?
        .id;
    assert!(
        run.outcome.omissions.iter().any(|omission| matches!(
            omission,
            RecoveryOmission::RecordInputRejected { input_node_id, .. } if *input_node_id == frame
        )),
        "the selected malformed record must be parsed and reported, not filtered away"
    );
    let expected = run.archives.get(2).ok_or("held-out archive is missing")?;
    assert!(!run.case.blobs().iter().any(|blob| blob.bytes == *expected));
    Ok(())
}

#[test]
fn unstructured_families_have_no_artifacts() -> TestResult<()> {
    let run = execute_mixed_sessions(HeldoutChange::InvalidArtifacts)?;
    assert_eq!(
        run.outcome.validated_artifact_count, 0,
        "a coherent record layout cannot make arbitrary payload bytes a validated artifact"
    );
    Ok(())
}

#[test]
fn zero_budget_stops_admission_before_family_recovery() -> TestResult<()> {
    let MixedFixture {
        mut case,
        plan,
        policy,
        ..
    } = mixed_fixture(HeldoutChange::None)?;
    let original = case.try_clone()?;
    let memory = l2_workbench::job::MemoryBudget::new(0);
    let error = super::super::super::execute_internal(
        &mut case,
        &plan,
        &policy,
        true,
        None,
        Some(&memory),
        None,
    )
    .err()
    .ok_or("zero budget admitted the source index")?;
    assert!(matches!(
        crate::memory_error::find(&error),
        Some(l2_workbench::job::MemoryError::Limit { limit: 0, used: 0, requested })
            if requested > 0
    ));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    assert_eq!(case, original);
    Ok(())
}

#[test]
fn family_memory_limit() -> TestResult<()> {
    let MixedFixture {
        mut case,
        sessions: _,
        archives: _,
        plan,
        policy,
    } = mixed_fixture(HeldoutChange::None)?;
    // Admit the source index while denying the multi-megabyte family search
    let memory = l2_workbench::job::MemoryBudget::new(64 << 10);
    let outcome = super::super::super::execute_internal(
        &mut case,
        &plan,
        &policy,
        true,
        None,
        Some(&memory),
        None,
    )?;
    assert!(outcome.memory_limited);
    assert_eq!(outcome.validated_artifact_count, 0);
    assert!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == REPORT_KIND)
            .any(|node| {
                decode_report(&case, node.id).is_ok_and(|report| {
                    report.get("strategy_omission") == Some(&json!("message_family_memory_limit"))
                        && report.get("search_exhaustive_within_plan") == Some(&json!(false))
                        && report.pointer("/family_search/reason")
                            == Some(&json!("message_family_memory_limit"))
                })
            })
    );
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn single_session_needs_training_peer() -> TestResult<()> {
    let archive = aligned_archive(b"one observed session")?;
    let messages = mixed_messages(&archive, 0)?;
    let mut case = Case::new();
    let source = capture(&mut case, "single family session")?;
    add_unframed_sessions(&mut case, &source, vec![("single", vec![messages])])?;
    let policy = normal_policy(&case)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: FRAME_BYTES }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    execute(&mut case, &plan, &policy)?;
    assert!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == REPORT_KIND)
            .any(|node| {
                decode_report(&case, node.id).is_ok_and(|report| {
                    report.pointer("/family_search/reason")
                        == Some(&json!("insufficient_training_sessions"))
                        && report.pointer("/family_search/complete_within_limits")
                            == Some(&json!(false))
                })
            })
    );
    Ok(())
}

#[test]
fn zero_group_memory_reuse() -> TestResult<()> {
    let mut case = Case::new();
    for label in ["first uniform family", "second uniform family"] {
        let source = capture(&mut case, label)?;
        let sessions = (0..4).map(|_| vec![vec![0x5a; FRAME_BYTES]; 2]).collect();
        add_unframed_sessions(&mut case, &source, vec![(label, sessions)])?;
    }
    let mut policy = normal_policy(&case)?;
    let limits = &mut policy.record_schema_proposal_limits;
    limits.discovery.max_candidates = 1;
    limits.discovery.max_messages = 8;
    limits.discovery.max_survivors = 1;
    limits.discovery.max_falsifications = 1;
    limits.max_field_checks_per_domain = 1;
    limits.max_pair_checks = 1;
    limits.max_length_checks = 1;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: FRAME_BYTES }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let memory = l2_workbench::job::MemoryBudget::new(18 * 1024 * 1024);
    super::super::super::execute_internal(
        &mut case,
        &plan,
        &policy,
        true,
        None,
        Some(&memory),
        None,
    )?;

    let reports = case
        .nodes()
        .iter()
        .filter(|node| node.kind == REPORT_KIND)
        .map(|node| decode_report(&case, node.id))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        reports
            .iter()
            .filter(|report| {
                report.pointer("/family_search/groups_proposed") == Some(&json!(0))
                    && report
                        .pointer("/family_search/discovery/training_count")
                        .and_then(Value::as_u64)
                        .is_some_and(|count| count >= 2)
                    && report
                        .pointer("/family_search/discovery/observation_coverage")
                        .is_some_and(|coverage| !coverage.is_null())
            })
            .count()
            >= 2
    );
    assert!(reports.iter().all(|report| {
        report.get("strategy_omission") != Some(&json!("message_family_memory_limit"))
    }));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn family_memory_release() -> TestResult<()> {
    let MixedFixture {
        mut case,
        sessions: _,
        archives,
        plan,
        policy,
    } = mixed_fixture(HeldoutChange::None)?;
    let memory = l2_workbench::job::MemoryBudget::new(256 * 1024 * 1024);
    let outcome = super::super::super::execute_internal(
        &mut case,
        &plan,
        &policy,
        true,
        None,
        Some(&memory),
        None,
    )?;
    assert!(outcome.validated_artifact_count >= archives.len());
    assert!(
        archives
            .iter()
            .all(|archive| case.blobs().iter().any(|blob| blob.bytes == *archive))
    );
    let snapshot = memory.snapshot()?;
    assert!(snapshot.peak_bytes > 0);
    assert!(snapshot.peak_bytes <= snapshot.limit_bytes);
    assert_eq!(snapshot.used_bytes, 0);
    Ok(())
}

#[test]
fn funnel_tracks_family_survivor() -> TestResult<()> {
    let MixedFixture {
        mut case,
        sessions: _,
        archives: _,
        plan,
        policy,
    } = mixed_fixture(HeldoutChange::None)?;
    let job = l2_workbench::job::Job::new("mixed family funnel");
    let progress = super::super::super::JobProgress::new(job.clone());
    super::super::super::execute_internal(
        &mut case,
        &plan,
        &policy,
        true,
        Some(&progress),
        None,
        None,
    )?;
    let transitions = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
    let stages = transitions
        .get("cohorts")
        .and_then(Value::as_array)
        .ok_or("cohort funnels are missing")?
        .iter()
        .flat_map(|cohort| {
            cohort
                .get("stages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|stage| stage.get("stage") == Some(&json!("schema")))
        .collect::<Vec<_>>();
    assert!(
        stages.iter().any(|stage| {
            stage
                .get("observed_candidates")
                .and_then(Value::as_u64)
                .is_some_and(|count| count >= 2)
                && stage
                    .get("candidates_with_survivors")
                    .and_then(Value::as_u64)
                    .is_some_and(|count| count > 0)
        }),
        "the uniform and family learning batches must be counted separately: {stages:?}"
    );
    Ok(())
}

#[test]
fn family_checkpoint_preserves_provenance() -> TestResult<()> {
    use super::super::super::execution_state::{SchedulerCursor, step};
    use super::super::super::{
        CaseIndex, CaseIndexScanLedger, checkpoint, finish_executor, test_support,
    };
    use l2_workbench::evidence::CaseSnapshotLimits;

    let MixedFixture {
        case,
        sessions: _,
        archives,
        plan,
        policy,
    } = mixed_fixture(HeldoutChange::None)?;
    let mut uninterrupted = case.try_clone()?;
    // A cloned Case needs its own equivalent discovery snapshot and scan charge
    let mut expected_policy = normal_policy(&uninterrupted)?;
    expected_policy.record_schema_proposal_limits = policy.record_schema_proposal_limits;
    assert!(
        serde_json::to_vec(&expected_policy)? == serde_json::to_vec(&policy)?,
        "the two runs must use equivalent policy settings"
    );
    let expected = execute(&mut uninterrupted, &plan, &expected_policy)?;

    let mut running = case;
    let mut executor = test_support::build_executor(&mut running, &plan, &policy)?;
    executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let mut cursor = SchedulerCursor::default();
    advance_to_pending_family_assembly(&mut executor, &mut cursor)?;
    // The queued schemas and their ordered selected input IDs must survive unchanged
    let pending_before = serde_json::to_vec(&executor.pending_record_assemblies)?;
    let snapshot_limits = CaseSnapshotLimits::new(64 * 1024 * 1024, 64 * 1024 * 1024);
    let mut graph = Vec::new();
    let mut blobs = Vec::new();
    executor
        .case
        .write_snapshot(&mut graph, &mut blobs, snapshot_limits)?;
    let mut state = Vec::new();
    checkpoint::write(&executor, &cursor, &mut state, 32 * 1024 * 1024)?;
    drop(executor);

    let (mut restored_case, _) =
        Case::from_snapshot(graph.as_slice(), blobs.as_slice(), snapshot_limits)?;
    assert_exact_case_equality(&restored_case, &running)?;
    drop(running);
    let (mut restored, mut restored_cursor) = checkpoint::read(
        &mut restored_case,
        &plan,
        &policy,
        state.as_slice(),
        32 * 1024 * 1024,
        None,
    )?;
    let pending_after = serde_json::to_vec(&restored.pending_record_assemblies)?;
    assert!(
        pending_before == pending_after,
        "pending family assembly membership changed during restoration"
    );
    while step(&mut restored, &mut restored_cursor)? {}
    let actual = finish_executor(restored)?;

    assert_exact_case_equality(&restored_case, &uninterrupted)?;
    assert!(
        actual.candidates == expected.candidates,
        "candidate histories differ: actual={}, expected={}",
        actual.candidates.len(),
        expected.candidates.len()
    );
    assert!(
        actual.omissions == expected.omissions,
        "omission histories differ: actual={}, expected={}",
        actual.omissions.len(),
        expected.omissions.len()
    );
    assert_eq!(actual.resources, expected.resources);
    assert!(archives.iter().all(|archive| {
        restored_case
            .blobs()
            .iter()
            .any(|blob| blob.bytes == *archive)
    }));
    Ok(())
}
