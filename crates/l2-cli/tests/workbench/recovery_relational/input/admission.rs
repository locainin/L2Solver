use super::*;

#[test]
fn incremental_admission_recognizes_context_wrapped_allocation_failures()
-> Result<(), Box<dyn Error>> {
    let allocation = Vec::<u8>::new()
        .try_reserve(usize::MAX)
        .err()
        .ok_or("an impossible reservation unexpectedly succeeded")?;
    let error = operational("incremental sample allocation failed", allocation);

    assert!(super::super::incremental_allocation_failed(&error));
    Ok(())
}

#[test]
fn incremental_admission_preserves_other_operational_failures() {
    let error = operational(
        "incremental metadata read failed",
        std::io::Error::other("metadata is unavailable"),
    );

    assert!(!super::super::incremental_allocation_failed(&error));
}

#[test]
fn known_start_without_observed_end_remains_eligible_for_exact_artifact_checks()
-> Result<(), Box<dyn Error>> {
    let (case, run, key) = input(true)?;
    let selected = collect_with_native_coverage(&case, &key, &[&run])?;
    assert_eq!(selected.incoming.len(), 1);
    assert!(selected.incomplete_sessions.is_empty());
    assert_eq!(selected.omitted_runs, 0);
    let node = case.node(run.node_id).ok_or("missing input run")?;
    assert_eq!(node.details.get("end_observed"), Some(&json!(false)));
    Ok(())
}

#[test]
fn unknown_start_is_not_treated_as_a_known_counter_reset() -> Result<(), Box<dyn Error>> {
    let (case, run, key) = input(false)?;
    let selected = collect_with_native_coverage(&case, &key, &[&run])?;
    assert!(selected.incoming.is_empty());
    assert!(selected.incomplete_sessions.contains(&run.episode_node_id));
    assert_eq!(selected.omitted_runs, 1);
    Ok(())
}

#[test]
fn multiple_runs_in_one_session_are_not_joined_across_a_gap() -> Result<(), Box<dyn Error>> {
    let (mut case, run, key) = input(true)?;
    let later_node = case.add_bytes_node(
        "tcp_byte_run",
        b"later bytes",
        Vec::new(),
        json!({
            "offset":128,
            "start_known":false,
            "end_observed":true,
        }),
    )?;
    let later = RawRelationalRunInput {
        node_id: later_node,
        stream_offset: 128,
        start_known: false,
        ..run
    };
    let selected = collect_with_native_coverage(&case, &key, &[&run, &later])?;
    assert!(selected.incoming.is_empty());
    assert_eq!(selected.omitted_runs, 2);
    Ok(())
}

#[test]
fn incremental_metadata_is_bounded_across_cohorts_without_changing_normal_inputs()
-> Result<(), Box<dyn Error>> {
    let (mut case, first, _) = input(true)?;
    let episode = case.add_node("tcp_episode", None, Vec::new(), json!({}))?;
    let node = case.add_bytes_node("tcp_byte_run", b"x", Vec::new(), json!({}))?;
    let second = RawRelationalRunInput {
        node_id: node,
        episode_node_id: episode,
        direction_node_id: episode,
        session_order: 2,
        stream_offset: 0,
        start_known: true,
    };
    let scan = collect_plan(&case, ProtocolLimits::default())?;
    let mut normal_case = case.try_clone()?;
    let normal = collect_tiny_cohorts(&mut normal_case, &scan, &first, &second, false)?;
    let deep = collect_tiny_cohorts(&mut case, &scan, &first, &second, true)?;
    assert_eq!(deep.normal_samples, normal.normal_samples);
    assert_eq!(deep.normal_samples.len(), 8);
    assert!(deep.incremental_metadata_disabled);
    assert!(deep.incremental_metadata_used <= 128 * 1024);
    assert_eq!(deep.incremental_cohorts, 0);
    assert_eq!(deep.metadata_omissions, 1);
    Ok(())
}

#[test]
fn incremental_metadata_charges_retained_samples_when_a_cohort_grows() -> Result<(), Box<dyn Error>>
{
    let (mut case, first, _) = input(true)?;
    let episode = case.add_node("tcp_episode", None, Vec::new(), json!({}))?;
    let node = case.add_bytes_node("tcp_byte_run", b"x", Vec::new(), json!({}))?;
    let second = RawRelationalRunInput {
        node_id: node,
        episode_node_id: episode,
        direction_node_id: episode,
        session_order: 2,
        stream_offset: 0,
        start_known: true,
    };
    let scan = collect_plan(&case, ProtocolLimits::default())?;
    let plan = super::super::super::super::RecoveryPlan::default();
    let mut policy = super::super::super::super::normal_policy(&case)?;
    let mut extra = policy.relational_transform_plan.clone();
    extra.limits.max_total_bytes = 112 * 1024;
    policy.relational_incremental_plan = Some(extra);
    let mut executor =
        super::super::super::super::test_support::build_executor(&mut case, &plan, &policy)?;
    let peer = PeerCohort {
        endpoints_json: "{}".into(),
        direction: Direction::FirstToSecond,
    };
    let scope = "s".repeat(2048);
    executor.collect_raw_cohort("source", &scope, &peer, &[&first], &scan)?;
    assert_eq!(executor.relational_samples.incremental_cohorts.len(), 1);
    executor.collect_raw_cohort("source", &scope, &peer, &[&second], &scan)?;
    assert_eq!(
        executor
            .relational_samples
            .incremental_metadata_stop
            .as_deref(),
        Some("incremental_metadata_limit")
    );
    assert!(executor.relational_samples.incremental_cohorts.is_empty());
    assert_eq!(
        executor
            .relational_samples
            .cohorts
            .first()
            .ok_or("normal cohort is missing")?
            .active_samples()
            .count(),
        2
    );
    Ok(())
}

#[test]
fn normal_and_deep_admit_sessions_independently_at_record_limit() -> Result<(), Box<dyn Error>> {
    let (mut case, run, key) = input(true)?;
    let second = case.add_bytes_node("tcp_byte_run", b"second", Vec::new(), json!({}))?;
    let third = case.add_bytes_node("tcp_byte_run", b"third", Vec::new(), json!({}))?;
    let stored = |node_id, session| StoredSample {
        node_id,
        context: MessageContext {
            source: key.source_id.clone(),
            scope: key.scope_json.clone(),
            session,
            direction: key.direction,
        },
        session_order: session,
        direction_node_id: run.direction_node_id,
        episode_node_id: session,
        stream_offset: 0,
    };
    let incoming = [
        stored(run.node_id, run.episode_node_id),
        stored(second, run.episode_node_id),
        stored(third, run.episode_node_id + 1),
    ];
    let mut normal = SampleCohort::new(key.clone());
    let mut deep = SampleCohort::new(key);
    let normal_limits = l2_workbench::protocol::RelationalTransformLimits {
        max_sessions: 1,
        max_records_per_session: 1,
        ..Default::default()
    };
    let deep_limits = l2_workbench::protocol::RelationalTransformLimits {
        max_sessions: 2,
        max_records_per_session: 2,
        ..normal_limits
    };

    super::super::super::admit_sample_views(
        &case,
        Some(&mut normal),
        Some((&mut deep, deep_limits)),
        &incoming,
        normal_limits,
    )?;

    assert_eq!(
        normal
            .active_samples()
            .map(|sample| sample.node_id)
            .collect::<Vec<_>>(),
        vec![third]
    );
    assert_eq!(normal.omitted_sessions, 1);
    assert_eq!(normal.omitted_samples, 2);
    assert_eq!(
        deep.active_samples()
            .map(|sample| sample.node_id)
            .collect::<Vec<_>>(),
        vec![run.node_id, second, third]
    );
    assert_eq!(deep.omitted_sessions, 0);
    assert_eq!(deep.omitted_samples, 0);
    Ok(())
}

#[test]
fn normal_and_deep_admit_cohorts_at_their_own_limits() -> Result<(), Box<dyn Error>> {
    let (mut case, _, key) = input(true)?;
    let plan = super::super::super::super::RecoveryPlan::default();
    let mut policy = super::super::super::super::normal_policy(&case)?;
    policy.relational_transform_plan.limits.max_cohorts = 1;
    let mut extra = policy.relational_transform_plan.clone();
    extra.limits.max_cohorts = 2;
    policy.relational_incremental_plan = Some(extra);
    let mut executor =
        super::super::super::super::test_support::build_executor(&mut case, &plan, &policy)?;
    let mut other = key.clone();
    other.source_id = "other".to_owned();

    assert_eq!(
        executor.relational_cohort_index(key.clone(), 1, RelationalLane::Normal)?,
        Some(0)
    );
    assert_eq!(
        executor.relational_cohort_index(other.clone(), 1, RelationalLane::Normal)?,
        None
    );
    assert_eq!(
        executor.relational_cohort_index(key, 1, RelationalLane::Incremental)?,
        Some(0)
    );
    assert_eq!(
        executor.relational_cohort_index(other, 1, RelationalLane::Incremental)?,
        Some(1)
    );
    assert_eq!(
        executor.omissions.len(),
        1,
        "only the normal limit should omit a cohort"
    );
    Ok(())
}

#[test]
fn replay_history_identity_requires_matching_source_and_record_provenance()
-> Result<(), Box<dyn Error>> {
    let (_, run, key) = input(true)?;
    let sample = StoredSample {
        node_id: run.node_id,
        context: MessageContext {
            source: key.source_id.clone(),
            scope: key.scope_json.clone(),
            session: run.episode_node_id,
            direction: key.direction,
        },
        session_order: run.session_order,
        direction_node_id: run.direction_node_id,
        episode_node_id: run.episode_node_id,
        stream_offset: run.stream_offset,
    };
    let baseline = super::super::super::history_input_signature(
        &key,
        std::slice::from_ref(&sample),
        usize::MAX,
    )
    .ok_or("sample should fit the history limit")?;
    let mut changed_offset = sample.clone();
    changed_offset.stream_offset += 1;
    let changed = super::super::super::history_input_signature(&key, &[changed_offset], usize::MAX)
        .ok_or("changed sample should fit the history limit")?;
    assert_ne!(baseline, changed);
    let mut changed_source = sample.clone();
    changed_source.context.source = "other source".to_owned();
    assert!(
        super::super::super::history_input_signature(&key, &[changed_source], usize::MAX).is_none()
    );
    assert!(super::super::super::history_input_signature(&key, &[sample], 0).is_none());
    Ok(())
}

#[test]
fn evidence_stop_reports_unsearched_incremental_cohorts_once() -> Result<(), Box<dyn Error>> {
    let (mut case, run, key) = input(true)?;
    let other = case.add_bytes_node("tcp_byte_run", b"other", Vec::new(), json!({}))?;
    let plan = super::super::super::super::RecoveryPlan::default();
    let mut policy = super::super::super::super::normal_policy(&case)?;
    policy.relational_incremental_plan = Some(policy.relational_transform_plan.clone());
    let mut executor =
        super::super::super::super::test_support::build_executor(&mut case, &plan, &policy)?;
    let mut cohort = SampleCohort::new(key.clone());
    for (node_id, session) in [(run.node_id, 1), (other, 2)] {
        cohort.samples.push(StoredSample {
            node_id,
            context: MessageContext {
                source: key.source_id.clone(),
                scope: key.scope_json.clone(),
                session,
                direction: key.direction,
            },
            session_order: session,
            direction_node_id: session,
            episode_node_id: session,
            stream_offset: 0,
        });
    }
    executor.relational_samples.incremental_cohorts.push(cohort);
    executor.omit_unsearched_incremental_cohorts()?;
    executor.omit_unsearched_incremental_cohorts()?;
    assert_eq!(executor.omissions.len(), 1);
    assert!(matches!(
        executor.omissions.first(),
        Some(
            super::super::super::RecoveryOmission::RelationalTransformAnalysis {
                sessions_available: 2,
                search_exhaustive_within_plan: false,
                reason: Some(reason),
                ..
            }
        ) if reason == "incremental_evidence_limit"
    ));
    Ok(())
}
