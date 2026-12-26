use super::*;

#[test]
fn record_discovery_uses_only_materialized_frames_and_keeps_sessions_whole() -> TestResult<()> {
    let mut fixture = build_primary_fixture()?;
    let policy = normal_policy(&fixture.case)?;
    let outcome = execute(&mut fixture.case, &recovery_plan(), &policy)?;
    let candidate = record_candidate(&outcome, &fixture.frame_nodes)?;
    let node_id = report_node(candidate)?;
    let report = decode_report(&fixture.case, node_id)?;

    assert_primary_report(&report, &fixture, node_id)?;
    assert_report_is_evidence_only(&fixture.case, &outcome, node_id);
    assert_primary_omissions(&outcome, &fixture)?;
    assert!(!super::super::discovery_input_coverage_complete(
        &outcome.omissions
    ));
    assert!(super::super::report_details_complete(&outcome.omissions));
    Ok(())
}

#[test]
fn post_materialization_discovery_schedules_every_surviving_schema_per_conversation()
-> TestResult<()> {
    let (mut case, sessions) = build_post_materialization_fixture()?;
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "custom_protocol_frame")
    );

    let policy = normal_policy(&case)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 14 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy)?;

    let discovery_candidates = outcome
        .candidates
        .iter()
        .filter(|candidate| candidate.task() == &RecoveryTask::RecordDiscovery)
        .collect::<Vec<_>>();
    assert_eq!(discovery_candidates.len(), 2);
    let mut discovery_by_runs = std::collections::BTreeMap::new();
    for candidate in discovery_candidates {
        let run_ids = candidate_run_ids(&case, candidate)?;
        assert!(
            discovery_by_runs.insert(run_ids, candidate).is_none(),
            "a session cohort was scheduled more than once"
        );
    }
    let limits = policy.record_schema_proposal_limits;
    for scope in ["conversation-a", "conversation-b"] {
        let cohort_sessions = sessions
            .iter()
            .filter(|session| session.scope == scope)
            .collect::<Vec<_>>();
        let run_ids = cohort_sessions
            .iter()
            .map(|session| session.run_node)
            .collect::<std::collections::BTreeSet<_>>();
        let candidate = discovery_by_runs
            .get(&run_ids)
            .copied()
            .ok_or("record discovery did not preserve the exact conversation cohort")?;
        assert_cohort_record_scheduling(
            &case,
            &outcome,
            candidate,
            &cohort_sessions,
            scope,
            limits,
        )?;
    }
    let training_a = sessions
        .iter()
        .find(|session| session.scope == "conversation-a")
        .ok_or("conversation A training session is missing")?;
    let training_b = sessions
        .iter()
        .find(|session| session.scope == "conversation-b")
        .ok_or("conversation B training session is missing")?;
    assert_eq!(training_a.messages, training_b.messages);
    assert_ne!(training_a.run_node, training_b.run_node);
    Ok(())
}

fn build_post_materialization_fixture() -> TestResult<(Case, Vec<UnframedSession>)> {
    let mut case = Case::new();
    let source = capture(&mut case, "post-framing-record-discovery")?;
    let sessions = add_unframed_sessions(
        &mut case,
        &source,
        vec![
            (
                "conversation-a",
                vec![
                    vec![
                        record(b"\x19\x82\xd1", 1, b"alpha"),
                        record(b"\x19\x82\xd1", 2, b"bravo"),
                        record(b"\x19\x82\xd1", 3, b"delta"),
                    ],
                    vec![
                        record(b"\x19\x82\xd1", 1, b"echo!"),
                        record(b"\x19\x82\xd1", 2, b"foxtg"),
                        record(b"\x19\x82\xd1", 3, b"hotel"),
                    ],
                ],
            ),
            (
                "conversation-b",
                vec![
                    vec![
                        record(b"\x19\x82\xd1", 1, b"alpha"),
                        record(b"\x19\x82\xd1", 2, b"bravo"),
                        record(b"\x19\x82\xd1", 3, b"delta"),
                    ],
                    vec![
                        record(b"\x19\x82\xd1", 1, b"peach"),
                        record(b"\x19\x82\xd1", 2, b"grape"),
                        record(b"\x19\x82\xd1", 3, b"berry"),
                    ],
                ],
            ),
        ],
    )?;
    Ok((case, sessions))
}

#[test]
fn automatic_framing_materialization_reaches_the_record_discovery_barrier() -> TestResult<()> {
    let mut case = Case::new();
    let source = capture(&mut case, "automatic-record-barrier")?;
    let context = add_session_context(&mut case, "automatic-scope", 1, 0, 8)?;
    let run = add_tcp_run_in_context(&mut case, &source, context.direction_node, 1, b"one|two|")?;
    let policy = normal_policy(&case)?;
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy)?;

    assert!(outcome.resources.record_phase_work_charged > 0);
    assert_eq!(
        outcome.resources.record_phase_work_remaining,
        outcome
            .resources
            .max_record_phase_work
            .checked_sub(outcome.resources.record_phase_work_charged)
            .ok_or("record phase work exceeded its immutable allowance")?
    );
    assert!(!outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::RecordDiscovery | RecoveryTask::AssembleRecords(_),
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            ..
        }
    )));

    let discovery = outcome
        .candidates
        .iter()
        .find(|candidate| candidate.task() == &RecoveryTask::FramingDiscovery)
        .ok_or("automatic framing discovery candidate is missing")?;
    assert_eq!(
        discovery
            .inputs()
            .iter()
            .flat_map(l2_workbench::recovery::RecoveryInput::origin_node_ids)
            .copied()
            .collect::<Vec<_>>(),
        [run]
    );
    let record_discoveries = outcome
        .candidates
        .iter()
        .filter(|candidate| candidate.task() == &RecoveryTask::RecordDiscovery)
        .collect::<Vec<_>>();
    assert_ne!(record_discoveries.len(), 0);
    let materialized_frames = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .map(|node| node.id)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!materialized_frames.is_empty());
    for candidate in record_discoveries {
        let frame_ids = candidate
            .inputs()
            .iter()
            .flat_map(l2_workbench::recovery::RecoveryInput::origin_node_ids)
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert!(!frame_ids.is_empty());
        assert!(frame_ids.is_subset(&materialized_frames));
        for frame_id in frame_ids {
            assert!(case.edges().iter().any(|edge| {
                edge.to == frame_id
                    && edge.relation == "materialized"
                    && case.nodes().iter().any(|node| {
                        node.id == edge.from && node.kind == "custom_protocol_framing_receipt"
                    })
            }));
        }
    }
    Ok(())
}

#[test]
fn single_session_relational_cohort_is_informational_and_does_not_block_recovery() -> TestResult<()>
{
    let mut case = Case::new();
    let source = capture(&mut case, "single-session-relational-input")?;
    let wire = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\nPK\x03\x04";
    let context = add_session_context(&mut case, "single-session-http", 1, 0, wire.len())?;
    add_tcp_run_in_context(&mut case, &source, context.direction_node, 1, wire)?;

    let summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Normal,
        64 * 1024 * 1024,
        None,
        None,
        None,
    )?;
    let relational_reports = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "recovery_relational_transform_report")
        .filter_map(|node| node.blob.as_deref())
        .filter_map(|blob_id| case.blob(blob_id))
        .filter_map(|blob| serde_json::from_slice::<Value>(&blob.bytes).ok())
        .collect::<Vec<_>>();

    assert!(
        !relational_reports.is_empty(),
        "the observed one-session cohort should have an informational relational report"
    );
    assert!(
        relational_reports
            .iter()
            .all(|report| report.get("sessions_available").and_then(Value::as_u64) == Some(1)),
        "the report should describe the available single-session evidence"
    );
    assert!(
        relational_reports.iter().all(|report| {
            report.get("result").and_then(Value::as_str)
                == Some("not_eligible_for_independent_session_checks")
        }),
        "single-session cohorts should be reported as ineligible without implying a search ran"
    );
    assert!(
        !summary.omissions.iter().any(|omission| matches!(
            omission,
            super::super::RecoveryOmission::RelationalTransformAnalysis { .. }
        )),
        "lack of an independent held-out session is informational and must not block recovery"
    );
    Ok(())
}

#[test]
fn default_recovery_learns_and_applies_session_relative_record_transform() -> TestResult<()> {
    let mut fixture = build_session_relative_fixture()?;
    let summary = recover_case_with_job(
        &mut fixture.case,
        RecoveryProfile::Normal,
        64 * 1024 * 1024,
        None,
        None,
        None,
    )?;
    assert!(
        summary.discovery.input_coverage_complete,
        "omissions={:?}",
        summary.omissions
    );
    assert_session_relative_recovery(&fixture.case, &fixture.plaintext, &fixture.episode_nodes)
}

#[test]
fn deep_recovery_preserves_normal_exact_artifact_and_source_provenance() -> TestResult<()> {
    let mut normal_fixture = build_session_relative_fixture()?;
    recover_case_with_job(
        &mut normal_fixture.case,
        RecoveryProfile::Normal,
        64 * 1024 * 1024,
        None,
        None,
        None,
    )?;
    assert_session_relative_recovery(
        &normal_fixture.case,
        &normal_fixture.plaintext,
        &normal_fixture.episode_nodes,
    )?;
    let (_, _, normal_output) =
        select_session_relative_report(&normal_fixture.case, &normal_fixture.plaintext)
            .ok_or("normal recovery omitted the exact artifact")?;

    let mut deep_fixture = build_session_relative_fixture()?;
    let deep_summary = recover_case_with_job(
        &mut deep_fixture.case,
        RecoveryProfile::Deep,
        64 * 1024 * 1024,
        None,
        None,
        None,
    )?;
    assert_session_relative_recovery(
        &deep_fixture.case,
        &deep_fixture.plaintext,
        &deep_fixture.episode_nodes,
    )?;
    let (_, _, deep_output) =
        select_session_relative_report(&deep_fixture.case, &deep_fixture.plaintext)
            .ok_or("deep recovery omitted the exact artifact")?;
    let normal_inputs = relational_output_sources(&normal_fixture.case, normal_output)?;
    assert_ne!(normal_inputs.len(), 0);
    assert_eq!(
        relational_output_sources(&deep_fixture.case, deep_output)?,
        normal_inputs
    );
    let first_inc = deep_fixture
        .case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_relational_transform_report")
        .find_map(|n| {
            let report: Value =
                serde_json::from_slice(&deep_fixture.case.blob(n.blob.as_deref()?)?.bytes).ok()?;
            (report.get("search_lane").and_then(Value::as_str) == Some("incremental"))
                .then_some(n.id)
        });
    if let Some(inc) = first_inc {
        assert!(
            inc > deep_output,
            "normal output must be published before incremental search begins"
        );
    } else {
        assert!(deep_summary.omissions.iter().any(|o| matches!(
            o, RecoveryOmission::RelationalTransformAnalysis { reason: Some(r), .. } if r == "incremental_evidence_limit"
        )));
    }
    Ok(())
}
