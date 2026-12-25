use super::*;

#[test]
fn compact_record_reports_do_not_hide_typed_schema_scheduling() -> TestResult<()> {
    let mut case = Case::new();
    let source = capture(&mut case, "compact-record-report")?;
    let framing = FramingKind::FixedSize { bytes: 14 };
    let sessions = vec![
        vec![
            record(b"\x19\x82\xd1", 1, b"alpha"),
            record(b"\x19\x82\xd1", 2, b"bravo"),
            record(b"\x19\x82\xd1", 3, b"delta"),
        ],
        vec![
            record(b"\x19\x82\xd1", 4, b"echo!"),
            record(b"\x19\x82\xd1", 5, b"foxtg"),
            record(b"\x19\x82\xd1", 6, b"hotel"),
        ],
    ];
    let session_frames = add_compact_report_sessions(&mut case, &source, &sessions, &framing)?;
    let mut policy = normal_policy(&case)?;
    policy.resources.max_output_bytes = 4_096;
    let limits = policy.record_schema_proposal_limits;
    let (expected_schemas, falsification_count) = typed_survivor_schemas(&sessions, limits)?;
    assert_ne!(expected_schemas.len(), 0);

    let plan = RecoveryPlan {
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let outcome = execute(&mut case, &plan, &policy)?;
    let candidate = outcome
        .candidates
        .iter()
        .find(|candidate| candidate.task() == &RecoveryTask::RecordDiscovery)
        .ok_or("compact record discovery candidate is missing")?;
    let report = decode_report(&case, report_node(candidate)?)?;
    let cohort_frame_ids = session_frames.iter().flatten().copied().collect::<Vec<_>>();
    let cohort_frame_set = cohort_frame_ids.iter().copied().collect();
    let report_node_id = report_node(candidate)?;
    assert_compact_report_details_omitted(
        &case,
        report_node_id,
        &report,
        &cohort_frame_ids,
        &outcome.omissions,
        &source,
        (expected_schemas.len(), falsification_count),
    )?;

    assert_scheduled_record_assemblies(
        &outcome,
        &expected_schemas,
        &session_frames,
        &cohort_frame_set,
    )?;
    Ok(())
}

fn add_compact_report_sessions(
    case: &mut Case,
    source: &str,
    sessions: &[Vec<Vec<u8>>],
    framing: &FramingKind,
) -> TestResult<Vec<Vec<u64>>> {
    let mut session_frames = Vec::new();
    for (session_index, messages) in sessions.iter().enumerate() {
        let packet = u64::try_from(session_index)?
            .checked_mul(10)
            .and_then(|value| value.checked_add(10))
            .ok_or("compact report packet number overflow")?;
        let materialized =
            add_materialized_session(case, source, "compact-scope", packet, 0, messages, framing)?;
        session_frames.push(materialized.frame_nodes);
    }
    Ok(session_frames)
}

fn assert_compact_report_details_omitted(
    case: &Case,
    report_node_id: u64,
    report: &Value,
    expected_frames: &[u64],
    omissions: &[super::super::RecoveryOmission],
    source: &str,
    expected_counts: (usize, usize),
) -> TestResult<()> {
    let (expected_schema_count, falsification_count) = expected_counts;
    assert_eq!(report.get("report_details_complete"), Some(&json!(false)));
    assert_eq!(report.get("version"), Some(&json!(3)));
    assert!(report.get("schema_proposal").is_none());
    assert!(report.get("schema_discovery").is_none());
    assert!(report.get("input_frames").is_none());
    assert_report_frame_references(case, report, report_node_id, expected_frames)?;
    assert_eq!(
        report.pointer("/report_detail_omissions/input_frame_descriptors"),
        Some(&json!(expected_frames.len()))
    );
    assert_eq!(
        report.pointer("/report_detail_omissions/schema_proposal_details"),
        Some(&json!(1))
    );
    assert_eq!(
        report.pointer("/report_detail_omissions/schema_survivor_details"),
        Some(&json!(expected_schema_count))
    );
    assert_eq!(
        report.pointer("/report_detail_omissions/schema_falsification_details"),
        Some(&json!(falsification_count))
    );
    assert!(omissions.iter().any(|omission| matches!(
        omission,
        super::super::RecoveryOmission::RecordDiscoveryReportDetails {
            source_id: omitted_source,
            omitted_input_frames,
            omitted_schema_proposals: 1,
            omitted_surviving_schemas,
            omitted_falsification_details,
        } if omitted_source == source
            && *omitted_input_frames == expected_frames.len()
            && *omitted_surviving_schemas == expected_schema_count
            && *omitted_falsification_details == falsification_count
    )));
    Ok(())
}

#[test]
fn report_node_and_edge_quota_exhaustion_roll_back_atomically() -> TestResult<()> {
    for (fill_nodes, resource) in [
        (true, RecoveryResource::EvidenceNodes),
        (false, RecoveryResource::EvidenceEdges),
    ] {
        let mut fixture = build_primary_fixture()?;
        if fill_nodes {
            fill_case_nodes_to_quota(&mut fixture.case)?;
        } else {
            fill_case_edges_to_quota(&mut fixture.case)?;
        }
        let before = fixture.case.try_clone()?;
        let policy = normal_policy(&fixture.case)?;
        let outcome = run_record_discovery_only(&mut fixture.case, &recovery_plan(), &policy)?;
        assert_record_report_quota_rollback(
            &fixture.case,
            &before,
            &outcome,
            &fixture.frame_nodes,
            resource,
        )?;
    }
    Ok(())
}

#[test]
fn record_input_omissions_survive_case_scan_work_exhaustion() -> TestResult<()> {
    let (mut case, source, mut policy) = record_input_omission_fixture()?;
    let available_work = policy.resources.max_work_bytes;
    policy.resources.max_work_bytes = 0;
    let plan = RecoveryPlan {
        discover_records: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy)?;

    assert_record_input_and_learning_omissions(&outcome, &source, 3, [0, 0, 0])?;
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::RecordDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            ..
        }
    )));
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| candidate.task() == &RecoveryTask::RecordDiscovery)
    );

    policy.resources.max_work_bytes = available_work;
    let admitted_outcome = execute(&mut case, &plan, &policy)?;
    assert_record_input_and_learning_omissions(&admitted_outcome, &source, 6, [1, 1, 1])
}

fn record_input_omission_fixture()
-> TestResult<(Case, String, super::super::RecoveryExecutionPolicy)> {
    let mut case = Case::new();
    let source = capture(&mut case, "record-input-omission-accounting")?;
    let framing = FramingKind::FixedSize { bytes: 14 };
    let duplicate_session = add_materialized_session(
        &mut case,
        &source,
        "duplicate-scope",
        10,
        0,
        &[record(b"\x19\x82\xd1", 1, b"alpha")],
        &framing,
    )?;
    let duplicate_frame = duplicate_session
        .frame_nodes
        .first()
        .copied()
        .ok_or("duplicate session frame is missing")?;
    duplicate_materialized_frame(&mut case, duplicate_frame)?;
    let message_limit_messages = [
        record(b"\x19\x82\xd1", 1, b"bravo"),
        record(b"\x19\x82\xd1", 2, b"delta"),
    ];
    let message_limit_session = add_materialized_session(
        &mut case,
        &source,
        "message-limit-scope",
        20,
        0,
        &message_limit_messages,
        &framing,
    )?;
    assert_eq!(message_limit_session.frame_nodes.len(), 2);
    let byte_limit_framing = FramingKind::FixedSize { bytes: 31 };
    let byte_limit_messages = [record(b"\x19\x82\xd1", 1, &[b'x'; 22])];
    let byte_limit_session = add_materialized_session(
        &mut case,
        &source,
        "byte-limit-scope",
        30,
        0,
        &byte_limit_messages,
        &byte_limit_framing,
    )?;
    assert_eq!(byte_limit_session.frame_nodes.len(), 1);
    let combined_limit_framing = FramingKind::FixedSize { bytes: 20 };
    let combined_limit_messages = [
        record(b"\x19\x82\xd1", 1, &[b'y'; 11]),
        record(b"\x19\x82\xd1", 2, &[b'z'; 11]),
    ];
    let combined_limit_session = add_materialized_session(
        &mut case,
        &source,
        "combined-limit-scope",
        40,
        0,
        &combined_limit_messages,
        &combined_limit_framing,
    )?;
    assert_eq!(combined_limit_session.frame_nodes.len(), 2);
    add_unmaterialized_frame(
        &mut case,
        &source,
        30,
        Some(json!({"kind":"caller_supplied"})),
    )?;

    let mut policy = normal_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 1;
    policy
        .record_schema_proposal_limits
        .discovery
        .record_limits
        .max_input_bytes = 30;
    Ok((case, source, policy))
}

fn assert_record_input_and_learning_omissions(
    outcome: &super::super::RecoveryExecutionOutcome,
    source: &str,
    expected_total: usize,
    learning_counts: [usize; 3],
) -> TestResult<()> {
    let (omitted_frames, reasons) = outcome
        .omissions
        .iter()
        .find_map(|omission| match omission {
            super::super::RecoveryOmission::RecordDiscoveryInputs {
                source_id: Some(omitted_source),
                omitted_frames,
                reason_counts,
                ..
            } if omitted_source == source => Some((*omitted_frames, reason_counts)),
            _ => None,
        })
        .ok_or_else(|| std::io::Error::other("record discovery input omissions were lost"))?;
    assert_eq!(omitted_frames, 3);
    assert_eq!(reasons.values().sum::<usize>(), omitted_frames);
    assert_eq!(
        reasons.len(),
        2,
        "training limits must not be reported as invalid input"
    );
    assert_eq!(reasons.get("missing_materialization_receipt"), Some(&1));
    assert_eq!(reasons.get("duplicate_receipt_frame_index"), Some(&2));
    let learning = assert_record_learning_omissions(outcome, source, learning_counts)?;
    assert_eq!(omitted_frames + learning, expected_total);
    Ok(())
}

fn assert_record_learning_omissions(
    outcome: &super::super::RecoveryExecutionOutcome,
    source: &str,
    expected: [usize; 3],
) -> TestResult<usize> {
    let observation = outcome
        .omissions
        .iter()
        .find_map(|omission| match omission {
            super::super::RecoveryOmission::RecordDiscoveryLearningSample {
                source_id: Some(omitted_source),
                unsampled_frames,
                reason_counts,
                ..
            } if omitted_source == source => {
                Some((*unsampled_frames, reason_counts, omission.to_string()))
            }
            _ => None,
        });
    let total = expected.iter().sum::<usize>();
    if total == 0 {
        assert!(observation.is_none());
        return Ok(0);
    }
    let (count, reasons, formatted) = observation.ok_or("record learning limits were lost")?;
    assert_eq!(count, total);
    assert_eq!(reasons.values().sum::<usize>(), total);
    assert_eq!(
        reasons.len(),
        expected.iter().filter(|count| **count > 0).count()
    );
    assert!(formatted.contains("remain available for full schema application"));
    for (reason, count) in [
        "learning_prefix_message_count_limit",
        "learning_prefix_aggregate_byte_limit",
        "learning_prefix_message_and_byte_limits",
    ]
    .into_iter()
    .zip(expected)
    {
        assert_eq!(reasons.get(reason), (count > 0).then_some(&count));
        if count > 0 {
            assert!(formatted.contains(reason));
        }
    }
    Ok(count)
}
