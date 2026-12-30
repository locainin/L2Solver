use super::*;

pub(super) fn build_primary_fixture() -> TestResult<PrimaryFixture> {
    let mut case = Case::new();
    let source_id = capture(&mut case, "record-sessions")?;
    let framing = FramingKind::FixedSize { bytes: 14 };
    let messages = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
    ];
    let held_out = record(b"\x19\x82\xd1", 12, b"delta");
    let training =
        add_materialized_session(&mut case, &source_id, "scope-a", 10, 0, &messages, &framing)?;
    let held_out_session = add_materialized_session(
        &mut case,
        &source_id,
        "scope-a",
        20,
        0,
        std::slice::from_ref(&held_out),
        &framing,
    )?;
    let invalid_frames = add_invalid_frame_examples(&mut case, &source_id)?;
    let ambiguous_source_id = add_ambiguous_episode_parent(&mut case, held_out, &framing)?;
    let mut frame_nodes = training.frame_nodes;
    frame_nodes.extend(held_out_session.frame_nodes);
    let mut receipt_nodes = training.receipt_nodes;
    receipt_nodes.extend(held_out_session.receipt_nodes);
    Ok(PrimaryFixture {
        case,
        source_id,
        ambiguous_source_id,
        training_episode: training.episode_node,
        held_out_episode: held_out_session.episode_node,
        frame_nodes,
        receipt_nodes,
        omitted_frame: invalid_frames.missing_receipt,
        missing_basis_frame: invalid_frames.missing_selection_basis,
        malformed_basis_frame: invalid_frames.malformed_selection_basis,
    })
}

pub(super) fn add_invalid_frame_examples(
    case: &mut Case,
    source: &str,
) -> TestResult<InvalidFrameExamples> {
    let omitted =
        add_unmaterialized_frame(case, source, 30, Some(json!({"kind":"caller_supplied"})))?;
    let missing_basis = add_unmaterialized_frame(case, source, 31, None)?;
    let malformed_basis = add_unmaterialized_frame(
        case,
        source,
        32,
        Some(json!({"kind":"caller_supplied","report_node":9})),
    )?;
    Ok(InvalidFrameExamples {
        missing_receipt: omitted,
        missing_selection_basis: missing_basis,
        malformed_selection_basis: malformed_basis,
    })
}

pub(super) fn add_ambiguous_episode_parent(
    case: &mut Case,
    message: Vec<u8>,
    framing: &FramingKind,
) -> TestResult<String> {
    let source = capture(case, "ambiguous-episode-parent")?;
    let stream = [message];
    let session =
        add_materialized_session(case, &source, "scope-ambiguous", 30, 0, &stream, framing)?;
    let direction = case
        .edges()
        .expect("read fixture relationships")
        .iter()
        .find(|edge| edge.from == session.episode_node && edge.relation == "contains")
        .map(|edge| edge.to)
        .ok_or("ambiguous fixture direction is missing")?;
    let competing_episode = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        episode_details("scope-ambiguous", 30),
    )?;
    case.add_edge(Edge {
        from: competing_episode,
        to: direction,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Synthetic second episode creates ambiguous ancestry".to_owned(),
    })?;
    Ok(source)
}

pub(super) fn report_node(
    candidate: &l2_workbench::recovery::RecoveryCandidate,
) -> TestResult<u64> {
    match candidate.state() {
        RecoveryCandidateState::Finished {
            result: RecoveryResult::Hypothesis { node_id },
            ..
        } => Ok(*node_id),
        _ => Err("record discovery did not finish as a hypothesis report".into()),
    }
}

pub(super) fn assert_primary_report(
    report: &Value,
    fixture: &PrimaryFixture,
    report_node_id: u64,
) -> TestResult<()> {
    assert_eq!(report.get("version"), Some(&json!(3)));
    assert_eq!(report.get("result"), Some(&json!("hypotheses_found")));
    assert_eq!(
        report.get("search_exhaustive_within_plan"),
        Some(&json!(false))
    );
    assert_eq!(report.get("report_details_complete"), Some(&json!(true)));
    assert_eq!(
        report.pointer("/cohort/framing_rule"),
        Some(&json!({"kind":"fixed_size","bytes":14}))
    );
    assert_eq!(
        report.pointer("/partition/basis"),
        Some(&json!("complete_sessions"))
    );
    assert_eq!(
        report.pointer("/partition/training_session_nodes"),
        Some(&json!([fixture.training_episode]))
    );
    assert_eq!(
        report.pointer("/partition/held_out_session_nodes"),
        Some(&json!([fixture.held_out_episode]))
    );
    assert_report_inputs(
        &fixture.case,
        report,
        report_node_id,
        &fixture.frame_nodes,
        &fixture.receipt_nodes,
    )
}

pub(super) fn assert_report_inputs(
    case: &Case,
    report: &Value,
    report_node_id: u64,
    expected_frames: &[u64],
    expected_receipts: &[u64],
) -> TestResult<()> {
    assert_report_frame_references(case, report, report_node_id, expected_frames)?;
    let receipts = expected_frames
        .iter()
        .map(|frame_id| {
            case.edges()
                .expect("read fixture relationships")
                .iter()
                .find(|edge| {
                    edge.to == *frame_id
                        && edge.relation == "materialized"
                        && case.nodes().iter().any(|node| {
                            node.id == edge.from && node.kind == "custom_protocol_framing_receipt"
                        })
                })
                .map(|edge| edge.from)
                .ok_or_else(|| -> Box<dyn Error> {
                    Box::new(std::io::Error::other(
                        "materialized frame receipt link is missing",
                    ))
                })
        })
        .collect::<TestResult<Vec<_>>>()?;
    assert_eq!(receipts, expected_receipts);
    let first_frame_id = expected_frames
        .first()
        .copied()
        .ok_or("report has no expected frame")?;
    let first_frame = case
        .nodes()
        .iter()
        .find(|node| node.id == first_frame_id && node.kind == "custom_protocol_frame")
        .ok_or("first report frame does not resolve")?;
    assert!(first_frame.details.get("selection_basis").is_none());
    let first_receipt = case
        .node(*receipts.first().ok_or("first receipt id is missing")?)
        .ok_or("first frame receipt does not resolve")?;
    assert_eq!(
        first_receipt.details.get("selection_basis"),
        Some(&json!({"kind":"caller_supplied"}))
    );
    assert!(
        report
            .pointer("/schema_discovery/surviving")
            .and_then(Value::as_array)
            .is_some_and(|schemas| !schemas.is_empty())
    );
    assert!(report.pointer("/schema_proposal").is_some_and(|proposal| {
        proposal.get("search_exhaustive_within_plan") == Some(&Value::Bool(false))
    }));
    Ok(())
}

pub(super) fn assert_report_frame_references(
    case: &Case,
    report: &Value,
    report_node_id: u64,
    expected_frames: &[u64],
) -> TestResult<()> {
    let refs = report
        .pointer("/input_frame_refs")
        .and_then(Value::as_array)
        .ok_or("report input frame references are missing")?;
    let training_count = report
        .pointer("/partition/training_message_count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or("report training partition count is missing")?;
    let held_out_count = report
        .pointer("/partition/held_out_message_count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or("report held-out partition count is missing")?;
    assert_eq!(training_count + held_out_count, expected_frames.len());
    assert_eq!(refs.len(), expected_frames.len());
    for (index, (reference, expected_frame)) in refs.iter().zip(expected_frames).enumerate() {
        let fields = reference
            .as_array()
            .ok_or("report input reference is not a pair")?;
        assert_eq!(
            fields.first().and_then(Value::as_u64),
            Some(*expected_frame)
        );
        let expected_partition = if index < training_count {
            "training"
        } else {
            "held_out"
        };
        assert_eq!(
            fields.get(1).and_then(Value::as_str),
            Some(expected_partition)
        );
        let frame = case
            .nodes()
            .iter()
            .find(|node| node.id == *expected_frame && node.kind == "custom_protocol_frame")
            .ok_or("report frame reference does not resolve in its Case graph")?;
        assert!(
            case.edges()
                .expect("read fixture relationships")
                .iter()
                .any(|edge| {
                    edge.from == report_node_id
                        && edge.to == frame.id
                        && edge.relation == "record_discovery_input"
                })
        );
    }
    Ok(())
}

pub(super) fn assert_report_is_evidence_only(
    case: &Case,
    outcome: &super::super::RecoveryExecutionOutcome,
    report_node: u64,
) {
    let selected_receipts = case
        .edges()
        .expect("read fixture relationships")
        .iter()
        .filter(|edge| edge.from == report_node && edge.relation == "record_schema_selected_from")
        .map(|edge| edge.to)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!selected_receipts.is_empty());
    assert!(selected_receipts.iter().all(|receipt_id| {
        case.nodes()
            .iter()
            .any(|node| node.id == *receipt_id && node.kind == "record_parse_receipt")
    }));
    assert!(
        !case
            .edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == report_node
                    && matches!(edge.relation.as_str(), "derived_from" | "record_assembly")
            })
    );
    assert!(
        outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::AssembleRecords(_)))
    );
}

pub(super) fn assert_primary_omissions(
    outcome: &super::super::RecoveryExecutionOutcome,
    fixture: &PrimaryFixture,
) -> TestResult<()> {
    let source_omission = outcome
        .omissions
        .iter()
        .find_map(|omission| match omission {
            super::super::RecoveryOmission::RecordDiscoveryInputs {
                source_id: Some(source),
                omitted_frames: 3,
                reason_counts,
                examples,
            } if source == &fixture.source_id => Some((reason_counts, examples)),
            _ => None,
        });
    let (reason_counts, examples) =
        source_omission.ok_or("expected source input omissions with retained examples")?;
    assert_eq!(
        reason_counts.get("missing_materialization_receipt"),
        Some(&1)
    );
    assert_eq!(
        reason_counts.get("missing_framing_selection_evidence"),
        Some(&1)
    );
    assert_eq!(
        reason_counts.get("invalid_framing_selection_evidence"),
        Some(&1)
    );
    assert!(
        [
            fixture.omitted_frame,
            fixture.missing_basis_frame,
            fixture.malformed_basis_frame,
        ]
        .iter()
        .all(|frame_id| examples.iter().any(|example| {
            example.get("frame_node_id").and_then(Value::as_u64) == Some(*frame_id)
        }))
    );
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::RecoveryOmission::RecordDiscoveryInputs {
            source_id: Some(source),
            reason_counts,
            ..
        } if source == &fixture.ambiguous_source_id
            && reason_counts.get("ambiguous_conversation_context") == Some(&1)
    )));
    Ok(())
}
