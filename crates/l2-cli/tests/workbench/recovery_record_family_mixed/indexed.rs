use super::*;
use crate::workbench::framing_materialize::{
    FramingSelectionBasis, commit_recovery, prepare_recovery_with_basis,
};

fn paged_fixture(change: HeldoutChange) -> TestResult<MixedFixture> {
    index_prefix(mixed_fixture(change)?)
}

fn index_prefix(mut fixture: MixedFixture) -> TestResult<MixedFixture> {
    let framing = fixture.plan.framings.pop().ok_or("missing fixed framing")?;
    let report_node = fixture.case.add_bytes_node(
        "recovery_framing_discovery_report",
        &serde_json::to_vec(&json!({
            "version":1,
            "case_scope":"current_case",
            "source_id":"fixture-source",
            "cohort":{"scope":"fixture"},
            "bootstrap":{"hypotheses":[framing]},
        }))?,
        Vec::new(),
        json!({"report_schema_version":1,"fixed_frame_share":4}),
    )?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    for session in &fixture.sessions {
        let prepared = prepare_recovery_with_basis(
            &fixture.case,
            session.run_node,
            &framing,
            basis,
            Some(&std::env::temp_dir()),
        )?;
        let outcome = commit_recovery(&mut fixture.case, prepared)?;
        assert_eq!(outcome.frame_nodes.len(), 4);
        assert!(session.messages.len() > 4);
    }
    Ok(fixture)
}

#[test]
fn frozen_selector_reads_indexed_records_across_sessions() -> TestResult<()> {
    let MixedFixture {
        mut case,
        sessions,
        archives,
        plan,
        policy,
    } = paged_fixture(HeldoutChange::None)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    case.validate()?;
    assert_exact_archives(&MixedRun {
        case,
        sessions,
        archives,
        outcome,
    })
}

#[test]
fn corrupt_indexed_member_keeps_ordinal_and_strict_rejection() -> TestResult<()> {
    let MixedFixture {
        mut case,
        sessions,
        archives,
        plan,
        policy,
    } = paged_fixture(HeldoutChange::CorruptData)?;
    let damaged = sessions.get(2).ok_or("missing damaged session")?;
    let ordinal = damaged.messages.len() - 2;
    let outcome = execute(&mut case, &plan, &policy)?;
    let frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "record_application_frame"
                && node.details.get("input_node") == Some(&json!(damaged.run_node))
                && node.details.get("frame_index") == Some(&json!(ordinal))
        })
        .ok_or("unread indexed data frame")?;
    assert_eq!(
        frame.details.get("stream_start"),
        Some(&json!(ordinal * FRAME_BYTES))
    );
    assert_eq!(
        frame.details.get("stream_end"),
        Some(&json!((ordinal + 1) * FRAME_BYTES))
    );
    assert_eq!(
        case.blob(frame.blob.as_deref().ok_or("missing projected blob")?)
            .map(|blob| &blob.bytes),
        damaged.messages.get(ordinal)
    );
    let original = case
        .node(damaged.run_node)
        .and_then(|node| node.ranges.first())
        .ok_or("missing TCP source range")?;
    let [mapping] = frame.ranges.as_slice() else {
        return Err("expected one mapped source range".into());
    };
    assert_eq!(mapping.packet, original.packet);
    assert_eq!(
        mapping.offset,
        original.offset + u64::try_from(ordinal * FRAME_BYTES)?
    );
    assert_eq!(mapping.length, u64::try_from(FRAME_BYTES)?);
    assert!(outcome.omissions.iter().any(|item| matches!(
        item,
        RecoveryOmission::RecordInputRejected { input_node_id, .. } if *input_node_id == frame.id
    )));
    for (index, archive) in archives.iter().enumerate() {
        if index != 2 {
            assert!(case.blobs().iter().any(|blob| &blob.bytes == archive));
        }
    }
    case.validate()?;
    Ok(())
}

#[test]
fn indexed_projection_rolls_back_on_case_quota() -> TestResult<()> {
    use l2_workbench::{evidence::MAX_NODES, recovery::RecoveryResource};
    let MixedFixture {
        mut case,
        plan,
        policy,
        ..
    } = paged_fixture(HeldoutChange::None)?;
    let frames = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .map(|node| node.id)
        .collect::<Vec<_>>();
    // Allow a report and some projected members, then force an atomic rollback
    while case.nodes().len() < MAX_NODES - 5 {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    }
    let before = case.try_clone()?;
    let outcome = super::super::run_record_discovery_only(&mut case, &plan, &policy)?;
    super::super::assert_record_report_quota_rollback(
        &case,
        &before,
        &outcome,
        &frames,
        RecoveryResource::EvidenceNodes,
    )
}

fn large_fixture(occurrences: usize, delimiter: bool) -> TestResult<MixedFixture> {
    let mut fixture = mixed_fixture(HeldoutChange::None)?;
    // A single frozen schema isolates application cost from the discovery breadth
    fixture
        .policy
        .record_schema_proposal_limits
        .discovery
        .max_survivors = 1;
    let mut case = Case::new();
    let source = capture(&mut case, "indexed-selection-limit")?;
    let mut messages = Vec::new();
    for session in fixture.sessions {
        let mut frames = session.messages;
        let data = frames.first().ok_or("missing data member")?.clone();
        // Many independent occurrences share the same bytes and span several pages
        frames.resize(occurrences, data);
        if delimiter {
            // Keep record lengths and selectors intact. Only payload values change
            for frame in &mut frames {
                let (last, body) = frame.split_last_mut().ok_or("empty frame")?;
                for byte in body.iter_mut().filter(|byte| **byte == 255) {
                    *byte = 254;
                }
                *last = 255;
            }
        }
        messages.push(frames);
    }
    fixture.sessions = add_unframed_sessions(&mut case, &source, vec![("mixed", messages)])?;
    fixture.case = case;
    if delimiter {
        fixture.plan.framings = vec![FramingKind::Delimiter { byte: 255 }];
    }
    index_prefix(fixture)
}

#[test]
fn large_indexed_family_assembles_across_pages() -> TestResult<()> {
    assert_indexed_selection(1_200, false)
}

#[test]
fn crowded_cohort_preserves_each_selected_ordinal() -> TestResult<()> {
    // Individual projections would consume more nodes than remain in this case
    assert_indexed_selection(42, true)
}

#[test]
fn multi_page_selection_keeps_an_ordered_run_per_session() -> TestResult<()> {
    assert_indexed_selection(192, false)
}

fn assert_indexed_selection(occurrences: usize, crowded: bool) -> TestResult<()> {
    let MixedFixture {
        mut case,
        plan,
        policy,
        sessions,
        ..
    } = large_fixture(occurrences, false)?;
    if crowded {
        // Use the in-memory graph to exercise genuine node pressure
        while case.nodes().len() < case.node_limit() - 128 {
            case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
        }
    }
    let outcome = execute(&mut case, &plan, &policy)?;
    assert_selection_report(&case, &sessions)?;
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|omission| matches!(omission, RecoveryOmission::RecordDiscoveryInputs { .. }))
    );
    assert_session_ordinals(&case, &sessions)?;
    assert!(
        case.nodes()
            .iter()
            .filter(|n| n.kind == "record_application_frame")
            .count()
            < 100
    );
    case.validate()?;
    Ok(())
}

fn assert_selection_report(case: &Case, sessions: &[UnframedSession]) -> TestResult<()> {
    let expected = sessions
        .iter()
        .flat_map(|session| &session.messages)
        .filter(|frame| frame.first() == Some(&0x51))
        .count();
    let total: usize = sessions.iter().map(|session| session.messages.len()).sum();
    let mut uniform = false;
    let mut found = false;
    for node in case.nodes().iter().filter(|node| node.kind == REPORT_KIND) {
        let report = decode_report(case, node.id)?;
        if report.get("family_selection").is_none()
            && report.pointer("/application/eligible_frame_count") == Some(&json!(total))
        {
            // Each run already materialized four records for discovery
            assert_eq!(
                report.pointer("/application/paged_inputs/selected"),
                Some(&json!(total - 4 * sessions.len()))
            );
            uniform = true;
        }
        if report.pointer("/family_selection/selected_frame_count") == Some(&json!(expected)) {
            found = true;
            assert_eq!(
                report.pointer("/application/paged_inputs/incomplete"),
                Some(&Value::Bool(false))
            );
            assert_eq!(
                report.pointer("/application/paged_inputs/individual"),
                Some(&Value::Bool(false))
            );
        }
    }
    assert!(uniform && found);
    Ok(())
}

fn assert_session_ordinals(case: &Case, sessions: &[UnframedSession]) -> TestResult<()> {
    // Repeated payloads share a digest. Check each ordinal and its original
    // run as well, so one physical occurrence cannot stand in for another
    for session in sessions {
        let selected = session
            .messages
            .iter()
            .enumerate()
            .filter(|(_, frame)| frame.first() == Some(&0x51))
            .collect::<Vec<_>>();
        let mut matched = false;
        for node in case.nodes().iter().filter(|n| {
            n.kind == "record_parse_receipt"
                && n.details.get("input_count") == Some(&json!(selected.len()))
        }) {
            let receipt = super::super::decode_json_node(case, node.id)?;
            let inputs = receipt
                .get("inputs")
                .and_then(Value::as_array)
                .ok_or("missing inputs")?;
            let projection = inputs
                .first()
                .and_then(|input| input.get("input_node"))
                .and_then(Value::as_u64)
                .and_then(|id| case.node(id))
                .ok_or("missing projection")?;
            if projection.kind != "record_application_run"
                || projection.details.get("input_node") != Some(&json!(session.run_node))
            {
                continue;
            }
            assert_eq!(inputs.len(), selected.len());
            for (input, (ordinal, bytes)) in inputs.iter().zip(&selected) {
                assert_eq!(input.get("input_node"), Some(&json!(projection.id)));
                assert_eq!(input.get("frame_index"), Some(&json!(ordinal)));
                assert_eq!(
                    input.get("input_sha256"),
                    Some(&json!(l2_workbench::sha256(bytes)))
                );
            }
            matched = true;
            break;
        }
        assert!(
            matched,
            "missing final selected record for {}",
            session.run_node
        );
    }
    Ok(())
}

#[test]
fn automatic_families_retain_the_last_record_of_every_large_session() -> TestResult<()> {
    check_large_sessions(false)
}

#[test]
fn delimiter_families_include_the_last_ordinal_of_each_session() -> TestResult<()> {
    check_large_sessions(true)
}

fn check_large_sessions(delimiter: bool) -> TestResult<()> {
    let MixedFixture {
        mut case,
        plan,
        policy,
        sessions,
        ..
    } = large_fixture(4101, delimiter)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|omission| matches!(omission, RecoveryOmission::RecordDiscoveryInputs { .. }))
    );
    for session in &sessions {
        let count = session
            .messages
            .iter()
            .filter(|m| m.first() == Some(&0x51))
            .count();
        let receipt = case
            .nodes()
            .iter()
            .find(|n| {
                n.kind == "record_parse_receipt"
                    && n.details.pointer("/paged_input/selected") == Some(&json!(count))
                    && n.details
                        .get("input_node")
                        .and_then(Value::as_u64)
                        .and_then(|id| case.node(id))
                        .is_some_and(|run| {
                            run.details.get("input_node") == Some(&json!(session.run_node))
                        })
            })
            .ok_or("missing large family receipt")?;
        let body = super::super::decode_json_node(&case, receipt.id)?;
        assert_eq!(
            body.pointer("/paged_input/end_frame"),
            Some(&json!(session.messages.len()))
        );
        // Sequence sorting moves the repeated zero-sequence message away from
        // the end. Resolve it through its absolute source offset instead
        let final_offset = session.messages.len() * FRAME_BYTES;
        let parts = body
            .pointer("/assembly/groups/0/parts")
            .and_then(Value::as_array)
            .ok_or("missing record mappings")?;
        assert_eq!(parts.len(), count);
        assert!(
            parts
                .iter()
                .any(|part| part.pointer("/input/end") == Some(&json!(final_offset)))
        );
    }
    case.validate()?;
    Ok(())
}
