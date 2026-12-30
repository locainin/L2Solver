use super::*;

#[test]
fn transform_limit_never_certifies_a_negative() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "limited", 1_000_000)?;
    let count = 30_000;
    add_tcp_run(
        &mut case,
        &source,
        "scope-a",
        1,
        0,
        0,
        &[0x81; 8].repeat(count),
    )?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let mut policy = framing_policy(&case)?;
    policy.transform_exploration.max_scan_work_bytes_per_input = 1;
    let outcome = execute(&mut case, &plan, &policy)?;
    let analysis = case
        .nodes()
        .iter()
        .find(|n| n.kind == "framing_analysis")
        .ok_or("analysis missing")?;
    assert_eq!(analysis.details.get("content_negative"), Some(&json!(0)));
    let start = analysis
        .details
        .get("first_frame")
        .and_then(Value::as_u64)
        .ok_or("missing origin")?;
    let incomplete = count - usize::try_from(start)?;
    assert_eq!(
        analysis.details.get("inconclusive"),
        Some(&json!(incomplete))
    );
    assert!(outcome.omissions.iter().any(|o| matches!(o,RecoveryOmission::FrameTransformLimit{inconclusive,..} if *inconclusive==incomplete)));
    let page = case
        .nodes()
        .iter()
        .find(|n| n.kind == "framing_search_gaps")
        .ok_or("missing exact inconclusive ordinal map")?;
    assert_eq!(page.details.get("first_frame"), Some(&json!(start)));
    assert_eq!(page.details.get("frame_count"), Some(&json!(512)));
    check_published_gap_bitmap(&case, page.id, &"ff".repeat(64))
}

fn check_published_gap_bitmap(case: &Case, id: u64, expected: &str) -> TestResult {
    use l2_workbench::evidence::{
        PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvidenceLimits, decode_published_evidence,
        write_published_case,
    };

    // The examiner must be able to identify every unfinished ordinal with
    // the published package alone, even after the working Case is gone
    let mut encoded = Vec::new();
    write_published_case(case, &json!({"kind":"test"}), 1, &mut encoded, None)?;
    let mut decoded = Vec::new();
    decode_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        encoded.as_slice(),
        &mut decoded,
        PublishedEvidenceLimits::new(64 << 20, 1 << 20),
    )?;
    let published: Value = serde_json::from_slice(&decoded)?;
    let page = published
        .get("nodes")
        .and_then(Value::as_array)
        .and_then(|nodes| nodes.iter().find(|node| node.get("id") == Some(&json!(id))))
        .ok_or("missing published gap record")?;
    assert_eq!(
        page.pointer("/details/bitmap_hex").and_then(Value::as_str),
        Some(expected)
    );
    Ok(())
}

#[test]
fn split_header_maps_to_original_packets_across_page_boundary() -> TestResult {
    use l2_workbench::query::{PacketRange, Selector, select};
    let width = 4;
    let split = 32 * crate::workbench::framing_materialize::PAGE_BYTES;
    let png = super::super::test_support::tiny_png()?;
    let mut bytes = vec![0x8a; split - 3];
    bytes.extend_from_slice(&png);
    bytes.resize(bytes.len().next_multiple_of(width), 0);
    let mut case = two_packet_case(&bytes, split)?;
    let policy = framing_policy(&case)?;
    execute(
        &mut case,
        &RecoveryPlan {
            framings: vec![FramingKind::FixedSize { bytes: width }],
            ..RecoveryPlan::default()
        },
        &policy,
    )?;
    assert!(case.nodes().iter().any(|n| n.kind == "framing_analysis"));
    let file = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "embedded_artifact"
                && n.blob
                    .as_ref()
                    .and_then(|id| case.blob(id))
                    .is_some_and(|b| b.bytes == png)
        })
        .ok_or("split file missing")?;
    let [first, second] = file.ranges.as_slice() else {
        return Err("split byte ranges missing".into());
    };
    assert_eq!(
        (first.packet, first.offset, first.length),
        (Some(1), u64::try_from(split)? + 97, 3)
    );
    assert_eq!(
        (second.packet, second.offset, second.length),
        (Some(2), 200_000, u64::try_from(png.len() - 3)?)
    );
    for packet in [1, 2] {
        let matches = select(
            &case,
            &Selector {
                packet_range: Some(PacketRange {
                    first: packet,
                    last: packet,
                }),
                ..Selector::default()
            },
        )?;
        assert!(matches.iter().any(|m| m.node_id == file.id));
    }
    Ok(())
}

fn two_packet_case(bytes: &[u8], split: usize) -> TestResult<Case> {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "two-packets", 1_000_000)?;
    let direction = add_tcp_direction(
        &mut case,
        "scope-a",
        1,
        0,
        &tcp_coverage(bytes.len()),
        TcpRunState::Complete,
        EvidenceStatus::Observed,
    )?;
    let mappings = [
        support::byte_mapping(0, &source, 1, 100, u64::try_from(split)?),
        support::byte_mapping(
            split,
            &source,
            2,
            200_000,
            u64::try_from(bytes.len() - split)?,
        ),
    ];
    for mapping in &mappings {
        case.add_node("packet", None, vec![mapping.range.clone()], json!({}))?;
    }
    let details = json!({
        "offset":0, "length":bytes.len(), "start_known":true,
        "end_observed":true, "generation_ambiguous":false
    });
    let run = case.add_mapped_bytes_node("tcp_byte_run", bytes, &mappings, details)?;
    add_edge(
        &mut case,
        direction,
        run,
        "contains",
        EvidenceStatus::Observed,
        "Synthetic run",
    )?;
    Ok(case)
}

#[test]
fn blocked_file_scan_does_not_erase_a_completed_record_scan() -> TestResult {
    check_blocked_scan(true)
}

#[test]
fn blocked_file_and_record_scans_keep_both_omissions() -> TestResult {
    check_blocked_scan(false)
}

fn check_blocked_scan(records_can_run: bool) -> TestResult {
    use super::super::{
        execution_state::{SchedulerCursor, step},
        finish_executor, new_executor,
    };
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "separate-scans", 1_000_000)?;
    let count = 30_000;
    let run = add_tcp_run(
        &mut case,
        &source,
        "paged",
        1,
        0,
        0,
        &[0x81; 2].repeat(count),
    )?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 2 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut policy = framing_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    if !records_can_run {
        policy.record_phase_work_limit = 0;
    }
    let mut active = new_executor(&mut case, &plan, policy, true, None, None)?;
    let mut cursor = SchedulerCursor::default();
    while active.frame_queue.is_empty() || active.coordinator.peek_next_id().is_some() {
        assert!(step(&mut active, &mut cursor)?);
    }
    // Stop only the file scan at a page boundary. The immutable indexed bytes
    // and every original source mapping remain available to record discovery
    assert!(step(&mut active, &mut cursor)?);
    active
        .frame_queue
        .report_remaining(active.case, true, &mut active.omissions)?;
    let pending = active
        .omissions
        .iter()
        .find_map(|item| match item {
            RecoveryOmission::RecordDiscoveryInputs { omitted_frames, .. } => Some(*omitted_frames),
            _ => None,
        })
        .ok_or("missing pending record interval")?;
    while step(&mut active, &mut cursor)? {}
    let outcome = finish_executor(active)?;
    assert!(outcome.omissions.iter().any(|item| matches!(item,
        RecoveryOmission::PagedFrameAnalysis { input_node, deferred, .. }
            if *input_node == run && *deferred > 0 && *deferred < pending)));
    let remaining = outcome
        .omissions
        .iter()
        .filter_map(|item| match item {
            RecoveryOmission::RecordDiscoveryInputs { omitted_frames, .. } => Some(*omitted_frames),
            _ => None,
        })
        .sum::<usize>();
    if records_can_run {
        let report = case
            .nodes()
            .iter()
            .find(|n| n.kind == "recovery_record_discovery_report")
            .ok_or("missing record coverage")?;
        let body = decode_json_node(&case, report.id)?;
        assert_eq!(
            body.pointer("/application/paged_inputs/selected"),
            Some(&json!(pending))
        );
        assert_eq!(
            body.pointer("/application/paged_inputs/runs/0/end_frame"),
            Some(&json!(count))
        );
        assert_eq!(remaining, 0);
    } else {
        assert_eq!(remaining, pending);
    }
    case.validate()?;
    Ok(())
}

#[test]
fn indexed_record_inputs_are_distinct_from_unsampled_frames() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "paged-record-inputs", 1_000_000)?;
    let count = 30_000;
    add_tcp_run(
        &mut case,
        &source,
        "paged",
        1,
        0,
        0,
        &[0x81; 2].repeat(count),
    )?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 2 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut policy = framing_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let outcome = execute(&mut case, &plan, &policy)?;
    let summary = case
        .nodes()
        .iter()
        .find(|node| node.kind == "framing_analysis")
        .ok_or("missing completed frame interval")?;
    let first = usize::try_from(
        summary
            .details
            .get("first_frame")
            .and_then(Value::as_u64)
            .ok_or("missing first frame")?,
    )?;
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.kind == "recovery_record_discovery_report")
        .ok_or("missing record report")?;
    let body = decode_json_node(&case, receipt.id)?;
    assert_eq!(
        body.pointer("/application/eligible_frame_count"),
        Some(&json!(count))
    );
    assert_eq!(
        body.pointer("/application/paged_inputs/selected"),
        Some(&json!(count - first))
    );
    assert_eq!(
        body.pointer("/application/not_applied_by_this_report_no_schema_frame_count"),
        Some(&json!(count))
    );
    assert_eq!(
        body.pointer("/input_omissions/learning_budget_omitted_frame_count"),
        Some(&json!(count - 4))
    );
    assert_eq!(
        body.get("search_exhaustive_within_plan"),
        Some(&Value::Bool(false))
    );
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|item| matches!(item, RecoveryOmission::RecordDiscoveryInputs { .. }))
    );
    assert_eq!(
        outcome
            .omissions
            .iter()
            .filter_map(|item| match item {
                RecoveryOmission::RecordDiscoveryLearningSample {
                    unsampled_frames, ..
                } => Some(*unsampled_frames),
                _ => None,
            })
            .sum::<usize>(),
        count - 4
    );
    case.validate()?;
    Ok(())
}

#[test]
fn framing_gap_rejects_only_its_run_and_retains_exact_siblings() -> TestResult {
    use super::support::byte_mapping;
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "incomplete-run", 100_000)?;
    // Two witnesses for bytes 1 and 2 still leave byte 3 without a source
    let broken = case.add_mapped_bytes_node(
        "tcp_byte_run",
        b"abcdefgh",
        &[
            byte_mapping(0, &source, 1, 0, 3),
            byte_mapping(1, &source, 2, 1, 2),
            byte_mapping(4, &source, 3, 4, 4),
        ],
        json!({"offset":0, "length":8, "start_known":true, "end_observed":true}),
    )?;
    let good = add_tcp_run(&mut case, &source, "valid", 4, 0, 0, b"datafile")?;
    let plan = RecoveryPlan {
        framings: vec![
            FramingKind::FixedSize { bytes: 4 },
            FramingKind::FixedSize { bytes: 2 },
        ],
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    assert!(!outcome.complete);
    let limitation = RecoveryOmission::FramingMappingRejected { input_node: broken };
    assert_eq!(
        outcome
            .omissions
            .iter()
            .filter(|item| **item == limitation)
            .count(),
        1
    );
    let mut rejected = 0;
    let mut retained = 0;
    for node in case.nodes() {
        if node.kind == "framing_mapping_rejected" {
            assert_eq!(node.details.get("input_node"), Some(&json!(broken)));
            assert!(case.edges()?.iter().any(|e| e.from == node.id
                && e.to == broken
                && e.status == EvidenceStatus::ConstraintFailed));
            rejected += 1;
        } else if node.kind == "custom_protocol_frame" {
            assert_eq!(node.details.get("input_node"), Some(&json!(good)));
            let [range] = node.ranges.as_slice() else {
                return Err("missing exact mapping".into());
            };
            assert_eq!(range.packet, Some(4));
            let start = usize::try_from(
                range
                    .offset
                    .checked_sub(40_000)
                    .ok_or("invalid packet range")?,
            )?;
            let bytes = &case
                .blob(node.blob.as_deref().ok_or("missing blob")?)
                .ok_or("missing bytes")?
                .bytes;
            assert_eq!(
                b"datafile".get(start..start + bytes.len()),
                Some(bytes.as_slice())
            );
            retained += 1;
        }
    }
    assert_eq!((rejected, retained), (2, 6));
    case.validate()?;
    Ok(())
}
