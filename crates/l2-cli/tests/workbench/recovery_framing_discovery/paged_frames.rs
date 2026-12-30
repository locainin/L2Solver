use super::*;

#[test]
fn dense_framing_accounts_for_all_required_nodes_before_commit() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "dense", 2_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &vec![1; MAX_NODES])?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 1 }],
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            input_node_ids,
            resource: RecoveryResource::EvidenceNodes,
            requested, ..
        } if input_node_ids == &[run] && *requested == MAX_NODES + 1
    )));
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "custom_protocol_frame")
    );
    Ok(())
}

#[test]
fn dense_discovery_preserves_every_offset_after_reopen() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "paged", 2_000_000)?;
    // A prime length avoids introducing shorter fixed-width partitions
    let mut bytes = vec![17; MAX_NODES + 1];
    *bytes.last_mut().ok_or("missing final byte")? = 31;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let outcome = run_framing(&mut case)?;
    assert!(!outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::EvidenceNodes | RecoveryResource::EvidenceEdges,
            ..
        }
    )));
    let mut saved = Vec::new();
    case.write_json(&mut saved)?;
    let reopened = Case::from_json(&saved)?;
    let mut offset = 0;
    let mut pages = 0;
    for page in reopened
        .nodes()
        .iter()
        .filter(|node| node.kind == "framing_evidence_page")
    {
        assert_eq!(page.details.get("input_node"), Some(&json!(run)));
        assert_eq!(page.details.get("stream_start"), Some(&json!(offset)));
        let end = usize::try_from(
            page.details
                .get("stream_end")
                .and_then(Value::as_u64)
                .ok_or("missing page end")?,
        )?;
        let span = bytes.get(offset..end).ok_or("invalid page interval")?;
        assert_eq!(page.details.get("frame_count"), Some(&json!(span.len())));
        assert_eq!(
            page.details.get("sha256"),
            Some(&json!(l2_workbench::sha256(span)))
        );
        offset = end;
        pages += 1;
    }
    assert!(pages > 1);
    assert_eq!(offset, bytes.len());
    let mut starts = Vec::new();
    for node in reopened
        .nodes()
        .iter()
        .filter(|node| node.kind == "paged_frame_content")
    {
        let start = usize::try_from(
            node.details
                .get("stream_start")
                .and_then(Value::as_u64)
                .ok_or("missing representative offset")?,
        )?;
        let blob = reopened
            .blob(node.blob.as_deref().ok_or("missing content")?)
            .ok_or("missing frame blob")?;
        assert_eq!(blob.bytes, bytes.get(start..=start).ok_or("missing byte")?);
        starts.push(start);
    }
    assert_eq!(starts, [0, MAX_NODES]);
    Ok(())
}

#[test]
fn unavailable_spill_directory_is_reported_without_partial_pages() -> TestResult {
    let mut case = Case::new();
    let source = capture(&mut case, "unavailable")?;
    add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &vec![17; 4099])?;
    let mut policy = framing_policy(&case)?;
    let temporary = tempfile::tempdir()?;
    policy.temporary_parent = temporary.path().join("missing");
    let Err(RecoveryExecutionError::Operational { source, .. }) =
        execute(&mut case, &framing_plan(), &policy)
    else {
        return Err("unavailable spool was not reported".into());
    };
    assert_eq!(
        source
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "framing_evidence_page")
    );
    case.validate()?;
    Ok(())
}

#[test]
fn every_two_byte_occurrence_gets_a_content_decision() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "two-byte", 2_000_000)?;
    let count = MAX_NODES + 1;
    let mut bytes = b"ab".repeat(count);
    *bytes.last_mut().ok_or("empty stream")? = 31;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let outcome = run_framing(&mut case)?;
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|entry| matches!(entry, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    let receipt = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "framing_analysis"
                && node.details.get("input_node") == Some(&json!(run))
                && node.details.get("frame_width") == Some(&json!(2))
        })
        .ok_or("missing coverage")?;
    let sample = receipt
        .details
        .get("first_frame")
        .and_then(Value::as_u64)
        .ok_or("missing prefix")?;
    assert_eq!(receipt.details.get("end_frame"), Some(&json!(count)));
    assert_eq!(
        receipt.details.get("content_negative"),
        Some(&json!(u64::try_from(count)? - sample))
    );
    let plan = super::super::record_discovery::collect_input_plan(&case)?;
    assert!(super::super::record_discovery::plan_has_inputs(&plan));
    assert_eq!(
        super::super::record_discovery::input_omissions(&plan),
        Vec::new()
    );
    Ok(())
}

#[test]
fn competing_widths_share_slots_before_later_rules_run() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "fair", 2_000_000)?;
    let mut data = b"ab".repeat(42_000);
    *data.last_mut().ok_or("missing final byte")? = 31;
    add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &data)?;
    let outcome = run_framing(&mut case)?;
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|entry| matches!(entry, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    let partitions = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "framing_analysis")
        .collect::<Vec<_>>();
    assert!(partitions.len() > 1);
    for partition in partitions {
        let field = |key: &str| partition.details.get(key).and_then(Value::as_u64);
        assert!(field("first_frame").is_some_and(|n| n > 0));
        assert_eq!(
            field("end_frame")
                .zip(field("frame_width"))
                .map(|(end, width)| end * width),
            Some(u64::try_from(data.len())?)
        );
    }
    assert!(case.edge_count() < MAX_EDGES / 2);
    Ok(())
}

#[test]
fn last_page_retains_the_only_png_with_exact_packet_offsets() -> TestResult {
    let png = super::super::test_support::tiny_png()?;
    let count = MAX_NODES + 1;
    let start = (count - 1) * png.len();
    let mut data = vec![0x81; start];
    data.extend_from_slice(&png);
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "last-packet", 10_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &data)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: png.len() }],
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    // Whole-stream carving can find the same PNG without visiting the final frame
    let frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.details.get("input_node") == Some(&json!(run))
                && node.details.get("frame_index") == Some(&json!(count - 1))
        })
        .ok_or("final PNG was never individually analyzed")?;
    assert_eq!(frame.details.get("stream_start"), Some(&json!(start)));
    let [span] = frame.ranges.as_slice() else {
        return Err("missing exact packet interval".into());
    };
    assert_eq!(span.packet, Some(1));
    assert_eq!(span.offset, u64::try_from(start)? + 10_000);
    assert_eq!(span.length, u64::try_from(png.len())?);
    assert_eq!(frame.details.get("stream_end"), Some(&json!(data.len())));
    assert_eq!(
        case.blob(frame.blob.as_deref().ok_or("no blob")?)
            .ok_or("lost blob")?
            .bytes,
        png
    );
    assert!(
        outcome
            .candidates
            .iter()
            .any(|c| matches!(c.task(), RecoveryTask::StructuralValidation)
                && candidate_origins(c).contains(&frame.id))
    );
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|o| matches!(o, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    case.validate()?;
    Ok(())
}

#[test]
fn resumed_frame_queue_rejects_skips_and_replays_exactly() -> TestResult {
    replay_frame_queue(FramingKind::FixedSize { bytes: 4 })
}

#[test]
fn uniform_delimiter_replays_with_the_original_rule() -> TestResult {
    replay_frame_queue(FramingKind::Delimiter { byte: 0x89 })
}

#[test]
fn uniform_length_prefix_replays_with_the_original_rule() -> TestResult {
    use l2_workbench::protocol::{ByteOrder, LengthMeaning};
    replay_frame_queue(FramingKind::LengthPrefix {
        offset: 0,
        width: 1,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::WholeMessage,
    })
}

fn replay_frame_queue(rule: FramingKind) -> TestResult {
    use super::super::{
        execution_state::{SchedulerCursor, step},
        finish_executor, test_support,
    };
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "checkpoint", 1_000_000)?;
    let first = if matches!(rule, FramingKind::LengthPrefix { .. }) {
        4
    } else {
        0x86
    };
    let bytes = [first, 0x87, 0x88, 0x89].repeat(30_001);
    add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let plan = RecoveryPlan {
        framings: vec![rule],
        ..RecoveryPlan::default()
    };
    let scratch = tempfile::tempdir()?;
    let mut policy = framing_policy(&case)?;
    policy.temporary_parent = scratch.path().to_owned();
    let mut reference = case.try_clone()?;
    let expected = execute(&mut reference, &plan, &policy)?;
    let mut active =
        super::super::new_executor(&mut case, &plan, policy.clone(), true, None, None)?;
    let mut cursor = SchedulerCursor::default();
    while active.frame_queue.is_empty() || active.coordinator.peek_next_id().is_some() {
        if !step(&mut active, &mut cursor)? {
            return Err("never queued a continuation".into());
        }
    }
    assert!(step(&mut active, &mut cursor)?);
    assert_eq!(
        scratch.path().read_dir()?.count(),
        1,
        "missing live disk store"
    );
    let encoded = test_support::write_checkpoint(&active, &cursor)?;
    drop(active);
    assert_eq!(scratch.path().read_dir()?.count(), 0, "leaked active store");
    let mut altered: Value = serde_json::from_slice(&encoded)?;
    let mut dropped = altered.clone();
    *dropped
        .pointer_mut("/state/frame_queue")
        .ok_or("missing queue")? = json!([]);
    let mut missing = case.try_clone()?;
    assert!(
        test_support::read_checkpoint(
            &mut missing,
            &plan,
            &policy,
            &serde_json::to_vec(&dropped)?,
            None
        )
        .is_err(),
        "accepted silently deleted pending frames"
    );
    let next = altered
        .pointer_mut("/state/frame_queue/0/next")
        .ok_or("missing cursor")?;
    *next = json!(next.as_u64().ok_or("invalid cursor")? + 1);
    let mut copy = case.try_clone()?;
    assert!(
        test_support::read_checkpoint(
            &mut copy,
            &plan,
            &policy,
            &serde_json::to_vec(&altered)?,
            None
        )
        .is_err()
    );
    let (mut restored, mut cursor) =
        test_support::read_checkpoint(&mut case, &plan, &policy, &encoded, None)?;
    while step(&mut restored, &mut cursor)? {}
    let actual = finish_executor(restored)?;
    test_support::assert_same_outcome_summary(&actual, &expected);
    assert_eq!(case, reference);
    Ok(())
}

#[test]
fn repetitive_encoding_cannot_starve_a_late_file() -> TestResult {
    use base64::Engine as _;
    let png = super::super::test_support::tiny_png()?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&png);
    let width = encoded.len();
    let mut bytes = vec![b'Z'; width * 30_000];
    bytes.extend_from_slice(encoded.as_bytes());
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "encoded", 10_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: width }],
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    assert!(
        case.nodes()
            .iter()
            .any(|n| n.kind == "custom_protocol_frame"
                && n.details.get("frame_index") == Some(&json!(30_000))
                && n.details.get("input_node") == Some(&json!(run)))
    );
    assert!(case.nodes().iter().any(|n| {
        n.kind == "decoding_output"
            && n.blob
                .as_ref()
                .and_then(|id| case.blob(id))
                .is_some_and(|blob| blob.bytes == png)
    }));
    assert!(outcome.validated_artifact_count > 0);
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|entry| matches!(entry, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    Ok(())
}

#[test]
fn paged_stream_keeps_short_tail_separate() -> TestResult {
    let width = 4;
    let count = MAX_NODES + 1;
    let mut data = vec![0x8a; width * count];
    let tail = b"end";
    data.extend_from_slice(tail);
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "tail", 1_000_000)?;
    let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &data)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: width }],
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    let last = case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_tail")
        .ok_or("missing paged tail")?;
    assert_eq!(last.details.get("input_node"), Some(&json!(input)));
    assert_eq!(
        last.details.get("stream_start"),
        Some(&json!(width * count))
    );
    assert_eq!(last.details.get("stream_end"), Some(&json!(data.len())));
    assert_eq!(
        case.blob(last.blob.as_deref().ok_or("tail bytes")?)
            .ok_or("tail blob")?
            .bytes,
        tail
    );
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_receipt")
        .ok_or("missing receipt")?;
    assert_eq!(
        receipt.details.get("status"),
        Some(&json!(
            l2_workbench::protocol::BoundaryStatus::IncompleteTail
        ))
    );
    assert_eq!(receipt.details.get("frame_count"), Some(&json!(count)));
    assert!(
        case.nodes()
            .iter()
            .any(|n| n.kind == "framing_analysis"
                && n.details.get("end_frame") == Some(&json!(count)))
    );
    assert!(
        !outcome
            .omissions
            .iter()
            .any(|o| matches!(o, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    case.validate()?;
    Ok(())
}
