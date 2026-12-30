//! Record application must retain the decoder witness even for short paged runs

use super::*;
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionPolicy,
    execution_state::{SchedulerCursor, SchedulerPhase, step},
    finish_executor, framing_discovery, test_support,
};
use l2_workbench::protocol::ProtocolLimits;

fn paged_case(
    sessions: u8,
    prefix: usize,
    frames: u8,
    policy: &RecoveryExecutionPolicy,
) -> TestResult<(Case, String, RecoveryExecutionOutcome)> {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "decoded-records", 100_000)?;
    let mut runs = Vec::new();
    for packet in 1..=sessions {
        let bytes = (0..frames)
            .flat_map(|index| [0x42, index, 1, 0x91 + packet * 12 + index])
            .collect::<Vec<_>>();
        let context = add_tcp_context(
            &mut case,
            &source,
            u64::from(packet),
            &base64_encode(&bytes),
            &bytes,
            &[],
        )?;
        runs.push(context.run);
    }
    let framing = FramingKind::FixedSize { bytes: 4 };
    // Fix the learning prefix independently of hardware and available graph space
    let report_node = case.add_bytes_node(
        "recovery_framing_discovery_report",
        &serde_json::to_vec(&json!({
            "version":1,"case_scope":"current_case","source_id":source,
            "cohort":{"scope":"fixture"},"bootstrap":{"hypotheses":[framing]},
        }))?,
        Vec::new(),
        json!({"report_schema_version":1,"fixed_frame_share":prefix}),
    )?;
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut executor = test_support::build_executor(&mut case, &plan, policy)?;
    let views = decode(&mut executor, &runs)?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Running;
    assert_eq!(views.len(), usize::from(sessions));
    for view in views {
        executor.enqueue_discovered_framing(view, &framing, report_node)?;
    }
    if prefix == 1 {
        training::check_restart(&mut executor, &mut cursor, &plan, policy)?;
    } else {
        while step(&mut executor, &mut cursor)? {}
    }
    let outcome = finish_executor(executor)?;
    case.validate()?;
    Ok((case, source, outcome))
}

#[path = "paged/compact.rs"]
mod compact;
#[path = "paged/training.rs"]
mod training;

#[test]
fn decoded_records_apply_every_ordinal_without_packet_mappings() -> TestResult {
    let (case, source, outcome) = paged_case(2, 4, 12, &merged_context_policy())?;
    let runs = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "record_application_run")
        .collect::<Vec<_>>();
    assert_eq!(runs.len(), 2);
    assert_decoded_runs(&case, &runs)?;
    let counts = crate::recovery_ledger::RecordApplications::capture(&case)?;
    assert!(counts.parsed_records >= 24 && counts.assemblies >= 2);
    for run in &runs {
        let bytes = node_blob_bytes(&case, run).ok_or("missing run bytes")?;
        let fields = test_support::test_schema();
        let service = crate::workbench::records::service::RecordServiceInput {
            selected_node_ids: &[run.id],
            count_sources: None,
            schema: &fields,
            limits: l2_workbench::protocol::RecordLimits::default(),
        };
        let checked = crate::workbench::records::service::prepare_recovery(&case, &service)?;
        assert_eq!(checked.input_count(), 12);
        assert_eq!(checked.parsed_record_count(), 12);
        let payload = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .filter_map(|part| part.last().copied())
            .collect::<Vec<_>>();
        assert!(case.blobs().iter().any(|b| b.bytes == payload));
    }
    assert_report(&case, &source, &outcome)
}

fn assert_decoded_runs(case: &Case, runs: &[&Node]) -> TestResult {
    let edges = case.edges()?;
    for run in runs {
        assert_eq!(run.ranges.len(), 0);
        assert_eq!(run.details.get("selected"), Some(&json!(12)));
        let input = run
            .details
            .get("input_node")
            .and_then(Value::as_u64)
            .ok_or("missing decoder")?;
        let view = case.node(input).ok_or("missing contextual output")?;
        assert_eq!(view.kind, "decoding_output");
        assert!(source_input(view).is_some());
        assert!(view.details.get("shared_transform_receipt").is_some());
        assert_eq!(run.blob, view.blob);
        let receipt = run
            .details
            .get("receipt_node")
            .and_then(Value::as_u64)
            .ok_or("missing receipt")?;
        for target in [input, receipt] {
            assert!(edges.iter().any(|edge| edge.from == run.id
                && edge.to == target
                && edge.relation == "derived_from"));
        }
    }
    Ok(())
}

fn assert_report(case: &Case, source: &str, outcome: &RecoveryExecutionOutcome) -> TestResult {
    let report = case
        .nodes()
        .iter()
        .find(|node| node.kind == "recovery_record_discovery_report")
        .ok_or("missing record report")?;
    let body = decode_json_node(case, report.id)?;
    assert_eq!(body.pointer("/cohort/source_id"), Some(&json!(source)));
    assert_eq!(
        body.pointer("/input_generation/kind"),
        Some(&json!("transformed_stream"))
    );
    assert!(
        body.pointer("/input_generation/ancestry_id")
            .and_then(Value::as_str)
            .is_some()
    );
    assert_eq!(
        body.pointer("/application/paged_inputs/selected"),
        Some(&json!(16))
    );
    assert_eq!(
        body.pointer("/application/eligible_frame_count"),
        Some(&json!(24))
    );
    let mut unsampled = 0;
    for item in &outcome.omissions {
        match item {
            RecoveryOmission::RecordDiscoveryLearningSample {
                source_id,
                unsampled_frames,
                reason_counts,
                ..
            } if reason_counts.contains_key("learning_paged_context") => {
                assert_eq!(source_id.as_deref(), Some(source));
                unsampled += unsampled_frames;
            }
            RecoveryOmission::RecordDiscoveryInputs { reason_counts, .. } => {
                assert!(!reason_counts.contains_key("paged_record_context"));
            }
            _ => {}
        }
    }
    assert_eq!(unsampled, 16);
    Ok(())
}

fn decode(executor: &mut Executor<'_>, runs: &[u64]) -> TestResult<Vec<u64>> {
    let inputs = framing_discovery::collect_plan(executor.case, ProtocolLimits::default())?;
    executor
        .derived_discovery
        .seed_tcp_contexts(&inputs, executor.policy.resources.max_context_aliases)?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Running;
    for &run in runs {
        let task = RecoveryTask::Transform(base64_decode_recipe());
        let enqueue = executor
            .coordinator
            .enqueue(executor.case, run, task.clone())?;
        executor.record_enqueue(enqueue, &task, &[run])?;
    }
    while executor.coordinator.peek_next_id().is_some() {
        assert!(step(executor, &mut cursor)?);
    }
    executor.derived_discovery.discard_pending_framing();
    let views = executor
        .case
        .nodes()
        .iter()
        .filter(|n| n.kind == "decoding_output" && source_input(n).is_some())
        .map(|node| node.id)
        .collect::<Vec<_>>();
    Ok(views)
}

#[test]
fn terminal_frames_keep_record_eligibility_without_transform_aliases() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "terminal-frames", 5000)?;
    let bytes = [0x93, 0xff, 0x94, 0xff];
    let run = add_tcp_context(&mut case, &source, 1, &base64_encode(&bytes), &bytes, &[])?;
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut executor = test_support::build_executor(&mut case, &plan, &merged_context_policy())?;
    let outputs = decode(&mut executor, &[run.run])?;
    let [view] = outputs.as_slice() else {
        return Err("one decoded view expected".into());
    };
    let rule = FramingKind::Delimiter { byte: 0xff };
    let receipt = executor.case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({"input_node":view, "framing_rule":rule,"frame_count":2}),
    )?;
    let task = RecoveryTask::MaterializeFraming(rule.clone());
    let enqueue = executor
        .coordinator
        .enqueue(executor.case, *view, task.clone())?;
    executor.record_enqueue(enqueue, &task, &[*view])?;
    let parent = executor
        .coordinator
        .peek_next_id()
        .ok_or("missing framing candidate")?;
    let mut frames = Vec::new();
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let mut details = json!({"input_node":view,"frame_index":index,"stream_range":{"start":2*index,"end":2*index+2},"content_negative":index==0});
        if index == 1 {
            details
                .as_object_mut()
                .ok_or("frame details")?
                .insert("omitted_regions".into(), json!(2));
        }
        frames.push(executor.case.add_bytes_node(
            "custom_protocol_frame",
            pair,
            Vec::new(),
            details,
        )?);
    }
    executor.register_derived_frames(parent, *view, receipt, &frames, &rule)?;
    assert!(
        frames
            .iter()
            .all(|id| !executor.derived_discovery.has_context(*id))
    );
    let cohorts = executor.derived_discovery.take_record_cohorts();
    assert_eq!(cohorts.len(), 1);
    let spans = cohorts
        .into_values()
        .next()
        .ok_or("missing record cohort")?;
    let expected = executor
        .derived_discovery
        .record_inputs(executor.case, &spans)?
        .into_iter()
        .map(|frame| frame.node_id)
        .collect::<Vec<_>>();
    assert_eq!(expected, frames);
    // The subsequent native scan must neither duplicate the cohort nor flag
    // decoded bytes as missing direct packet mappings
    executor.enqueue_record_discovery_if_enabled()?;
    assert!(
        executor
            .omissions
            .iter()
            .all(|item| !matches!(item, RecoveryOmission::RecordDiscoveryInputs { .. }))
    );
    Ok(())
}

#[test]
fn unproven_blob_cannot_replace_the_decoded_stream() -> TestResult {
    use crate::workbench::records::service::{RecordRun, RecordServiceInput, prepare_recovery};
    let mut case = Case::new();
    let bytes = [0x42, 0, 1, 0x90, 0x42, 1, 1, 0x91];
    // Equal bytes and a well-formed interval are insufficient without the
    // authenticated decoder input or an original transport run
    for kind in ["decoding_output", "imported_source"] {
        let input = case.add_bytes_node(kind, &bytes, Vec::new(), json!({}))?;
        let blob = case
            .node(input)
            .and_then(|n| n.blob.clone())
            .ok_or("missing source")?;
        let receipt = case.add_node("custom_protocol_framing_receipt",None, Vec::new(),json!({
            "input_node":input,"input_length":bytes.len(),"input_sha256":l2_workbench::sha256(&bytes),
            "frame_count":2,"frame_width":4,"status":"complete","framing_rule":FramingKind::FixedSize { bytes:4 }
        }))?;
        let run = case.add_node(
            RecordRun::KIND,
            Some(&blob),
            Vec::new(),
            json!({
                "input_node":input,"receipt_node":receipt,"frame_count":2,"frame_width":4,
                "selected":2,"selector":null,
            }),
        )?;
        let schema = test_support::test_schema();
        let selected = RecordServiceInput {
            selected_node_ids: &[run],
            count_sources: None,
            schema: &schema,
            limits: l2_workbench::protocol::RecordLimits::default(),
        };
        assert!(
            prepare_recovery(&case, &selected).is_err(),
            "accepted {kind} without a decoded source witness"
        );
    }
    Ok(())
}

#[test]
fn mixed_decoded_frame_keeps_the_live_recipe_and_terminal_output() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "mixed-frame", 10_000)?;
    let bytes = b"81\xff839499adaaa0\xff";
    let run = add_tcp_context(&mut case, &source, 1, &base64_encode(bytes), bytes, &[])?;
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let mut policy = merged_context_policy();
    policy.transform_exploration.proposal_budget.max_candidates = 7;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let views = decode(&mut executor, &[run.run])?;
    let view = views
        .iter()
        .copied()
        .find(|id| {
            executor
                .case
                .node(*id)
                .is_some_and(|v| source_input(v) == Some(run.run))
        })
        .ok_or("missing decoded input")?;
    let rule = FramingKind::FixedSize { bytes: bytes.len() };
    let report_node = executor.case.add_bytes_node(
        "recovery_framing_discovery_report",
        &serde_json::to_vec(&json!({
            "version":1,"case_scope":"current_case","source_id":source,
            "cohort":{"scope":"test"},"bootstrap":{"hypotheses":[rule]},
        }))?,
        Vec::new(),
        json!({"report_schema_version":1}),
    )?;
    executor.enqueue_discovered_framing(view, &rule, report_node)?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Running;
    while executor.coordinator.peek_next_id().is_some() {
        assert!(step(&mut executor, &mut cursor)?);
    }
    executor.flush_transform_cohorts()?;
    let case = &*executor.case;
    let frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.details.get("input_node") == Some(&json!(view))
        })
        .ok_or("framed input")?;
    let report = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "recovery_transform_proposal_report"
                && node.details.get("input_node_id") == Some(&json!(frame.id))
        })
        .ok_or("transform proposal")?;
    let body = decode_json_node(case, report.id)?;
    assert_eq!(
        body,
        test_support::published_transform_trace(case, report.id)?
    );
    check_mixed_outputs(&body)?;
    let outputs = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "decoding_output" && source_input(node) == Some(frame.id))
        .filter_map(|node| node_blob_bytes(case, node))
        .collect::<Vec<_>>();
    assert!(outputs.contains(&[0x83, 0x94, 0x99, 0xad, 0xaa, 0xa0].as_slice()));
    assert!(!outputs.contains(&[0x81].as_slice()));
    Ok(())
}

fn check_mixed_outputs(body: &Value) -> TestResult {
    let row = body
        .pointer("/terminal_outputs/0")
        .ok_or("missing terminal output")?;
    assert_eq!(row.get("output_hex"), Some(&json!("81")));
    assert_eq!(row.get("proposal_index"), Some(&json!(0)));
    assert_eq!(
        body.pointer("/region_report/regions/0/proposal_report/proposals/0/recipe/steps/1/kind"),
        Some(&json!("hex_decode"))
    );
    let work = row
        .get("work_bytes")
        .and_then(Value::as_u64)
        .ok_or("missing work")?;
    assert!(work > 0);
    // The probe also paid to rule out files and further child operations
    assert!(
        body.get("terminal_probe_work_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|total| total > work)
    );
    Ok(())
}
