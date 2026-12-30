use super::*;
use std::fmt::Write;

#[test]
fn denied_discovery_report_read_blocks_the_unstarted_framing() -> TestResult {
    use crate::workbench::recovery_executor::{
        execution_state::{SchedulerCursor, step},
        new_executor,
    };
    use l2_workbench::job::{MemoryBudget, MemoryClass};

    let memory = MemoryBudget::new(64 << 20);
    let mut case = Case::with_memory_budget(&memory)?;
    let source = capture_with_size(&mut case, "discovery", 1_000_000)?;
    add_tcp_run(&mut case, &source, "scope", 1, 0, 0, &vec![b'x'; 16 << 10])?;
    let plan = framing_plan();
    let policy = framing_policy(&case)?;
    let mut exec = new_executor(&mut case, &plan, policy, false, None, Some(&memory))?;
    let mut cursor = SchedulerCursor::default();
    while !exec.coordinator.peek_next_id().is_some_and(|id| {
        exec.coordinator
            .candidate(id)
            .is_some_and(|c| matches!(c.task(), RecoveryTask::MaterializeFraming(_)))
    }) {
        assert!(step(&mut exec, &mut cursor)?);
    }
    let report = exec
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "recovery_framing_discovery_report")
        .ok_or("missing framing report")?;
    // Publication may expand the report, while selection reads a bounded window
    let expanded = exec.case.export_receipt_scratch_bytes(report)?;
    assert!(expanded > 1);
    let committed = exec.case.nodes().len();
    let before = memory.snapshot()?;
    let _other = memory.try_reserve(
        MemoryClass::Executor,
        before.limit_bytes - before.used_bytes - 1,
    )?;
    while step(&mut exec, &mut cursor)? {}
    assert!(exec.memory_limited);
    assert_eq!(exec.case.nodes().len(), committed);
    assert!(exec.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::MaterializeFraming(_),
            resource: RecoveryResource::MemoryBytes,
            requested, limit, used, ..
        } if *used == *limit - 1 && *requested > 1 && *requested as u64 <= expanded
    )));
    Ok(())
}

#[test]
#[cfg(target_pointer_width = "64")]
fn memory_blocked_graph_leaves_room_to_publish_its_evidence() -> TestResult {
    publish_after_denial(0)
}

#[test]
#[cfg(target_pointer_width = "64")]
fn publication_decodes_large_retained_reports_after_admission_failure() -> TestResult {
    publish_after_denial(12 << 20)
}

#[cfg(target_pointer_width = "64")]
fn publish_after_denial(report_size: usize) -> TestResult {
    use crate::{arguments::RecoveryProfile, workbench::recovery_executor::recover_case_with_job};
    use l2_workbench::job::{MemoryBudget, MemoryClass};

    let memory = MemoryBudget::new(64 << 20);
    let mut case = Case::with_memory_budget(&memory)?;
    case.enable_paged_relationships();
    let source = capture_with_size(&mut case, "pressure", 1_000_000)?;
    add_tcp_run(&mut case, &source, "scope", 1, 0, 0, &vec![b'x'; 256 << 10])?;
    if report_size > 0 {
        // The published JSON must restore the original bytes, even though
        // the compressed physical report occupies very little graph memory
        let report = serde_json::to_vec(&json!({"details": "x".repeat(report_size)}))?;
        case.add_export_receipt_node("recovery_framing_discovery_report", &report, json!({}))?;
    }
    // Competing work stays charged through both analysis and publication
    let competing = if report_size > 0 { 40 } else { 54 };
    let _other = memory.try_reserve(MemoryClass::Executor, competing << 20)?;
    let summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Normal,
        2 << 30,
        None,
        Some(&memory),
        None,
        &std::env::temp_dir(),
    )?;
    assert!(summary.memory_limited);
    assert!(!summary.discovery.input_coverage_complete);
    assert!(!summary.discovery.search_exhaustive_within_plan);
    assert!(!summary.discovery.report_details_complete);
    assert!(summary.omissions().iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            ..
        }
    )));
    // The gzip writer must be able to start before the graph is released
    let _compressor = memory.try_reserve(MemoryClass::Publication, 2 << 20)?;
    case.validate()?;
    l2_workbench::evidence::write_published_case(
        &case,
        &json!({}),
        1,
        std::io::sink(),
        Some(&memory),
    )?;
    Ok(())
}

#[test]
fn rejected_page_receipt_retains_the_last_verified_frame_boundary() -> TestResult {
    use crate::workbench::recovery_executor::{
        execution_state::{SchedulerCursor, step},
        new_executor,
    };
    use l2_workbench::job::{MemoryBudget, MemoryClass};

    let mut row = [0x81; 128];
    *row.last_mut().ok_or("row")? = 0;
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "blocked-page", 1_000_000)?;
    let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &row.repeat(4097))?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::Delimiter { byte: 0 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let memory = MemoryBudget::new(64 << 20);
    case.admit_memory_budget(&memory)?;
    let mut exec = new_executor(&mut case, &plan, policy, false, None, Some(&memory))?;
    let mut cursor = SchedulerCursor::default();
    while exec.frame_queue.is_empty() || exec.coordinator.peek_next_id().is_some() {
        assert!(step(&mut exec, &mut cursor)?);
    }
    let committed = exec.case.nodes().len();
    let before = memory.snapshot()?;
    let held = memory.try_reserve(
        MemoryClass::Executor,
        before.limit_bytes - before.used_bytes - 1,
    )?;
    // Only the final page needs to add a receipt for these negative frames
    while step(&mut exec, &mut cursor)? {}
    drop(held);
    assert!(exec.memory_limited && exec.frame_queue.is_empty());
    assert_eq!(exec.case.nodes().len(), committed);
    assert!(exec.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            ..
        }
    )));
    assert!(exec.omissions.iter().any(|o| matches!(
        o, RecoveryOmission::PagedFrameAnalysis {
            input_node, analyzed_prefix: 4096, deferred: 1, ..
        } if *input_node == input
    )));
    exec.case.validate()?;
    Ok(())
}

#[test]
fn dense_byte_scans_preserve_late_file_and_record_eligibility() -> TestResult {
    // Competing widths put the 256 distinct bytes over the eager per-run
    // allocation. The final 104-byte frame contains the only actual file
    const WIDTH: usize = 104;
    const COUNT: usize = 289;
    let mut bytes = vec![0x81; (COUNT - 1) * WIDTH - 256];
    bytes.extend(0_u8..=255);
    let start = bytes.len();
    bytes.extend(super::super::test_support::tiny_png()?);
    bytes.resize(COUNT * WIDTH, 0x81);
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "byte-pages", 1_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let mut policy = framing_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_records: true,
        ..framing_plan()
    };
    let result = execute(&mut case, &plan, &policy)?;
    assert!(
        !result
            .omissions
            .iter()
            .any(|omission| matches!(omission, RecoveryOmission::PagedFrameAnalysis { .. }))
    );
    let analysis = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "framing_analysis"
                && node.details.get("input_node") == Some(&json!(run))
                && node.details.get("frame_width") == Some(&json!(1))
        })
        .ok_or("one-byte partition missing its analysis receipt")?;
    assert_eq!(analysis.details.get("first_frame"), Some(&json!(0)));
    assert_eq!(
        analysis.details.get("content_negative"),
        Some(&json!(bytes.len()))
    );
    let child = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.details.get("input_node") == Some(&json!(run))
                && node.details.get("frame_index") == Some(&json!(COUNT - 1))
                && node.details.get("stream_start") == Some(&json!(start))
        })
        .ok_or("file in final frame was not promoted")?;
    let [span] = child.ranges.as_slice() else {
        return Err("missing exact source range".into());
    };
    assert_eq!(span.packet, Some(1));
    assert_eq!(span.offset, u64::try_from(start)? + 10_000);
    assert_eq!(span.length, u64::try_from(WIDTH)?);
    // Verify the actual scheduler's cohort, including the promoted ordinal.
    // A later TCP-only scan would mix in frame nodes from derived streams
    let mut covered = false;
    for report in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "recovery_record_discovery_report")
    {
        let body = decode_json_node(&case, report.id)?;
        if body.pointer("/application/paged_inputs/runs/0/input_node") == Some(&json!(run))
            && body.pointer("/cohort/framing_rule/bytes") == Some(&json!(WIDTH))
        {
            assert_eq!(
                body.pointer("/application/eligible_frame_count"),
                Some(&json!(COUNT))
            );
            assert_eq!(
                body.pointer("/input_omissions/eligibility_omitted_frame_count"),
                Some(&json!(0))
            );
            covered = true;
        }
    }
    assert!(covered);
    case.validate()?;
    Ok(())
}

#[test]
fn transform_children_leave_room_for_later_pages() -> TestResult {
    // Vary the digits so that early frames generate many distinct decodings
    // across competing widths, as in the affected synthetic HTTP responses
    let mut rows = String::new();
    for row in 0_u32..800 {
        let sample = row.wrapping_mul(1_234_567_891);
        writeln!(
            rows,
            "{row:07},{},26.{:03},1016.{:03},2.{:04},{sample:08x}",
            row % 10,
            sample % 1000,
            sample / 1000 % 1000,
            sample % 10000
        )?;
    }
    rows.truncate(30_056);
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "numeric-csv", 1_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, rows.as_bytes())?;
    let policy = framing_policy(&case)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..framing_plan()
    };
    let result = execute(&mut case, &plan, &policy)?;
    assert!(!result.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::PagedFrameAnalysis { .. }
            | RecoveryOmission::ResourceExhausted {
                resource: RecoveryResource::EvidenceNodes | RecoveryResource::EvidenceEdges,
                ..
            }
    )));
    let mut checked = 0;
    for receipt in case.nodes().iter().filter(|node| {
        node.kind == "framing_analysis" && node.details.get("input_node") == Some(&json!(run))
    }) {
        let value = |key: &str| {
            receipt
                .details
                .get(key)
                .and_then(Value::as_u64)
                .ok_or("missing counter")
        };
        assert_eq!(
            value("end_frame")? * value("frame_width")?,
            u64::try_from(rows.len())?
        );
        assert_eq!(
            value("first_frame")?
                + value("content_negative")?
                + value("inconclusive")?
                + value("scheduled_children")?,
            value("end_frame")?
        );
        checked += 1;
    }
    assert!(checked > 1);
    case.validate()?;
    Ok(())
}

#[test]
fn automatic_irregular_rows_keep_every_input_and_forward_a_late_hit() -> TestResult {
    let png = super::super::test_support::tiny_png()?;
    let delimiter = (1..=127)
        .find(|n| !png.contains(n))
        .ok_or("PNG includes all delimiters")?;
    let mut bytes = Vec::new();
    for index in 0..48 {
        bytes.extend(std::iter::repeat_n(0x81, 90 + index % 7));
        bytes.push(delimiter);
    }
    let start = bytes.len();
    bytes.extend(png);
    bytes.push(delimiter);
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "irregular", 1_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let policy = framing_policy(&case)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_records: true,
        ..framing_plan()
    };
    let result = execute(&mut case, &plan, &policy)?;
    let rule = json!(FramingKind::Delimiter { byte: delimiter });
    let receipt = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_framing_receipt"
                && node.details.get("input_node") == Some(&json!(run))
                && node.details.get("framing_rule") == Some(&rule)
        })
        .ok_or("missing delimiter framing")?;
    let survey = receipt
        .details
        .get("content_screen")
        .ok_or("missing variable-frame survey")?;
    assert_eq!(survey.get("content_negative"), Some(&json!(48)));
    assert!(
        survey
            .get("work_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|work| work > 0)
    );
    let mut negatives = 0;
    let mut hit = None;
    for edge in case
        .edges()?
        .iter()
        .filter(|edge| edge.from == receipt.id && edge.relation == "materialized")
    {
        let frame = case.node(edge.to).ok_or("missing frame")?;
        if frame.kind != "custom_protocol_frame" {
            continue;
        }
        if frame.details.get("content_negative") == Some(&json!(true)) {
            negatives += 1;
        } else if frame.details.get("stream_start") == Some(&json!(start)) {
            hit = Some(frame.id);
            let [span] = frame.ranges.as_slice() else {
                return Err("missing exact mapping".into());
            };
            assert_eq!(span.offset, 10_000 + u64::try_from(start)?);
        }
    }
    assert_eq!(negatives, 48);
    assert_materialized_record_count(&case, &rule, 49)?;
    let hit = hit.ok_or("missing late file")?;
    assert!(result.candidates.iter().any(|candidate| candidate.task()
        == &RecoveryTask::StructuralValidation
        && candidate_origins(candidate).contains(&hit)));
    case.validate()?;
    Ok(())
}

#[test]
fn length_prefix_screen_forwards_uncertain_frames_and_honors_caller_intent() -> TestResult {
    use l2_workbench::protocol::{ByteOrder, LengthMeaning};
    let rule = FramingKind::LengthPrefix {
        offset: 0,
        width: 2,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::BytesAfterField,
    };
    let mut bytes = Vec::new();
    for row in 0..50 {
        let len = 90 + row % 7;
        bytes.extend(u16::try_from(len)?.to_be_bytes());
        bytes.extend(std::iter::repeat_n(0x81, len));
    }
    for (manual, limited) in [(false, false), (false, true), (true, false)] {
        let mut case = Case::new();
        let source = capture_with_size(&mut case, "prefix", 1_000_000)?;
        let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
        let mut policy = framing_policy(&case)?;
        if limited {
            policy.transform_exploration.max_scan_work_bytes_per_input = 1;
        }
        let plan = RecoveryPlan {
            discover_transforms: true,
            framings: if manual {
                vec![rule.clone()]
            } else {
                Vec::new()
            },
            ..framing_plan()
        };
        let outcome = execute(&mut case, &plan, &policy)?;
        let receipt = case
            .nodes()
            .iter()
            .find(|n| {
                n.kind == "custom_protocol_framing_receipt"
                    && n.details.get("input_node") == Some(&json!(input))
                    && n.details.get("framing_rule") == Some(&json!(rule))
            })
            .ok_or("missing length framing")?;
        if manual {
            assert_eq!(receipt.details.get("content_screen"), None);
        } else {
            assert_eq!(
                receipt.details.pointer("/content_screen/content_negative"),
                Some(&json!(if limited { 0 } else { 50 }))
            );
        }
        let mut observed = 0;
        for link in case
            .edges()?
            .iter()
            .filter(|link| link.from == receipt.id && link.relation == "materialized")
        {
            let forwarded = outcome.candidates.iter().any(|c| {
                matches!(c.task(), RecoveryTask::StructuralValidation)
                    && candidate_origins(c).contains(&link.to)
            });
            assert_eq!(forwarded, manual || limited);
            observed += 1;
        }
        assert_eq!(observed, 50);
        case.validate()?;
    }
    Ok(())
}

fn assert_materialized_record_count(case: &Case, rule: &Value, count: usize) -> TestResult {
    // Complete negatives remain eligible in the original record cohort
    let mut covered = false;
    for node in case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_record_discovery_report")
    {
        let report = decode_json_node(case, node.id)?;
        if report.pointer("/cohort/framing_rule") == Some(rule) {
            assert_eq!(
                report.pointer("/application/eligible_frame_count"),
                Some(&json!(count))
            );
            covered = true;
        }
    }
    assert!(covered);
    Ok(())
}

#[test]
fn regional_limits_keep_exact_recipe_outputs_and_never_claim_a_negative() -> TestResult {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    // The admitted regions end before the final column. The omitted bytes
    // must not displace the file or record checks for this or a later row
    let row = b"8512271,0,32.632,1009.984,4.3147,3a7bf5f3\n";
    let mut bytes = row.repeat(115);
    let png = super::super::test_support::tiny_png()?;
    bytes.extend(STANDARD.encode(&png).as_bytes());
    bytes.push(b'\n');
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "incomplete-regions", 1_000_000)?;
    let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let policy = framing_policy(&case)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..framing_plan()
    };
    let result = execute(&mut case, &plan, &policy)?;
    let rule = json!(FramingKind::Delimiter { byte: b'\n' });
    let receipt = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "custom_protocol_framing_receipt"
                && n.details.get("input_node") == Some(&json!(input))
                && n.details.get("framing_rule") == Some(&rule)
        })
        .ok_or("missing CSV framing")?;
    let omitted = RecoveryOmission::FrameTransformLimit {
        receipt_node: receipt.id,
        first_frame: 0,
        end_frame: 116,
        inconclusive: 115,
    };
    assert!(result.omissions.contains(&omitted));
    assert_eq!(
        receipt.details.pointer("/content_screen/forwarded"),
        Some(&json!(1))
    );
    let blob = format!("sha256:{}", l2_workbench::sha256(&png));
    assert!(
        case.nodes()
            .iter()
            .any(|node| node.kind == "decoding_output" && node.blob.as_ref() == Some(&blob))
    );
    let body = decode_json_node(&case, receipt.id)?;
    assert_admitted_outputs(&body, row, &policy)?;
    case.validate()?;
    Ok(())
}

fn assert_admitted_outputs(
    body: &Value,
    row: &[u8],
    policy: &RecoveryExecutionPolicy,
) -> TestResult {
    use l2_workbench::{
        derivation::run_with_limits,
        recovery::regions::{TransformRegionLimits, propose_region_transforms},
    };
    let ordinary = propose_region_transforms(
        row,
        &[],
        TransformRegionLimits::for_input(row.len()),
        policy.transform_exploration.proposal_budget,
    );
    assert_eq!(ordinary.coverage.omissions.region_bytes, 12);
    let mut outputs = Vec::new();
    for proposal in ordinary
        .regions
        .iter()
        .flat_map(|region| &region.proposal_report.proposals)
    {
        let run = run_with_limits(row, &proposal.recipe, policy.derivation_limits)?;
        outputs.push(json!({
            "recipe":proposal.recipe,
            "output_hex":l2_core::hex::encode_hex(&run.output),
            "work_bytes":run.work_bytes,
        }));
    }
    assert_eq!(outputs.len(), 4);
    let checked = body
        .pointer("/content_screen/checked_transforms")
        .and_then(Value::as_array)
        .ok_or("missing transform witnesses")?;
    assert_eq!(checked.len(), 115);
    for (ordinal, witness) in checked.iter().enumerate() {
        assert_eq!(witness.get("frame_index"), Some(&json!(ordinal)));
        assert_eq!(
            witness.get("region_coverage"),
            Some(&json!(ordinary.coverage))
        );
        assert_eq!(witness.get("outputs"), Some(&json!(outputs)));
    }
    Ok(())
}

#[test]
fn count_and_byte_region_caps_coexist_on_the_same_mapped_frame() -> TestResult {
    let mut pair = b"aa,".repeat(28);
    pair.push(b'\n');
    pair.extend(b"a,b.c,d.f".repeat(3));
    pair.push(b'\n');
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "limited-regions", 1_000_000)?;
    let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &pair.repeat(40))?;
    let policy = framing_policy(&case)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..framing_plan()
    };
    execute(&mut case, &plan, &policy)?;
    let rule = json!(FramingKind::Delimiter { byte: b'\n' });
    let receipt = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "custom_protocol_framing_receipt"
                && n.details.get("input_node") == Some(&json!(input))
                && n.details.get("framing_rule") == Some(&rule)
        })
        .ok_or("missing paired rows")?;
    assert_eq!(
        receipt.details.pointer("/content_screen/inconclusive"),
        Some(&json!(80))
    );
    let body = decode_json_node(&case, receipt.id)?;
    let traces = body
        .pointer("/content_screen/checked_transforms")
        .and_then(Value::as_array)
        .ok_or("missing direct outputs")?;
    assert_eq!(traces.len(), 80);
    for (ordinal, trace) in traces.iter().enumerate() {
        let (regions, region_bytes, outputs) = if ordinal % 2 == 0 {
            (24, 0, 16)
        } else {
            (2, 3, 2)
        };
        assert_eq!(trace.get("frame_index"), Some(&json!(ordinal)));
        assert_eq!(
            trace.pointer("/region_coverage/omissions/regions"),
            Some(&json!(regions))
        );
        assert_eq!(
            trace.pointer("/region_coverage/omissions/region_bytes"),
            Some(&json!(region_bytes))
        );
        assert_eq!(
            trace.get("outputs").and_then(Value::as_array).map(Vec::len),
            Some(outputs)
        );
    }
    case.validate()?;
    Ok(())
}
