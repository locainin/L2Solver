//! Rebuild the entire sidecar, Case identity and file stamp after each semantic edit

use super::*;
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, write_published_case};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Change {
    None,
    Delimiter,
    WrongDelimiter,
    MissingDelimiter,
    LengthPrefix,
    WrongPrefix,
    MissingPrefix,
    PrefixBeyondFrame,
    PageOverlap,
    GapPadding,
    GapOnChild,
    WrongCount,
    DuplicateAnalysis,
    WrongLink,
    WrongOwner,
    Blocked,
    BlockedHole,
    MissingBlock,
    LegacyBlock,
    LegacyShort,
    Tail,
    MissingTail,
    SingleByte,
    DuplicateRepresentative,
    IndexedByte,
    ShortIndexedByte,
    MissingByteAnalysis,
    MixedByteModes,
    Run,
    RunWrongWidth,
    RunWrongLink,
    RunMissingAssembly,
    RunWrongEnd,
    RunWrongTotal,
    RunWrongLedger,
    RunWrongStage,
    RunWrongRejections,
    RunMissingRejectionLink,
    OrderedRuns,
    OrderedRunsMissingInput,
    OrderedRunsWrongOrder,
    OrderedRunsWrongRejection,
    OrderedRunsWrongTotal,
}

fn link(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    let status = if relation == "unfinished_transforms" {
        EvidenceStatus::Unresolved
    } else {
        EvidenceStatus::Observed
    };
    case.add_edge(Edge {
        from,
        to,
        relation: relation.into(),
        status,
        reason: "fixture".into(),
    })?;
    Ok(())
}

const fn framing_row(change: Change) -> [u8; 2] {
    if matches!(
        change,
        Change::LengthPrefix
            | Change::MissingPrefix
            | Change::WrongPrefix
            | Change::PrefixBeyondFrame
    ) {
        [2, 0x81]
    } else if matches!(
        change,
        Change::Delimiter | Change::WrongDelimiter | Change::MissingDelimiter
    ) {
        [0x81, 10]
    } else {
        [0x81; 2]
    }
}

fn indexed(change: Change) -> TestResult<(Case, u64, u64)> {
    let mut case = Case::new();
    let tail = matches!(change, Change::Tail | Change::MissingTail);
    let row = framing_row(change);
    let delimiter = row.last().copied() == Some(10);
    let prefix = row.first() == Some(&2);
    let rule = if prefix {
        let offset = usize::from(change == Change::PrefixBeyondFrame) * 2;
        json!({"kind":"length_prefix","offset":offset,"width":1,"meaning":"whole_message","byte_order":"big_endian"})
    } else if delimiter {
        json!({"kind":"delimiter","byte":10})
    } else {
        json!({"kind":"fixed_size","bytes":2})
    };
    let mut input_bytes = row.repeat(2051);
    if tail {
        input_bytes.push(0x81);
    }
    let input = case.add_bytes_node("tcp_byte_run", &input_bytes, Vec::new(), json!({}))?;
    let details = json!({
        "input_node":input,"input_length":input_bytes.len(),"input_sha256":l2_workbench::sha256(&input_bytes),
        "framing_rule":rule,"status":if tail {"incomplete_tail"} else {"complete"},
        "trailing":tail.then(||json!({"start":4102, "end":4103})),
        "frame_count":2051,"page_count":2,"frame_width":2,"individually_materialized":0
    });
    let receipt = case.add_bytes_node(
        "custom_protocol_framing_receipt",
        b"{}",
        Vec::new(),
        details,
    )?;
    link(&mut case, input, receipt, "framing_tested_by")?;
    for (start, count) in [
        (0, 2048),
        (
            if change == Change::PageOverlap {
                2047
            } else {
                2048
            },
            3,
        ),
    ] {
        let mut details = json!({
            "version":1,"input_node":input,"first_frame":start,"frame_count":count,
            "stream_start":start*2,"stream_end":(start+count)*2,
            "sha256":l2_workbench::sha256(&row.repeat(count)),
        });
        if delimiter && (start == 0 || change != Change::MissingDelimiter) {
            let byte = if start != 0 && change == Change::WrongDelimiter {
                11
            } else {
                10
            };
            details
                .as_object_mut()
                .ok_or("page")?
                .insert("delimiter_byte".into(), json!(byte));
        }
        if prefix && (start == 0 || change != Change::MissingPrefix) {
            let mut source_rule = rule.clone();
            if start != 0 && change == Change::WrongPrefix {
                *source_rule.get_mut("meaning").ok_or("meaning")? = json!("bytes_after_field");
            }
            details
                .as_object_mut()
                .ok_or("page")?
                .insert("length_prefix".into(), source_rule);
        }
        let page = case.add_node("framing_evidence_page", None, Vec::new(), details)?;
        link(&mut case, receipt, page, "indexed_frames")?;
    }
    if change == Change::Tail {
        let tail=case.add_bytes_node("custom_protocol_framing_tail",&[0x81],Vec::new(),json!({
            "input_node":input,"stream_start":4102,"stream_end":4103,"sha256":l2_workbench::sha256(&[0x81])
        }))?;
        link(&mut case, receipt, tail, "materialized")?;
    }
    Ok((case, input, receipt))
}

fn single_byte(case: &mut Case, change: Change) -> TestResult {
    let count = if change == Change::ShortIndexedByte {
        200
    } else {
        512
    };
    let bytes = vec![0xa7; count];
    let digest = l2_workbench::sha256(&bytes);
    let input = case.add_bytes_node("tcp_byte_run", &bytes, Vec::new(), json!({}))?;
    let contents = if change == Change::DuplicateRepresentative {
        2
    } else {
        1
    };
    let indexed = matches!(
        change,
        Change::IndexedByte
            | Change::ShortIndexedByte
            | Change::MissingByteAnalysis
            | Change::MixedByteModes
    );
    let mut details = json!({
        "input_node":input,"input_length":count,"input_sha256":digest,
        "framing_rule":{"kind":"fixed_size","bytes":1},"status":"complete","trailing":null,
        "frame_count":count,"page_count":1,"frame_width":1
    });
    let fields = details.as_object_mut().ok_or("receipt")?;
    if indexed {
        fields.insert("individually_materialized".into(), json!(0));
        fields.insert(
            "record_eligibility".into(),
            json!("no_disjoint_identifier_and_sequence"),
        );
    }
    if !indexed || change == Change::MixedByteModes {
        fields.insert("distinct_contents".into(), json!(contents));
    }
    let receipt = case.add_bytes_node("paged_framing_receipt", b"{}", Vec::new(), details)?;
    link(case, input, receipt, "framing_tested_by")?;
    let page = case.add_node(
        "framing_evidence_page",
        None,
        Vec::new(),
        json!({
            "version":1,"input_node":input,"first_frame":0,"frame_count":count,
            "stream_start":0,"stream_end":count,"sha256":digest
        }),
    )?;
    link(case, receipt, page, "indexed_frames")?;
    if indexed {
        if change != Change::MissingByteAnalysis {
            let analysis = case.add_node(
                "framing_analysis",
                None,
                Vec::new(),
                json!({
                    "version":1,"input_node":input,"receipt_node":receipt,"first_frame":0,
                    "end_frame":count,"frame_width":1,"scheduled_children":0,
                    "inconclusive":0,"content_negative":count,"transform_discovery":true
                }),
            )?;
            link(case, analysis, receipt, "analyzed_frames")?;
        }
        return Ok(());
    }
    for offset in 0..contents {
        let frame = case.add_bytes_node(
            "paged_frame_content",
            &[0xa7],
            Vec::new(),
            json!({
                "input_node":input,"frame_index":offset,"stream_start":offset,"stream_end":offset+1
            }),
        )?;
        link(case, receipt, frame, "materialized")?;
    }
    Ok(())
}

const fn includes_record_run(change: Change) -> bool {
    matches!(
        change,
        Change::Run
            | Change::RunWrongWidth
            | Change::RunWrongLink
            | Change::RunMissingAssembly
            | Change::RunWrongEnd
            | Change::RunWrongTotal
            | Change::RunWrongLedger
            | Change::RunWrongStage
            | Change::RunWrongRejections
            | Change::RunMissingRejectionLink
            | Change::OrderedRuns
            | Change::OrderedRunsMissingInput
            | Change::OrderedRunsWrongOrder
            | Change::OrderedRunsWrongRejection
            | Change::OrderedRunsWrongTotal
    )
}

fn publish(run: &Run, original: &Value, scope: &Value, change: Change) -> TestResult {
    let mut manifest = original.clone();
    let mut scope = scope.clone();
    let (mut case, input, receipt) = indexed(change)?;
    if matches!(
        change,
        Change::Blocked
            | Change::BlockedHole
            | Change::MissingBlock
            | Change::LegacyBlock
            | Change::LegacyShort
    ) {
        if matches!(change, Change::LegacyBlock | Change::LegacyShort) {
            scope
                .as_object_mut()
                .ok_or("scope")?
                .remove("blocked_frames");
        } else if change != Change::MissingBlock {
            let cursor = if change == Change::Blocked {
                2048
            } else {
                2047
            };
            set(
                &mut scope,
                "/blocked_frames",
                json!([{
                    "receipt_node":receipt,"analyzed_prefix":cursor,"deferred":3
                }]),
            )?;
        }
        set(
            &mut manifest,
            "/discovery_coverage/recovery/unexamined_frame_occurrences",
            json!(if change == Change::LegacyShort { 2 } else { 3 }),
        )?;
    } else {
        completed(&mut case, input, receipt, change)?;
        set(
            &mut manifest,
            "/discovery_coverage/recovery/inconclusive_frame_transforms",
            json!(2),
        )?;
    }
    if matches!(
        change,
        Change::SingleByte
            | Change::DuplicateRepresentative
            | Change::IndexedByte
            | Change::ShortIndexedByte
            | Change::MissingByteAnalysis
            | Change::MixedByteModes
    ) {
        single_byte(&mut case, change)?;
    }
    if includes_record_run(change) {
        record_run(&mut case, input, receipt, &mut manifest, change)?;
        if change != Change::RunWrongStage {
            // This synthetic receipt adds one derived AssembleRecords task
            let prior = scope
                .get("task_dispositions")
                .and_then(Value::as_str)
                .ok_or("tasks")?;
            let updated = format!("{prior}H4");
            set(&mut scope, "/task_dispositions", json!(updated))?;
        }
    }
    seal(run, manifest, scope, case, change)
}

fn record_run(
    case: &mut Case,
    input: u64,
    receipt: u64,
    manifest: &mut Value,
    change: Change,
) -> TestResult {
    let recovery = manifest
        .pointer_mut("/discovery_coverage/recovery")
        .ok_or("recovery")?;
    if change != Change::RunWrongStage {
        let candidates = recovery
            .get("candidates")
            .and_then(Value::as_u64)
            .ok_or("candidates")?;
        set(recovery, "/candidates", json!(candidates + 1))?;
        set(recovery, "/stages/assemble_records/derived", json!(1))?;
    }
    set(
        recovery,
        "/record_applications",
        json!({
            "assemblies":1, "selected_inputs":2051,
            "parsed_records": if change == Change::RunWrongLedger {2051} else {2050},
            "rejected_inputs":1, "pages":2
        }),
    )?;
    let blob = case
        .node(input)
        .and_then(|n| n.blob.clone())
        .ok_or("run blob")?;
    let width = if change == Change::RunWrongWidth {
        4
    } else {
        2
    };
    let run = case.add_node(
        "record_application_run",
        Some(&blob),
        Vec::new(),
        json!({
            "input_node":input, "receipt_node":receipt, "frame_width":width, "frame_count":2051,
            "selected":2051, "selector":null
        }),
    )?;
    link(case, run, input, "derived_from")?;
    if change != Change::RunWrongLink {
        link(case, run, receipt, "derived_from")?;
    }
    if matches!(
        change,
        Change::OrderedRuns
            | Change::OrderedRunsMissingInput
            | Change::OrderedRunsWrongOrder
            | Change::OrderedRunsWrongRejection
            | Change::OrderedRunsWrongTotal
    ) {
        return ordered_runs(case, run, recovery, change);
    }
    let parsed = case.add_bytes_node(
        "record_parse_receipt",
        b"{}",
        vec![],
        json!({
            "input_node":run, "input_count":2051, "record_count":2050,"rejected_input_count":1,
            "paged_input":{
                "version":1,"run_node":run,"first_frame":0,
                "end_frame": if change == Change::RunWrongEnd {2050} else {2051},
                "selected":if change == Change::RunWrongTotal {2050} else {2051},
                "rejected":u64::from(change != Change::RunWrongRejections),"pages":2
            }
        }),
    )?;
    if change != Change::RunMissingRejectionLink {
        case.add_edge(Edge {
            from: run,
            to: parsed,
            relation: "record_parse_rejected".into(),
            status: EvidenceStatus::ConstraintFailed,
            reason: "fixture".into(),
        })?;
    }
    if change != Change::RunMissingAssembly {
        link(case, parsed, run, "record_assembly")?;
    }
    Ok(())
}

fn ordered_runs(case: &mut Case, run: u64, recovery: &mut Value, change: Change) -> TestResult {
    let frame = case
        .nodes()
        .iter()
        .find(|n| n.kind == "custom_protocol_frame")
        .ok_or("frame")?
        .id;
    let total = if change == Change::OrderedRunsWrongTotal {
        2053
    } else {
        2052
    };
    set(
        recovery,
        "/record_applications/selected_inputs",
        json!(total),
    )?;
    set(recovery, "/record_applications/parsed_records", json!(2051))?;
    // Independently bind the ordered physical inputs and the rejected source
    let first = l2_workbench::sha256(&[run.to_be_bytes().as_slice(), &[1]].concat());
    let digest = l2_workbench::sha256(&[first.as_bytes(), &frame.to_be_bytes(), &[0]].concat());
    let parsed = case.add_bytes_node(
        "record_parse_receipt",
        b"{}",
        vec![],
        json!({
            "input_node":null, "input_count":total, "record_count":2051, "rejected_input_count":1,
            "paged_input":{"version":2, "sources":2, "origins_sha256":digest,
                           "selected":total, "rejected":1, "pages":2}
        }),
    )?;
    if change == Change::OrderedRunsWrongOrder {
        link(case, parsed, frame, "record_assembly")?;
    }
    case.add_edge(Edge {
        from: if change == Change::OrderedRunsWrongRejection {
            frame
        } else {
            run
        },
        to: parsed,
        relation: "record_parse_rejected".into(),
        status: EvidenceStatus::ConstraintFailed,
        reason: "fixture".into(),
    })?;
    link(case, parsed, run, "record_assembly")?;
    if !matches!(
        change,
        Change::OrderedRunsMissingInput | Change::OrderedRunsWrongOrder
    ) {
        link(case, parsed, frame, "record_assembly")?;
    }
    Ok(())
}

fn seal(
    run: &Run,
    mut manifest: Value,
    mut scope: Value,
    mut case: Case,
    change: Change,
) -> TestResult {
    let body = case.add_bytes_node("http_body", BODY, Vec::new(), json!({}))?;
    let mut raw = Vec::new();
    let legacy = matches!(change, Change::LegacyBlock | Change::LegacyShort);
    if legacy {
        scope
            .as_object_mut()
            .ok_or("scope")?
            .remove("recovery_ledger");
    } else {
        set(
            &mut scope,
            "/recovery_ledger",
            manifest
                .pointer("/discovery_coverage/recovery")
                .ok_or("coverage")?
                .clone(),
        )?;
    }
    let usage = write_published_case(&case, &scope, 1, &mut raw, None)?;
    if legacy {
        // This small fixture uses only records common to both encodings
        for path in [
            "/evidence/coverage/encoding_version",
            "/discovery_coverage/evidence/encoding_version",
            "/l2solver_result/identity/settings/evidence_encoding_version",
        ] {
            set(&mut manifest, path, json!(7))?;
        }
        raw = String::from_utf8(raw)?
            .replacen("\"version\":8", "\"version\":7", 1)
            .into_bytes();
    }
    for row in manifest
        .pointer_mut("/artifacts/0/provenance")
        .and_then(Value::as_array_mut)
        .ok_or("provenance")?
    {
        set(row, "/case_id", json!(usage.case_id))?;
        for key in [
            "selected_node_id",
            "validation_node_id",
            "extension_node_id",
        ] {
            if let Some(id) = row.get_mut(key).filter(|id| !id.is_null()) {
                *id = json!(body);
            }
        }
    }
    replace_sidecar(run, &mut manifest, &compress(&raw)?, raw.len())
}

fn completed(case: &mut Case, input: u64, receipt: u64, change: Change) -> TestResult {
    let row = framing_row(change);
    let child = case.add_bytes_node(
        "custom_protocol_frame",
        &row,
        Vec::new(),
        json!({
            "input_node":input,"frame_index":2049,"stream_start":4098,"stream_end":4100,
            "sha256":l2_workbench::sha256(&row)
        }),
    )?;
    let wrong_owner = change == Change::WrongOwner;
    link(
        case,
        if wrong_owner { input } else { receipt },
        child,
        "materialized",
    )?;
    let bitmap = match change {
        Change::GapPadding => "09",
        Change::GapOnChild => "03",
        _ => "05",
    };
    let gap = case.add_node(
        "framing_search_gaps",
        None,
        Vec::new(),
        json!({
            "version":1,"receipt_node":receipt,"first_frame":2048,"frame_count":3,
            "encoding":"bitmap_lsb0","bitmap_hex":bitmap,"inconclusive":2
        }),
    )?;
    link(
        case,
        gap,
        if change == Change::WrongLink {
            input
        } else {
            receipt
        },
        "unfinished_transforms",
    )?;
    for _ in 0..=usize::from(change == Change::DuplicateAnalysis) {
        let negatives = if wrong_owner || change == Change::WrongCount {
            2049
        } else {
            2048
        };
        let details = json!({
            "version":1,"input_node":input,"receipt_node":receipt,"first_frame":0,
            "end_frame":2051,"frame_width":2,"scheduled_children":usize::from(!wrong_owner),
            "inconclusive":2,"content_negative":negatives,"transform_discovery":true
        });
        let analysis = case.add_node("framing_analysis", None, Vec::new(), details)?;
        link(case, analysis, receipt, "analyzed_frames")?;
    }
    Ok(())
}

fn published_scope(run: &Run) -> TestResult<Value> {
    let (_, _, canonical) = super::super::artifacts::decode_evidence_sidecar(&run.dest)?;
    let mut value: Value = serde_json::from_slice(&canonical)?;
    Ok(value.get_mut("scope").ok_or("scope")?.take())
}

#[test]
fn checks_exact_page_and_disposition_partitions() -> TestResult {
    let run = Run::missing_tshark(
        "capture.pcap",
        &capture_with_http_body(BODY)?,
        &["--no-cache", "--require-tshark"],
    )?;
    run.assert_code(3);
    let manifest = run.manifest()?;
    let scope = published_scope(&run)?;
    for change in [
        Change::None,
        Change::Delimiter,
        Change::LengthPrefix,
        Change::Run,
        Change::OrderedRuns,
        Change::Blocked,
        Change::LegacyBlock,
        Change::Tail,
        Change::SingleByte,
        Change::IndexedByte,
        Change::ShortIndexedByte,
    ] {
        publish(&run, &manifest, &scope, change)?;
        let output = verify(&run.dest, &["--json"])?;
        assert_eq!(output.status.code(), Some(3), "{change:?} {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            report.get("exact_frame_coverage"),
            Some(&json!(change != Change::LegacyBlock))
        );
    }
    for change in [
        Change::MissingDelimiter,
        Change::MissingPrefix,
        Change::WrongPrefix,
        Change::PrefixBeyondFrame,
        Change::WrongDelimiter,
        Change::RunWrongWidth,
        Change::RunWrongLink,
        Change::RunWrongEnd,
        Change::RunWrongTotal,
        Change::RunWrongLedger,
        Change::RunWrongStage,
        Change::RunWrongRejections,
        Change::RunMissingRejectionLink,
        Change::OrderedRunsMissingInput,
        Change::OrderedRunsWrongOrder,
        Change::OrderedRunsWrongRejection,
        Change::OrderedRunsWrongTotal,
        Change::RunMissingAssembly,
        Change::PageOverlap,
        Change::GapPadding,
        Change::GapOnChild,
        Change::WrongCount,
        Change::DuplicateAnalysis,
        Change::WrongLink,
        Change::WrongOwner,
        Change::BlockedHole,
        Change::MissingBlock,
        Change::LegacyShort,
        Change::MissingTail,
        Change::DuplicateRepresentative,
        Change::MissingByteAnalysis,
        Change::MixedByteModes,
    ] {
        publish(&run, &manifest, &scope, change)?;
        let expected = if change == Change::RunWrongStage {
            "recovery ledger"
        } else {
            "frame coverage"
        };
        rejected(&verify(&run.dest, &["--json"])?, expected);
    }
    Ok(())
}

#[test]
fn resealed_ledgers_cannot_hide_unfinished_work_or_overspending() -> TestResult {
    let run = extract()?;
    let original = run.manifest()?;
    let scope = published_scope(&run)?;
    for field in [
        "queued",
        "running",
        "context_pending",
        "omitted",
        "resource_exhausted",
        "over_budget",
    ] {
        let mut manifest = original.clone();
        let recovery = manifest
            .pointer_mut("/discovery_coverage/recovery")
            .ok_or("recovery")?;
        if field == "over_budget" {
            set(
                recovery,
                "/resources/work_bytes_charged_total",
                json!(u64::MAX),
            )?;
        } else {
            let count = recovery
                .get("candidates")
                .and_then(Value::as_u64)
                .ok_or("candidates")?;
            set(recovery, "/candidates", json!(count + 1))?;
            set(
                recovery,
                &format!("/stages/record_discovery/{field}"),
                json!(1),
            )?;
        }
        seal(&run, manifest, scope.clone(), Case::new(), Change::None)?;
        rejected(&verify(&run.dest, &[])?, "recovery ledger");
    }
    Ok(())
}

#[test]
fn task_dispositions_must_reproduce_each_stage() -> TestResult {
    let run = extract()?;
    let original = run.manifest()?;
    let scope = published_scope(&run)?;
    let sequence = scope
        .get("task_dispositions")
        .and_then(Value::as_str)
        .ok_or("missing candidate dispositions")?;
    let total = scope
        .pointer("/recovery_ledger/candidates")
        .and_then(Value::as_u64)
        .ok_or("candidate count")?;
    assert!(total > 0);
    assert_eq!(sequence.len(), usize::try_from(total)? * 2);
    // Keep the length and aggregate totals intact while changing a real stage
    let mut changed = sequence.to_owned();
    changed.replace_range(..1, if sequence.starts_with('A') { "B" } else { "A" });
    for replacement in [
        Some(changed),
        Some(sequence[2..].into()),
        Some("A?".into()),
        None,
    ] {
        let mut edited = scope.clone();
        if let Some(text) = replacement {
            set(&mut edited, "/task_dispositions", json!(text))?;
        } else {
            edited
                .as_object_mut()
                .ok_or("scope")?
                .remove("task_dispositions");
        }
        seal(&run, original.clone(), edited, Case::new(), Change::None)?;
        rejected(&verify(&run.dest, &[])?, "recovery ledger");
    }
    Ok(())
}

#[test]
fn grouped_negatives_need_frame_witnesses_even_after_resealing() -> TestResult {
    let run = extract()?;
    let mut manifest = run.manifest()?;
    let scope = published_scope(&run)?;
    // Reseal both ledgers with the same count so only the decoder links can disprove it
    set(
        &mut manifest,
        "/discovery_coverage/recovery/grouped_frame_negatives",
        json!(1),
    )?;
    seal(&run, manifest, scope, Case::new(), Change::None)?;
    rejected(&verify(&run.dest, &[])?, "grouped frame negatives");
    Ok(())
}
