//! Delimiters may use a fixed stride only when every observed interval agrees

use super::*;

#[test]
fn dense_delimiter_keeps_late_file_tail_and_record_context() -> TestResult {
    const WIDTH: usize = 104;
    const COUNT: usize = 4097;
    let png = super::super::test_support::tiny_png()?;
    let byte = (1..=u8::MAX)
        .find(|n| *n != 0x81 && !png.contains(n))
        .ok_or("delimiter")?;
    let mut row = [0x81; WIDTH];
    *row.last_mut().ok_or("row")? = byte;
    let mut bytes = row.repeat(COUNT - 1);
    let start = bytes.len();
    row.get_mut(..png.len()).ok_or("PNG")?.copy_from_slice(&png);
    bytes.extend_from_slice(&row);
    bytes.extend_from_slice(&[0x81, 0x81]);
    let rule = FramingKind::Delimiter { byte };
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "delimiter-pages", 1_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let mut policy = framing_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        framings: vec![rule.clone()],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let result = execute(&mut case, &plan, &policy)?;
    assert!(!result.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::PagedFrameAnalysis { .. }
            | RecoveryOmission::RecordDiscoveryInputs { .. }
    )));
    let receipt = case
        .nodes()
        .iter()
        .find(|n| n.kind == "custom_protocol_framing_receipt")
        .ok_or("delimiter receipt")?;
    assert_eq!(receipt.details.get("framing_rule"), Some(&json!(rule)));
    assert_eq!(receipt.details.get("frame_count"), Some(&json!(COUNT)));
    assert_eq!(receipt.details.get("frame_width"), Some(&json!(WIDTH)));
    assert_eq!(
        receipt.details.get("trailing"),
        Some(&json!({"start":COUNT*WIDTH,"end":bytes.len()}))
    );
    let pages: Vec<_> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "framing_evidence_page")
        .collect();
    assert_eq!(pages.len(), COUNT.div_ceil(4096 / WIDTH));
    assert!(
        pages
            .iter()
            .all(|page| page.details.get("delimiter_byte") == Some(&json!(byte)))
    );
    assert_promoted(&case, run, COUNT - 1, start, &row)?;
    assert_record_context(&case, &rule, COUNT, run)?;
    case.validate()?;
    Ok(())
}

fn assert_promoted(case: &Case, run: u64, index: usize, start: usize, row: &[u8]) -> TestResult {
    let child = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "custom_protocol_frame" && n.details.get("frame_index") == Some(&json!(index))
        })
        .ok_or("unvisited file")?;
    assert_eq!(child.details.get("input_node"), Some(&json!(run)));
    let [span] = child.ranges.as_slice() else {
        return Err("mapping".into());
    };
    assert_eq!(
        (span.packet, span.offset, span.length),
        (
            Some(1),
            10_000 + u64::try_from(start)?,
            u64::try_from(row.len())?
        )
    );
    assert_eq!(
        case.blob(child.blob.as_deref().ok_or("missing frame")?)
            .ok_or("blob")?
            .bytes,
        row
    );
    Ok(())
}

pub(super) fn assert_record_context(
    case: &Case,
    rule: &FramingKind,
    count: usize,
    run: u64,
) -> TestResult {
    let mut covered = false;
    for report in case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_record_discovery_report")
    {
        let body = decode_json_node(case, report.id)?;
        if body.pointer("/cohort/framing_rule") == Some(&json!(rule)) {
            assert_eq!(
                body.pointer("/application/eligible_frame_count"),
                Some(&json!(count))
            );
            assert_eq!(
                body.pointer("/application/paged_inputs/runs/0/input_node"),
                Some(&json!(run))
            );
            covered = true;
        }
    }
    assert!(covered, "record discovery lost the framing context");
    Ok(())
}

#[test]
fn irregular_delimiters_report_the_true_atomic_demand() -> TestResult {
    let mut bytes = b"a\n".repeat(MAX_NODES);
    bytes.extend_from_slice(b"be\n");
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "irregular", 1_000_000)?;
    add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let policy = framing_policy(&case)?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::Delimiter { byte: b'\n' }],
        ..RecoveryPlan::default()
    };
    let result = execute(&mut case, &plan, &policy)?;
    assert!(
        result
            .omissions
            .iter()
            .any(|o| matches!(o,RecoveryOmission::ResourceExhausted{
        task:RecoveryTask::MaterializeFraming(FramingKind::Delimiter{byte:b'\n'}),
        resource:RecoveryResource::EvidenceNodes,requested,..} if *requested == MAX_NODES+2))
    );
    assert!(
        !case
            .nodes()
            .iter()
            .any(|n| n.kind == "framing_evidence_page")
    );
    Ok(())
}
