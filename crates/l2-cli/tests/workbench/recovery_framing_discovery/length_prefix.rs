//! A stride indexes observed length fields without replacing the selected grammar

use super::*;
use crate::workbench::framing_materialize::{PAGE_BYTES, indexed_width};
use l2_workbench::protocol::{ByteOrder, LengthMeaning};

fn whole() -> FramingKind {
    FramingKind::LengthPrefix {
        offset: 0,
        width: 1,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::WholeMessage,
    }
}

#[test]
fn stride_checks_late_changes_and_partial_length_fields() {
    let bytes = vec![b'x'; 4_140_000];
    assert_eq!(indexed_width(&bytes, &whole()), Some(120));
    for tail in [&[120, 0][..], &[0], &[121], &[1, 120], &[119; 119]] {
        let mut input = bytes.clone();
        input.extend_from_slice(tail);
        assert_eq!(
            indexed_width(&input, &whole()),
            (tail == [120, 0]).then_some(120)
        );
    }
    for (order, field) in [
        (ByteOrder::LittleEndian, [3, 0]),
        (ByteOrder::BigEndian, [0, 3]),
    ] {
        let rule = FramingKind::LengthPrefix {
            offset: 1,
            width: 2,
            byte_order: order,
            meaning: LengthMeaning::BytesAfterField,
        };
        let [a, b] = field;
        let row = [9, a, b, 1, 2, 3];
        for tail in [0, 1, 2, 3, 4, 5] {
            let mut input = row.repeat(20);
            input.extend(row.into_iter().take(tail));
            assert_eq!(indexed_width(&input, &rule), Some(6));
        }
        let mut changed = row.repeat(20);
        changed.extend([9, a ^ 1]);
        assert_eq!(indexed_width(&changed, &rule), None);
    }
    assert_eq!(indexed_width(&[0], &whole()), None);
    assert_eq!(indexed_width(&[20], &whole()), None);
}

#[test]
fn indexed_length_prefix_preserves_record_inputs_and_tail() -> TestResult {
    const COUNT: usize = 4097;
    let bytes = vec![b'x'; COUNT * 120 + 2];
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "dense-prefix", 1_000_000)?;
    let input = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &bytes)?;
    let mut policy = framing_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        framings: vec![whole()],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let result = execute(&mut case, &plan, &policy)?;
    let receipt = case
        .nodes()
        .iter()
        .find(|n| n.kind == "custom_protocol_framing_receipt")
        .ok_or("missing length-prefix receipt")?;
    assert_eq!(receipt.details.get("framing_rule"), Some(&json!(whole())));
    assert_eq!(receipt.details.get("frame_width"), Some(&json!(120)));
    assert_eq!(receipt.details.get("frame_count"), Some(&json!(COUNT)));
    assert_eq!(
        receipt.details.get("trailing"),
        Some(&json!({"start":COUNT*120,"end":bytes.len()}))
    );
    let pages = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "framing_evidence_page")
        .collect::<Vec<_>>();
    assert_eq!(pages.len(), COUNT.div_ceil(PAGE_BYTES / 120));
    assert!(
        pages
            .iter()
            .all(|n| n.details.get("length_prefix") == Some(&json!(whole())))
    );
    assert!(!result.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::PagedFrameAnalysis { .. }
            | RecoveryOmission::RecordDiscoveryInputs { .. }
    )));
    super::delimiters::assert_record_context(&case, &whole(), COUNT, input)?;
    case.validate()?;
    Ok(())
}
