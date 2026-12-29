use super::{TestResult, empty_case_doc, range};
use l2_workbench::evidence::{Case, MAX_NODE_RANGES, MAX_TOTAL_SOURCE_RANGES};
use serde_json::{Value, json};

#[test]
fn aggregate_source_quota_next_node() -> TestResult {
    let mut case = Case::new();
    let source = case.add_source(
        "sample.bin",
        "file",
        u64::try_from(MAX_NODE_RANGES)?,
        &"0".repeat(64),
        None,
    )?;
    let ranges = (0..MAX_NODE_RANGES)
        .map(|offset| {
            Ok::<_, std::num::TryFromIntError>(range(&source, None, u64::try_from(offset)?, 1))
        })
        .collect::<Result<Vec<_>, _>>()?;

    for _ in 0..(MAX_TOTAL_SOURCE_RANGES / MAX_NODE_RANGES) {
        case.add_node("observation", None, ranges.clone(), json!({}))?;
    }
    let previous = case.nodes().len();
    let first = ranges.first().ok_or("missing range fixture")?.clone();
    assert!(
        case.add_node("observation", None, vec![first], json!({}))
            .is_err()
    );
    assert_eq!(case.nodes().len(), previous);
    Ok(())
}

#[test]
fn loader_rejects_oversized_and_zero_length_source_ranges() -> TestResult {
    let source = format!("sha256:{}", "0".repeat(64));
    let ranges: Vec<_> = (0..=MAX_NODE_RANGES)
        .map(|offset| json!({"source": source, "packet": null, "offset": offset, "length": 1}))
        .collect();
    let mut doc = empty_case_doc();
    *doc.pointer_mut("/nodes").ok_or("missing nodes")? = json!([
        {"id": 1, "kind": "observation", "blob": null, "ranges": ranges, "details": {}}
    ]);
    assert!(Case::from_json(&serde_json::to_vec(&doc)?).is_err());

    let mut case = Case::new();
    let source_id = case.add_source("range.bin", "file", 1, &"0".repeat(64), None)?;
    case.add_node(
        "observation",
        None,
        vec![range(&source_id, None, 0, 1)],
        json!({}),
    )?;
    let mut zero_len: Value = serde_json::from_slice(&case.to_json()?)?;
    *zero_len
        .pointer_mut("/nodes/0/ranges/0/length")
        .ok_or("serialized source range is missing")? = json!(0);
    assert!(Case::from_json(&serde_json::to_vec(&zero_len)?).is_err());
    Ok(())
}
