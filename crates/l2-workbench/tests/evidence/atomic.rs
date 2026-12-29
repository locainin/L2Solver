use super::{TestResult, range};
use l2_workbench::evidence::{Case, MAX_LIMITATIONS, MAX_NODE_RANGES};
use serde_json::json;

#[test]
fn byte_node_attaches_blob_atomically_and_rejects_invalid_inputs_without_orphans() -> TestResult {
    let mut case = Case::new();
    let node = case.add_bytes_node(
        "observation",
        b"exact observed bytes",
        Vec::new(),
        json!({}),
    )?;
    assert_eq!((node, case.blobs().len(), case.nodes().len()), (1, 1, 1));
    assert_eq!(
        case.nodes().first().and_then(|item| item.blob.as_deref()),
        case.blobs().first().map(|blob| blob.id.as_str())
    );
    case.validate()?;

    let mut empty = Case::new();
    let source = empty.add_source("sample.bin", "file", 1, &"0".repeat(64), None)?;
    assert!(
        empty
            .add_bytes_node(
                "observation",
                b"retained bytes",
                Vec::new(),
                json!({"note": "x".repeat(5_000)})
            )
            .is_err()
    );
    assert!(
        empty
            .add_bytes_node(
                "observation",
                b"retained bytes",
                vec![range(&source, None, 0, 2)],
                json!({})
            )
            .is_err()
    );
    assert_eq!((empty.blobs().len(), empty.nodes().len()), (0, 0));
    Ok(())
}

#[test]
fn range_and_limitation_limits_leave_case_unchanged() -> TestResult {
    let mut case = Case::new();
    let source = case.add_source(
        "sample.bin",
        "file",
        u64::try_from(MAX_NODE_RANGES + 1)?,
        &"0".repeat(64),
        None,
    )?;
    let ranges = (0..=MAX_NODE_RANGES)
        .map(|offset| {
            Ok::<_, std::num::TryFromIntError>(range(&source, None, u64::try_from(offset)?, 1))
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        case.add_node("observation", None, ranges, json!({}))
            .is_err()
    );
    assert_eq!(case.nodes(), []);

    for index in 0..MAX_LIMITATIONS {
        case.add_limitation(&format!("limitation {index}"))?;
    }
    assert!(case.mark_incomplete("additional limitation").is_err());
    assert!(case.collection_complete());
    assert_eq!(case.limitations().len(), MAX_LIMITATIONS);
    Ok(())
}
