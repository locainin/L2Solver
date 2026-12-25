use super::{TestResult, bytes_node, edge, node};
use l2_workbench::{
    evidence::{
        Case, EvidenceStatus::Observed, MAX_BLOB_TOTAL_BYTES, MAX_EDGES, MAX_NODE_DETAILS_BYTES,
        MAX_NODES, MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES,
    },
    sha256,
};
use serde_json::{Value, json};

#[test]
fn blob_source_and_detail_quotas_reject_without_partial_mutation() -> TestResult {
    let mut case = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES)?;
    let blob = vec![0x5a; MAX_BLOB_TOTAL_BYTES];
    case.add_blob(&blob)?;
    assert_eq!(
        case.blobs().first().map(|item| item.bytes.len()),
        Some(blob.len())
    );
    assert!(case.add_blob(b"additional unique bytes").is_err() && case.blobs().len() == 1);

    for i in 0..MAX_SOURCES {
        let content = u64::try_from(i)?.to_le_bytes();
        case.add_source(
            &format!("source-{i}.bin"),
            "file",
            8,
            &sha256(&content),
            None,
        )?;
    }
    let count = case.sources().len();
    assert!(
        case.add_source("extra.bin", "file", 5, &sha256(b"extra"), None)
            .is_err()
    );
    assert_eq!(case.sources().len(), count);

    let mut near = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES)?;
    near.add_blob(&vec![u8::MAX; MAX_BLOB_TOTAL_BYTES - 1])?;
    assert!(near.add_blob(b"two bytes").is_err() && near.blobs().len() == 1);

    let mut unlimited = Case::new();
    bytes_node(&mut unlimited, "large", &blob, json!({}))?;
    bytes_node(
        &mut unlimited,
        "additional",
        b"additional unique bytes",
        json!({}),
    )?;
    assert_eq!(
        (unlimited.blobs().len(), unlimited.blob_byte_limit()),
        (2, None)
    );
    unlimited.validate()?;

    let mut single = Case::new();
    assert!(
        node(
            &mut single,
            "literal",
            json!({"note": "x".repeat(MAX_NODE_DETAILS_BYTES)})
        )
        .is_err()
    );
    assert_eq!(single.nodes(), []);

    let mut aggregate = Case::new();
    let exact = Value::String("x".repeat(MAX_NODE_DETAILS_BYTES - 2));
    for _ in 0..(MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES) {
        node(&mut aggregate, "sample", exact.clone())?;
    }
    let node_count = aggregate.nodes().len();
    assert!(node(&mut aggregate, "sample", json!("x")).is_err());
    assert_eq!(aggregate.nodes().len(), node_count);
    Ok(())
}

#[test]
fn node_and_edge_quotas_leave_case_unchanged() -> TestResult {
    let mut nodes_case = Case::new();
    for expected in 1..=MAX_NODES {
        assert_eq!(
            usize::try_from(node(&mut nodes_case, "observation", json!({}))?)?,
            expected
        );
    }
    let node_count = nodes_case.nodes().len();
    assert!(node(&mut nodes_case, "overflow", json!({})).is_err());
    assert_eq!(nodes_case.nodes().len(), node_count);

    let mut edges_case = Case::new();
    let first = node(&mut edges_case, "observation", json!({}))?;
    let second = node(&mut edges_case, "observation", json!({}))?;
    let item = edge(first, second, "co_occurs", Observed, "same input window");
    for _ in 0..MAX_EDGES {
        edges_case.add_edge(item.clone())?;
    }
    let edge_count = edges_case.edges().len();
    assert!(edges_case.add_edge(item).is_err());
    assert_eq!(edges_case.edges().len(), edge_count);
    Ok(())
}
