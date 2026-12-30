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
fn legacy_case_encoding_keeps_checkpoint_field_order() -> TestResult {
    let unlimited = br#"{"schema_version":1,"collection_complete":true,"sources":[],"blobs":[],"nodes":[],"edges":[],"limitations":[]}"#;
    let limited = br#"{"schema_version":1,"collection_complete":true,"resource_limits":{"blob_bytes":4},"sources":[],"blobs":[],"nodes":[],"edges":[],"limitations":[]}"#;
    for wire in [unlimited.as_slice(), limited.as_slice()] {
        let mut case = Case::from_json(wire)?;
        case.enable_paged_relationships();
        assert!(!case.requires_disk_graph());
        assert_eq!(case.to_json()?, wire);
    }
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn workspace_details_cross_the_legacy_boundary_only_with_admission() -> TestResult {
    use l2_workbench::{
        evidence::{CaseSnapshotLimits, DiskGraph, EvidenceError},
        job::MemoryBudget,
    };

    let budget = MemoryBudget::new(128 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    let exact = Value::String("x".repeat(MAX_NODE_DETAILS_BYTES - 2));
    for _ in 0..MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES {
        node(&mut case, "sample", exact.clone())?;
    }
    let charge = budget.snapshot()?.used_bytes;
    assert!(charge >= u64::try_from(MAX_TOTAL_DETAILS_BYTES)?);
    assert!(node(&mut case, "legacy", json!({})).is_err());
    assert_eq!(budget.snapshot()?.used_bytes, charge);

    case.enable_paged_relationships();
    bytes_node(&mut case, "continued", b"tail", json!({}))?;
    assert_eq!(
        case.resource_usage().details_bytes,
        MAX_TOTAL_DETAILS_BYTES + 2
    );
    assert!(budget.snapshot()?.used_bytes > charge);
    assert!(matches!(
        node(
            &mut case,
            "invalid",
            json!("x".repeat(MAX_NODE_DETAILS_BYTES))
        ),
        Err(EvidenceError::NodeDetailsTooLarge { .. })
    ));
    case.validate()?;
    let prefix = case.checkpoint_prefix()?;
    assert!(case.to_json().is_err());
    assert!(serde_json::to_writer(std::io::sink(), &case).is_err());
    let mut snapshot = Vec::new();
    let mut pack = Vec::new();
    assert!(
        case.write_snapshot(
            &mut snapshot,
            &mut pack,
            CaseSnapshotLimits::new(64 << 20, 64 << 20)
        )
        .is_err()
    );
    assert!(snapshot.is_empty() && pack.is_empty());

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("case.sqlite");
    let mut graph = DiskGraph::create(&path)?;
    graph.transaction(|batch| batch.append_case(&case))?;
    drop(graph);
    let graph = DiskGraph::open(&path)?;
    assert!(graph.restore_case().is_err());
    let denied = MemoryBudget::new(u64::try_from(MAX_TOTAL_DETAILS_BYTES)?);
    assert!(
        graph
            .restore_case_with_paged_relationships(Some(&denied))
            .is_err()
    );
    assert_eq!(denied.snapshot()?.used_bytes, 0);
    let restored = graph.restore_workspace_case(Some(&budget), directory)?;
    assert!(prefix.matches(&restored)?);
    assert_eq!(restored, case);
    Ok(())
}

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
    let edge_count = edges_case.edge_count();
    assert!(edges_case.add_edge(item).is_err());
    assert_eq!(edges_case.edge_count(), edge_count);
    Ok(())
}
