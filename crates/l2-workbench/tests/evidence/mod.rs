use l2_workbench::{
    evidence::{
        ByteMapping, Case, CaseSnapshotLimits, Edge, EvidenceError, EvidenceStatus, SourceRange,
    },
    job::MemoryError,
};
use serde_json::{Value, json};

mod atomic;
mod bounds;
mod edge_exact_index;
mod graph;
mod import_scan;
mod mapping;
mod mapping_memory;
mod memory;
mod prefix;
mod preflight;
mod published;
mod ranges;
mod receipt_verification;
mod resource_usage;
mod roundtrip;
mod snapshot;
mod transaction;

pub use crate::support::TestResult;
fn node(case: &mut Case, kind: &str, details: Value) -> Result<u64, EvidenceError> {
    case.add_node(kind, None, Vec::new(), details)
}

fn bytes_node(
    case: &mut Case,
    kind: &str,
    bytes: &[u8],
    details: Value,
) -> Result<u64, EvidenceError> {
    case.add_bytes_node(kind, bytes, Vec::new(), details)
}

fn edge(from: u64, to: u64, relation: &str, status: EvidenceStatus, reason: &str) -> Edge {
    Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: reason.to_owned(),
    }
}

fn range(source: &str, packet: Option<u64>, offset: u64, length: u64) -> SourceRange {
    SourceRange {
        source: source.to_owned(),
        packet,
        offset,
        length,
    }
}

fn byte_mapping(
    offset: usize,
    source: &str,
    packet: Option<u64>,
    source_offset: u64,
    length: u64,
) -> ByteMapping {
    ByteMapping {
        offset,
        range: range(source, packet, source_offset, length),
    }
}

const fn snapshot_limits() -> CaseSnapshotLimits {
    CaseSnapshotLimits::new(1024 * 1024, 1024 * 1024)
}

fn encode_snapshot(
    case: &Case,
    limits: CaseSnapshotLimits,
) -> Result<(Vec<u8>, Vec<u8>), EvidenceError> {
    let (mut graph, mut blob_pack) = (Vec::new(), Vec::new());
    case.write_snapshot(&mut graph, &mut blob_pack, limits)?;
    Ok((graph, blob_pack))
}

fn assert_mem_limit<T>(result: &Result<T, EvidenceError>) {
    assert!(matches!(
        result,
        Err(EvidenceError::Memory(MemoryError::Limit { .. }))
    ));
}

fn empty_case_doc() -> Value {
    json!({
        "schema_version": 1,
        "collection_complete": true,
        "sources": [],
        "blobs": [],
        "nodes": [],
        "edges": [],
        "limitations": [],
    })
}

fn doc_with(pairs: &[(&str, Value)]) -> TestResult<Vec<u8>> {
    let mut doc = empty_case_doc();
    let object = doc.as_object_mut().ok_or("case doc is not an object")?;
    for (key, value) in pairs {
        object.insert((*key).to_owned(), value.clone());
    }
    Ok(serde_json::to_vec(&doc)?)
}
