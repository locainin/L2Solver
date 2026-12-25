use l2_workbench::{
    evidence::{
        ByteMapping, Case, CaseSnapshotLimits, Edge, EvidenceError, EvidenceStatus, SourceRange,
    },
    job::MemoryError,
};
use serde_json::{Value, json};

use super::TestResult;

pub(super) fn node(case: &mut Case, kind: &str, details: Value) -> Result<u64, EvidenceError> {
    case.add_node(kind, None, Vec::new(), details)
}

pub(super) fn bytes_node(
    case: &mut Case,
    kind: &str,
    bytes: &[u8],
    details: Value,
) -> Result<u64, EvidenceError> {
    case.add_bytes_node(kind, bytes, Vec::new(), details)
}

pub(super) fn edge(
    from: u64,
    to: u64,
    relation: &str,
    status: EvidenceStatus,
    reason: &str,
) -> Edge {
    Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: reason.to_owned(),
    }
}

pub(super) fn range(source: &str, packet: Option<u64>, offset: u64, length: u64) -> SourceRange {
    SourceRange {
        source: source.to_owned(),
        packet,
        offset,
        length,
    }
}

pub(super) fn byte_mapping(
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

pub(super) const fn snapshot_limits() -> CaseSnapshotLimits {
    CaseSnapshotLimits::new(1024 * 1024, 1024 * 1024)
}

pub(super) fn encode_snapshot(
    case: &Case,
    limits: CaseSnapshotLimits,
) -> Result<(Vec<u8>, Vec<u8>), EvidenceError> {
    let (mut graph, mut blob_pack) = (Vec::new(), Vec::new());
    case.write_snapshot(&mut graph, &mut blob_pack, limits)?;
    Ok((graph, blob_pack))
}

pub(super) fn assert_mem_limit<T>(result: &Result<T, EvidenceError>) {
    assert!(matches!(
        result,
        Err(EvidenceError::Memory(MemoryError::Limit { .. }))
    ));
}

pub(super) fn empty_case_doc() -> Value {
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

pub(super) fn doc_with(pairs: &[(&str, Value)]) -> TestResult<Vec<u8>> {
    let mut doc = empty_case_doc();
    let object = doc.as_object_mut().ok_or("case doc is not an object")?;
    for (key, value) in pairs {
        object.insert((*key).to_owned(), value.clone());
    }
    Ok(serde_json::to_vec(&doc)?)
}
