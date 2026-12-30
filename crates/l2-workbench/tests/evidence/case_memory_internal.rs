use super::{Case, CaseMemory, graph_bytes, grow_map, value_bytes};
use crate::{
    evidence::{CaseSnapshotLimits, Edge, EvidenceError, EvidenceStatus, SourceRange},
    job::{MemoryBudget, MemoryError},
    sha256,
};
use serde_json::json;
use std::collections::HashMap;

#[test]
fn hash_index_admission_and_resize_reject_before_overallocating() -> Result<(), EvidenceError> {
    // Rust 1.96 allocates eight 16-byte buckets plus 24 control bytes for this table
    let tight = MemoryBudget::new(151);
    let mut memory = Some(CaseMemory::new(&tight)?);
    let mut empty = HashMap::<u64, u64>::new();
    assert!(matches!(
        grow_map(&mut memory, &mut empty),
        Err(EvidenceError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(empty.capacity(), 0);
    assert_eq!(
        tight.snapshot().map_err(EvidenceError::Memory)?.used_bytes,
        0
    );

    // First table needs 152 bytes; replacement needs 288 bytes while both remain live
    let budget = MemoryBudget::new(400);
    let mut memory = Some(CaseMemory::new(&budget)?);
    let mut index = HashMap::<u64, u64>::new();
    for value in 0..7 {
        grow_map(&mut memory, &mut index)?;
        index.insert(value, value + 1);
    }
    let capacity = index.capacity();
    assert!(matches!(
        grow_map(&mut memory, &mut index),
        Err(EvidenceError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!((index.capacity(), index.len()), (capacity, 7));
    for value in 0..7 {
        assert_eq!(index.get(&value), Some(&(value + 1)));
    }
    assert_eq!(
        budget.snapshot().map_err(EvidenceError::Memory)?.used_bytes,
        152
    );
    drop(memory);
    assert_eq!(
        budget.snapshot().map_err(EvidenceError::Memory)?.used_bytes,
        0
    );
    Ok(())
}

#[test]
fn json_object_charge_covers_a_btree_node_for_each_nested_object() -> Result<(), EvidenceError> {
    let node_floor =
        11 * std::mem::size_of::<(String, serde_json::Value)>() + 2 * std::mem::size_of::<usize>();
    // An empty map can keep its root after the last field is removed
    assert!(value_bytes(&json!({}))? >= node_floor);
    assert!(
        value_bytes(&json!({"outer":{"inner":1}}))?
            >= 2 * node_floor + "outer".len() + "inner".len()
    );
    Ok(())
}

fn assert_charges_match_case(case: &Case) -> Result<(), EvidenceError> {
    let memory = case.memory.as_ref().ok_or(EvidenceError::InvalidJson)?;
    assert_eq!(
        memory.graph_bytes(),
        u64::try_from(graph_bytes(case)?).map_err(|_| EvidenceError::InvalidJson)?
    );
    let blobs = case.blobs().iter().try_fold(0_u64, |total, blob| {
        let cap = u64::try_from(blob.bytes.capacity()).map_err(|_| EvidenceError::InvalidJson)?;
        total.checked_add(cap).ok_or(EvidenceError::InvalidJson)
    })?;
    assert_eq!(memory.blobs.bytes(), blobs);
    Ok(())
}

#[test]
fn retained_case_charges_match_graph_after_mutation_clone_and_rollback() -> Result<(), EvidenceError>
{
    let budget = MemoryBudget::new(1_000_000);
    let mut case = Case::with_memory_budget(&budget)?;
    assert_charges_match_case(&case)?;
    let hash = sha256(b"payload");
    let source = case.add_source("source.bin", "file", 7, &hash, None)?;
    assert_charges_match_case(&case)?;
    let first = case.add_bytes_node("first", b"body", Vec::new(), json!({"values":[1, 2]}))?;
    let second = case.add_node(
        "second",
        None,
        vec![SourceRange {
            source: source.clone(),
            packet: None,
            offset: 1,
            length: 3,
        }],
        json!({"label":"value"}),
    )?;
    case.add_edge(Edge {
        from: first,
        to: second,
        relation: "supports".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Observed together".to_owned(),
    })?;
    case.add_limitation("An explicit limit")?;
    assert_charges_match_case(&case)?;
    let copied = case.try_clone()?;
    assert_charges_match_case(&copied)?;
    drop(copied);

    let aborted = case.transaction(|c| {
        c.add_source("other.bin", "file", 7, &hash, None)?;
        c.add_bytes_node("temporary", b"temp", Vec::new(), json!({}))?;
        assert_charges_match_case(c)?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(aborted, Err(EvidenceError::InvalidSourceRange));
    assert_charges_match_case(&case)?;

    let nested = case.transaction(|c| {
        c.add_source("outer.bin", "file", 7, &hash, None)?;
        c.transaction(|c| {
            c.add_source("inner.bin", "file", 7, &hash, None)?;
            assert_charges_match_case(c)
        })?;
        assert_charges_match_case(c)?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(nested, Err(EvidenceError::InvalidSourceRange));
    assert_charges_match_case(&case)?;

    let rebind = case.transaction(|c| {
        c.rebind_source_label(&source, "temporary.bin")?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(rebind, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(
        case.sources().first().map(|s| s.label.as_str()),
        Some("source.bin")
    );
    assert_charges_match_case(&case)?;
    case.rebind_source_label(&source, "current.bin")?;
    assert_charges_match_case(&case)?;

    let limits = CaseSnapshotLimits::new(1_000_000, 1_000_000);
    let (mut graph, mut pack) = (Vec::new(), Vec::new());
    case.write_snapshot(&mut graph, &mut pack, limits)?;
    let (restored, _) =
        Case::from_snapshot_with_memory(graph.as_slice(), pack.as_slice(), limits, &budget)?;
    assert_eq!(restored, case);
    assert_charges_match_case(&restored)
}

#[test]
fn validation_tracks_each_blob_with_one_bit() -> Result<(), EvidenceError> {
    use crate::evidence::case::validation::BlobReferences;
    let budget = MemoryBudget::new(2);
    let memory = CaseMemory::new(&budget)?;
    let mut seen = BlobReferences::new(9, Some(&memory))?;
    for index in [0, 7, 8, 7] {
        seen.insert(index)?;
    }
    assert_eq!(seen.len(), 3);
    assert!(seen.insert(9).is_err());
    assert_eq!(
        budget.snapshot().map_err(EvidenceError::Memory)?.used_bytes,
        2
    );
    drop(seen);
    assert_eq!(
        budget.snapshot().map_err(EvidenceError::Memory)?.used_bytes,
        0
    );
    Ok(())
}
