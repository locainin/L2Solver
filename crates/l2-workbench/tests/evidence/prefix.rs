use super::{TestResult, assert_mem_limit, encode_snapshot, snapshot_limits};
use l2_workbench::{
    evidence::Case,
    job::{MemoryBudget, MemoryClass},
    sha256,
};
use serde_json::{Value, json};

fn source_case() -> TestResult<Case> {
    let mut case = Case::new();
    let blob = case.add_blob(b"original")?;
    case.add_source("input.bin", "file", 8, &sha256(b"original"), Some(&blob))?;
    case.add_node(
        "original",
        Some(&blob),
        Vec::new(),
        json!({"origin":"test"}),
    )?;
    Ok(case)
}

fn mutate_json(case: &Case, pointer: &str, value: Value) -> TestResult<Case> {
    let mut doc: Value = serde_json::from_slice(&case.to_json()?)?;
    *doc.pointer_mut(pointer).ok_or("missing JSON target")? = value;
    Ok(Case::from_json(&serde_json::to_vec(&doc)?)?)
}

#[test]
fn checkpoint_prefix_matches_append_only_growth_and_rejects_mutations() -> TestResult {
    let mut case = source_case()?;
    let prefix = case.checkpoint_prefix()?;
    assert!(!prefix.matches(&mutate_json(
        &case,
        "/nodes/0/details",
        json!({"origin":"different"})
    )?)?);
    assert!(!prefix.matches(&Case::new())?);

    let original = case.try_clone()?;
    case.add_source("alias.bin", "file", 8, &sha256(b"original"), None)?;
    assert!(!case.checkpoint_prefix()?.matches(&original)?);

    case.add_bytes_node(
        "derived",
        b"result",
        Vec::new(),
        json!({"operation":"test"}),
    )?;
    case.mark_incomplete("one later search was limited")?;
    assert!(!case.checkpoint_prefix()?.matches(&mutate_json(
        &case,
        "/collection_complete",
        json!(true)
    )?)?);

    let limits = snapshot_limits();
    let (graph, blobs) = encode_snapshot(&case, limits)?;
    let (restored, _) = Case::from_snapshot(graph.as_slice(), blobs.as_slice(), limits)?;
    assert!(prefix.matches(&restored)?);
    Ok(())
}

#[test]
fn checkpoint_prefix_and_alias_matching_share_the_case_memory_budget() -> TestResult {
    let budget = MemoryBudget::new(1024 * 1024);
    let mut case = source_case()?;
    case.add_source("alias.bin", "file", 8, &sha256(b"original"), None)?;
    case.admit_memory_budget(&budget)?;
    let base = budget.snapshot()?.used_bytes;
    let prefix = case.checkpoint_prefix()?;
    assert!(budget.snapshot()?.used_bytes > base);
    assert!(prefix.matches(&case)?);
    let remaining = budget.snapshot()?.limit_bytes - budget.snapshot()?.used_bytes;
    let held = budget.try_reserve(MemoryClass::Executor, remaining)?;
    assert_mem_limit(&prefix.matches(&case));
    drop(held);
    drop(prefix);
    assert_eq!(budget.snapshot()?.used_bytes, base);
    Ok(())
}
