use super::{TestResult, assert_mem_limit, edge, encode_snapshot, node, snapshot_limits};
use l2_workbench::{
    evidence::{
        Case, Edge, EvidenceError,
        EvidenceStatus::{self, Hypothesis, Observed},
    },
    job::{MemoryBudget, MemoryClass},
};
use serde_json::json;

fn supports(from: u64, to: u64, status: EvidenceStatus, reason: &str) -> Edge {
    edge(from, to, "supports", status, reason)
}

fn contains(case: &Case, item: &Edge) -> Result<bool, EvidenceError> {
    case.contains_exact_edge(
        item.from,
        item.to,
        &item.relation,
        item.status,
        &item.reason,
    )
}

#[test]
fn exact_edge_index_distinguishes_fields_and_restores_nested_rollbacks() -> TestResult {
    let mut case = Case::new();
    let (first, second) = (
        node(&mut case, "first", json!({}))?,
        node(&mut case, "second", json!({}))?,
    );
    let observed = supports(first, second, Observed, "first reason");
    let alternate = supports(first, second, Observed, "second reason");
    let hypothesis = supports(first, second, Hypothesis, "first reason");
    for item in [&observed, &observed, &alternate, &hypothesis] {
        case.add_edge(item.clone())?;
    }

    assert!(
        contains(&case, &observed)?
            && contains(&case, &alternate)?
            && contains(&case, &hypothesis)?
    );
    assert!(!contains(
        &case,
        &supports(first, second, Observed, "unknown")
    )?);
    assert!(!contains(
        &case,
        &supports(second, first, Observed, "first reason")
    )?);
    assert!(!contains(
        &case,
        &edge(first, second, "contradicts", Observed, "first reason")
    )?);
    assert_eq!(case.edge_count(), 4);

    let temporary = supports(first, second, Observed, "temporary");
    let nested = supports(first, second, Hypothesis, "nested");
    let res = case.transaction(|c| {
        c.add_edge(observed.clone())?;
        c.add_edge(temporary.clone())?;
        let inner = c.transaction(|c| {
            c.add_edge(nested.clone())?;
            assert!(contains(c, &nested)?);
            Err::<(), _>(EvidenceError::InvalidJson)
        });
        assert_eq!(inner, Err(EvidenceError::InvalidJson));
        assert!(!contains(c, &nested)? && contains(c, &temporary)?);
        Err::<(), _>(EvidenceError::InvalidJson)
    });
    assert_eq!(res, Err(EvidenceError::InvalidJson));
    assert!(
        contains(&case, &observed)? && !contains(&case, &temporary)? && !contains(&case, &nested)?
    );
    assert_eq!(case.edge_count(), 4);
    Ok(())
}

#[test]
fn exact_edge_index_rebuilds_on_restore_and_stays_intact_on_denied_growth() -> TestResult {
    let budget = MemoryBudget::new(1_000_000);
    let mut case = Case::with_memory_budget(&budget)?;
    let (first, second) = (
        node(&mut case, "first", json!({}))?,
        node(&mut case, "second", json!({}))?,
    );
    let retained = supports(first, second, Observed, "retained");
    case.add_edge(retained.clone())?;
    case.add_edge(supports(first, second, Observed, "alternate"))?;

    for copy in [case.try_clone()?, Case::from_json(&case.to_json()?)?] {
        assert!(contains(&copy, &retained)? && copy == case);
    }
    let limits = snapshot_limits();
    let (graph, blobs) = encode_snapshot(&case, limits)?;
    let (restored, _) =
        Case::from_snapshot_with_memory(graph.as_slice(), blobs.as_slice(), limits, &budget)?;
    assert!(contains(&restored, &retained)? && restored == case);
    drop(restored);

    let used = budget.snapshot()?.used_bytes;
    let blocker = budget.try_reserve(MemoryClass::Executor, 1_000_000 - used)?;
    let before = case.to_json()?;
    let denied = supports(first, second, Observed, "new reason");
    assert_mem_limit(&case.add_edge(denied.clone()));
    assert!(contains(&case, &retained)? && !contains(&case, &denied)?);
    assert_eq!(case.to_json()?, before);
    drop((blocker, case));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}
