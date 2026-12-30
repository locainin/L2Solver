//! Deterministic root ordering and safeguards for ephemeral storage

use super::*;
use l2_workbench::job::{MemoryBudget, MemoryClass};
use serde_json::json;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn fixture(total: usize) -> std::result::Result<Case, Box<dyn std::error::Error>> {
    let mut case = Case::new();
    for id in 0..total {
        let kinds = [
            "udp_payload",
            "imported_source",
            "http_body",
            "tcp_byte_run",
        ];
        let kind = kinds.get(id % 4).copied().unwrap_or_default();
        case.add_bytes_node(kind, &(id % 137).to_be_bytes(), vec![], json!({}))?;
    }
    case.add_node("udp_payload", None, vec![], json!({}))?;
    case.add_bytes_node("unrelated", b"absent", vec![], json!({}))?;
    Ok(case)
}

fn seeds(case: &Case, budget: &MemoryBudget) -> Result<Roots> {
    let mut roots = Roots::new(Some(
        budget
            .try_reserve(MemoryClass::Executor, 0)
            .map_err(storage)?,
    ));
    for node in case.nodes() {
        roots.add(node)?;
    }
    roots.finish()?;
    Ok(roots)
}

#[test]
fn borrowed_and_spilled_seeds_have_the_same_order_and_ties() -> TestResult {
    for count in [0, 1, 64, 65, RESIDENT, RESIDENT + 1, 4_321] {
        let case = fixture(count)?;
        let budget = MemoryBudget::new(2 << 20);
        let mut roots = seeds(&case, &budget)?;
        assert_eq!(roots.db.is_some(), count > RESIDENT);
        assert_eq!(roots.count(), count);
        let mut expected = case
            .nodes()
            .iter()
            .filter_map(|node| Some((source_priority(&node.kind)?, node.blob.as_deref()?, node.id)))
            .collect::<Vec<_>>();
        expected.sort_unstable();
        let mut previous = None;
        for (position, (_, _, id)) in expected.into_iter().enumerate() {
            roots.validate_position(count, position, previous)?;
            let node = roots.read(&case, position)?;
            assert_eq!(node.id, id);
            previous = Some(id);
        }
        roots.validate_position(count, count, previous)?;
        if count > RESIDENT {
            assert!(budget.snapshot()?.used_bytes < 640 << 10);
            assert!(roots.rows.len() <= PAGE);
            let rebuilt = seeds(&case, &budget)?;
            rebuilt.validate_position(count, count, previous)?;
            assert!(
                rebuilt
                    .validate_position(count, count - 1, previous)
                    .is_err()
            );
        }
        drop(roots);
        assert_eq!(budget.snapshot()?.used_bytes, 0);
    }
    Ok(())
}

#[test]
fn lost_or_misdirected_scratch_keys_are_errors() -> TestResult {
    let case = fixture(RESIDENT + 23)?;
    for change in [
        "DELETE FROM roots WHERE node=1",
        "UPDATE roots SET digest=zeroblob(32) WHERE node=1",
    ] {
        let mut roots = seeds(&case, &MemoryBudget::new(1 << 20))?;
        roots.db.as_ref().ok_or("no spill")?.execute(change, [])?;
        let read =
            (0..roots.count()).try_for_each(|position| roots.read(&case, position).map(|_| ()));
        assert!(read.is_err());
    }
    Ok(())
}

#[test]
fn spill_failure_releases_memory_without_admitting_a_partial_index() -> TestResult {
    let budget = MemoryBudget::new(128 << 10);
    assert!(seeds(&fixture(RESIDENT + 1)?, &budget).is_err());
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn small_seed_sort_keeps_legacy_comparison_charges() -> TestResult {
    for count in 0..=64 {
        let case = fixture(count)?;
        let mut roots = Roots::default();
        let mut expected = Vec::new();
        for node in case.nodes() {
            roots.add(node)?;
            if let (Some(priority), Some(blob)) = (source_priority(&node.kind), node.blob.as_ref())
            {
                expected.push((priority, blob, node.id));
            }
        }
        let mut order: Vec<_> = (0..count).collect();
        let mut comparisons = 0;
        order.sort_unstable_by(|a, b| {
            comparisons += 1;
            expected.get(*a).cmp(&expected.get(*b))
        });
        assert_eq!(roots.finish()?, comparisons, "root count {count}");
    }
    Ok(())
}
