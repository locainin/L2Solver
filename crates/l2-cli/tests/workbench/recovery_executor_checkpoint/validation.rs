use super::test_support::{MIB, TestResult, read_checkpoint, write_checkpoint};
use super::*;
use crate::workbench::recovery_executor::RecoveryExecutionPolicy;
use serde_json::{Value, json};

#[test]
fn checkpoint_validation() -> TestResult {
    let (case, plan, policy, valid) = checkpoint_fixture()?;
    for (change, path, replacement) in [
        ("pre_paging_version", "/version", json!(3)),
        ("materialized_roots_version", "/version", json!(10)),
        ("before_application_boundary", "/version", json!(12)),
        ("wrong_seed_total", "/cursor/phase/Seeding/total", json!(2)),
        (
            "missing_seed_boundary",
            "/cursor/phase/Seeding/previous",
            Value::Null,
        ),
        (
            "incorrect_seed_predecessor",
            "/cursor/phase/Seeding/previous",
            json!(2),
        ),
        (
            "seed_position",
            "/cursor/phase/Seeding/next",
            json!(usize::MAX),
        ),
        ("false_finished", "/cursor/phase", json!("Finished")),
        (
            "candidate_snapshot",
            "/state/snapshot_candidates",
            json!(false),
        ),
        (
            "work_charge",
            "/state/record_phase_work_charged",
            json!(usize::MAX),
        ),
        (
            "association_charge",
            "/state/record_schema_associations_charged",
            json!(usize::MAX),
        ),
        (
            "orphan_context",
            "/state/transform_discoveries/0/0",
            json!(usize::MAX),
        ),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(path).ok_or("missing fixture field")? = replacement;
        let mut restored = case.try_clone()?;
        let bytes = serde_json::to_vec(&invalid)?;
        assert!(
            read_checkpoint(&mut restored, &plan, &policy, &bytes, None).is_err(),
            "invalid checkpoint accepted: {change}"
        );
    }
    Ok(())
}

#[test]
fn history_capacity_admission() -> TestResult {
    let (case, plan, policy, mut forged) = checkpoint_fixture()?;
    forged
        .pointer_mut("/state/relational_samples/histories/slots")
        .and_then(Value::as_array_mut)
        .ok_or("history slots are missing")?
        .push(json!({
            "key": {
                "source_id": "forged", "scope_json": "scope", "endpoints_json": "{}",
                "direction": "first_to_second", "framing_rule_json": "framed", "schema_json": "{}"
            },
            "signature": [],
            "history": {
                "version": 3, "max_bytes": 8 * MIB, "entry_capacity": 32_768,
                "sorted_len": 0, "marker_bytes": 0, "entries": [], "complete": true, "limits": null
            }
        }));
    let bytes = serde_json::to_vec(&forged)?;
    let memory = l2_workbench::job::MemoryBudget::new(4 * MIB);
    let mut restored = case.try_clone()?;
    assert!(read_checkpoint(&mut restored, &plan, &policy, &bytes, Some(&memory)).is_err());
    let snapshot = memory.snapshot()?;
    assert!(snapshot.rejected > 0 && snapshot.used_bytes == 0);
    Ok(())
}

fn checkpoint_fixture() -> TestResult<(Case, RecoveryPlan, RecoveryExecutionPolicy, Value)> {
    let mut case = Case::new();
    case.add_bytes_node("http_body", b"4142", Vec::new(), json!({}))?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let policy = normal_policy(&case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let mut cursor = SchedulerCursor::default();
    assert!(step(&mut executor, &mut cursor)?);
    assert!(step(&mut executor, &mut cursor)?);
    assert!(executor.coordinator.peek_next_id().is_some());
    let bytes = write_checkpoint(&executor, &cursor)?;
    let valid = serde_json::from_slice(&bytes)?;
    drop(executor);
    Ok((case, plan, policy, valid))
}
