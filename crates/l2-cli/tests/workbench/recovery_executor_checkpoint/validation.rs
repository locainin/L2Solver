use super::*;
use crate::workbench::recovery_executor::RecoveryExecutionPolicy;
use serde_json::{Value, json};

#[test]
fn checkpoint_validation() -> Result<(), Box<dyn Error>> {
    let (case, plan, policy, valid) = checkpoint_fixture()?;

    for (change, path, replacement) in [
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
        *invalid
            .pointer_mut(path)
            .ok_or("checkpoint fixture field is missing")? = replacement;
        let mut restored = case.try_clone()?;
        let bytes = serde_json::to_vec(&invalid)?;
        assert!(
            checkpoint::read(&mut restored, &plan, &policy, &bytes, 1024 * 1024, None).is_err(),
            "invalid checkpoint accepted: {change}"
        );
    }

    Ok(())
}

#[test]
fn history_capacity_admission() -> Result<(), Box<dyn Error>> {
    let (case, plan, policy, mut forged) = checkpoint_fixture()?;
    forged
        .pointer_mut("/state/relational_samples/histories/slots")
        .and_then(Value::as_array_mut)
        .ok_or("history slots are missing")?
        .push(json!({
            "key": {
                "source_id": "forged",
                "scope_json": "scope",
                "endpoints_json": "{}",
                "direction": "first_to_second",
                "framing_rule_json": "framed",
                "schema_json": "{}"
            },
            "signature": [],
            "history": {
                "version": 3,
                "max_bytes": 8 * 1024 * 1024,
                "entry_capacity": 32_768,
                "sorted_len": 0,
                "marker_bytes": 0,
                "entries": [],
                "complete": true,
                "limits": null
            }
        }));
    let bytes = serde_json::to_vec(&forged)?;
    let memory = l2_workbench::job::MemoryBudget::new(4 * 1024 * 1024);
    let mut restored = case.try_clone()?;
    assert!(
        checkpoint::read(
            &mut restored,
            &plan,
            &policy,
            &bytes,
            1024 * 1024,
            Some(&memory),
        )
        .is_err()
    );
    let snapshot = memory.snapshot()?;
    assert!(snapshot.rejected > 0);
    assert_eq!(snapshot.used_bytes, 0);
    Ok(())
}

fn checkpoint_fixture()
-> Result<(Case, RecoveryPlan, RecoveryExecutionPolicy, Value), Box<dyn Error>> {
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
    let mut bytes = Vec::new();
    checkpoint::write(&executor, &cursor, &mut bytes, 1024 * 1024)?;
    let valid = serde_json::from_slice(&bytes)?;
    drop(executor);
    Ok((case, plan, policy, valid))
}
