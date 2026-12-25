use crate::support::TestResult;
use l2_workbench::job::{
    Job, MemoryBudget, MemoryClass, RecoveryFunnelAdmission, RecoveryFunnelIdentity,
    RecoveryFunnelInput, RecoveryFunnelRegistration,
};

fn register_cohort(job: &Job, node_id: u64, session_node_id: u64) -> TestResult {
    let inputs = [RecoveryFunnelInput {
        node_id,
        session_node_id,
    }];
    job.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: RecoveryFunnelIdentity {
            source_sha256: [3; 32],
            cohort_sha256: [4; 32],
        },
        inputs: &inputs,
        total_inputs: inputs.len(),
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    Ok(())
}

fn check_snapshot_retention<T: Clone + serde::Serialize>(
    budget: &MemoryBudget,
    snapshot: T,
    cohort_ptr: &str,
) -> TestResult {
    let copy = snapshot.clone();
    assert!(
        budget.snapshot()?.used_bytes > 0,
        "retained snapshot must keep funnel allocations charged"
    );
    drop(snapshot);
    assert!(
        budget.snapshot()?.used_bytes > 0,
        "retained snapshot copy must keep funnel allocations charged"
    );
    assert!(
        serde_json::to_value(&copy)?.pointer(cohort_ptr).is_some(),
        "retained copy missing cohort at {cohort_ptr}"
    );
    drop(copy);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn retained_job_and_work_snapshots_keep_funnel_memory_charged_after_job_drop() -> TestResult {
    let budget = MemoryBudget::new(64 * 1024 * 1024);
    let job = Job::with_memory_budget("snapshot lifetime", &budget);
    register_cohort(&job, 21, 31)?;
    let snapshot = job.snapshot()?;
    drop(job);
    check_snapshot_retention(&budget, snapshot, "/recovery_transitions/cohorts")?;

    let budget = MemoryBudget::new(64 * 1024 * 1024);
    let job = Job::with_memory_budget("work snapshot lifetime", &budget);
    let worker = job.work_scope(&"1".repeat(64))?;
    register_cohort(&worker, 21, 31)?;
    let snapshot = worker.work_snapshot()?;
    drop((worker, job));
    check_snapshot_retention(&budget, snapshot, "/counts/recovery_transitions/cohorts")
}

#[test]
fn snapshot_and_clone_under_memory_pressure_preserve_or_report_omissions() -> TestResult {
    let budget = MemoryBudget::new(64 * 1024 * 1024);
    let job = Job::with_memory_budget("snapshot pressure", &budget);
    register_cohort(&job, 21, 31)?;
    let before = budget.snapshot()?;
    let blocker = budget.try_reserve(
        MemoryClass::Executor,
        before.limit_bytes - before.used_bytes,
    )?;
    let snapshot = job.snapshot()?;
    drop((job, blocker));

    let wire = serde_json::to_value(&snapshot.recovery_transitions)?;
    if wire.get("cohorts").is_some() {
        assert!(budget.snapshot()?.used_bytes > 0);
    } else {
        assert!(
            wire.pointer("/funnel_omission_reasons/memory_admission")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|count| count > 0),
            "denied diagnostic memory must report omission"
        );
    }
    drop(snapshot);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Cloning an existing snapshot under memory pressure keeps already admitted diagnostics
    let job = Job::with_memory_budget("snapshot clone under pressure", &budget);
    register_cohort(&job, 21, 31)?;
    let original = job.snapshot()?;
    let before = budget.snapshot()?;
    let blocker = budget.try_reserve(
        MemoryClass::Executor,
        before.limit_bytes - before.used_bytes,
    )?;
    let copied = original.clone();
    assert_eq!(copied.recovery_transitions, original.recovery_transitions);
    drop((original, job, blocker));
    assert!(budget.snapshot()?.used_bytes > 0);
    drop(copied);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn earlier_snapshot_is_unchanged_when_a_cohort_receives_another_session() -> TestResult {
    let budget = MemoryBudget::new(64 * 1024 * 1024);
    let job = Job::with_memory_budget("immutable snapshot", &budget);
    register_cohort(&job, 21, 31)?;
    let first = job.snapshot()?;
    register_cohort(&job, 22, 32)?;
    let later = job.snapshot()?;
    assert_eq!(
        serde_json::to_value(&first.recovery_transitions)?.pointer("/cohorts/0/sessions"),
        Some(&serde_json::json!([31]))
    );
    assert_eq!(
        serde_json::to_value(&later.recovery_transitions)?.pointer("/cohorts/0/sessions"),
        Some(&serde_json::json!([31, 32]))
    );
    Ok(())
}
