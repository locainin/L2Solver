//! Progress across overlapping, rolled-back and retired workers

use super::helpers::{cohort_id, record_transition, register_default, sample};
use crate::support::TestResult;
use l2_workbench::job::{
    Counter, Job, RecoveryFunnelAdmission, RecoveryTransitionOutcome, RecoveryTransitionStage,
};
use proptest::prelude::*;
use serde_json::Value;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn progress_tracks_rollback_and_retirement(
        plan in prop::collection::vec((0u8..=16, any::<bool>(), any::<bool>()), 0..11)
    ) {
        check_plan(&plan).map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}

fn observe(worker: &Job, id: u8) -> TestResult {
    register_default(worker, cohort_id(id), 1, RecoveryFunnelAdmission::Unknown)?;
    worker.increment(Counter::Cohorts, 1)?;
    record_transition(
        worker,
        RecoveryTransitionStage::Schema,
        RecoveryTransitionOutcome::Hypothesis,
        sample(u64::from(id)),
    )
}

fn check_plan(plan: &[(u8, bool, bool)]) -> TestResult {
    let job = Job::new("progress across scopes");
    let mut active = Vec::new();
    let mut expected = 0;
    for (index, &(count, rollback, retire)) in plan.iter().enumerate() {
        let worker = job.work_scope(&format!("{index:064x}"))?;
        // Case-local identities intentionally repeat across scopes
        for id in 1..=count {
            observe(&worker, id)?;
        }
        expected += u64::from(count);
        if rollback {
            // Round-trip the same representation a resumed worker receives
            let saved = serde_json::to_vec(&worker.work_snapshot()?)?;
            observe(&worker, count + 1)?;
            worker.restore_work(serde_json::from_slice(&saved)?)?;
        }
        if !retire {
            active.push(worker);
        }
    }

    let progress = job.progress_snapshot()?;
    assert_eq!(progress.counters.get(&Counter::Cohorts), Some(&expected));
    let wire = serde_json::to_value(&progress.recovery_transitions)?;
    assert!(wire.get("cohorts").is_none());
    for (path, count) in [
        ("/records/0/count", expected),
        ("/funnel_omission_reasons/progress_view", expected.min(64)),
        (
            "/funnel_omission_reasons/cohort_limit",
            expected.saturating_sub(64),
        ),
    ] {
        assert_eq!(
            wire.pointer(path).and_then(Value::as_u64).unwrap_or(0),
            count,
            "{path}"
        );
    }

    // A worker's retirement must neither remove nor replay its contribution
    drop(active);
    let report = job.snapshot()?.recovery_transitions;
    assert_eq!(report.records(), progress.recovery_transitions.records());
    let full = serde_json::to_value(&report)?;
    let rows = full
        .get("cohorts")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(u64::try_from(rows)?, expected.min(64));
    assert!(
        full.pointer("/funnel_omission_reasons/progress_view")
            .is_none()
    );
    Ok(())
}
