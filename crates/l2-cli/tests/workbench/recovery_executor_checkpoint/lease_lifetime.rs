use super::test_support::{
    MIB, TestResult, discovery_plan, open_cache, read_checkpoint, stage_key, write_checkpoint,
};
use super::*;
use crate::arguments::RecoveryOptions;
use crate::workbench::recovery_executor::{
    RecoveryOmission, execution_state::SchedulerPhase, recover_case_with_job,
    resume::RecoveryResume,
};
use l2_workbench::job::MemoryBudget;
use serde_json::json;

fn omission() -> RecoveryOmission {
    RecoveryOmission::RelationalIncrementalMetadata {
        limit: 4_096,
        reason: "retained checkpoint detail ".repeat(128).into(),
    }
}

#[test]
fn restored_outcome_and_cursor_keep_memory_charge_until_dropped() -> TestResult {
    // Restored outcome retains checkpoint omission charge until dropped
    let mut case = Case::new();
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.omissions.push(omission());
    let bytes = write_checkpoint(&executor, &SchedulerCursor::default())?;
    drop(executor);
    let budget = MemoryBudget::new(16 * MIB);
    let (restored, _) = read_checkpoint(&mut case, &plan, &policy, &bytes, Some(&budget))?;
    assert!(budget.snapshot()?.used_bytes > 0);
    let outcome = finish_executor(restored)?;
    assert_eq!(outcome.omissions.len(), 1);
    assert!(budget.snapshot()?.used_bytes > 0);
    drop(outcome);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Restored cursor retains its memory charge after the executor is dropped
    case.add_bytes_node("http_body", b"4142", Vec::new(), json!({}))?;
    let policy = normal_policy(&case)?;
    let executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Seeding {
        total: 1,
        previous: None,
        next: 0,
    };
    let bytes = write_checkpoint(&executor, &cursor)?;
    drop(executor);
    let (restored, restored_cursor) =
        read_checkpoint(&mut case, &plan, &policy, &bytes, Some(&budget))?;
    drop(restored);
    assert!(budget.snapshot()?.used_bytes > 0);
    assert!(matches!(
        &restored_cursor.phase,
        SchedulerPhase::Seeding { .. }
    ));
    drop(restored_cursor);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn restored_summary_keeps_its_memory_charge_through_coverage() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let options = RecoveryOptions {
        memory_limit: 64 * MIB,
        cache_max_bytes: 128 * MIB,
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let key = stage_key("summary_checkpoint_memory", "d", &json!({}))?;
    let cache = open_cache(tmp.path(), options.cache_max_bytes)?;
    let mut original = Case::new();
    let plan = discovery_plan();
    let policy =
        super::super::policy::policy_for_profile(&original, options.profile, options.memory_limit)?;
    {
        let mut lease = cache.lease(&key)?;
        let mut resume = RecoveryResume::new(&mut lease, &options, None);
        resume.prepare(&mut original)?;
        let mut executor = test_support::build_executor(&mut original, &plan, &policy)?;
        executor.omissions.push(omission());
        let mut cursor = SchedulerCursor::default();
        cursor.phase = SchedulerPhase::Finished;
        resume.save(&executor, &cursor)?;
    }

    let budget = MemoryBudget::new(64 * MIB);
    let mut native = Case::new();
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &options, Some(&budget));
    let summary = recover_case_with_job(
        &mut native,
        options.profile,
        options.memory_limit,
        None,
        Some(&budget),
        Some(&mut resume),
        &std::env::temp_dir(),
    )?;
    assert_eq!(summary.omissions().len(), 1);
    let while_live = budget.snapshot()?.used_bytes;
    drop(summary);
    assert!(while_live > budget.snapshot()?.used_bytes);
    Ok(())
}

#[test]
fn invalid_checkpoint_and_cursor_release_admission_and_preserve_case() -> TestResult {
    for corrupt_version in [true, false] {
        let mut case = Case::new();
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
        executor.omissions.push(omission());
        let mut cursor = SchedulerCursor::default();
        if !corrupt_version {
            cursor.phase = SchedulerPhase::Seeding {
                total: 0,
                previous: None,
                next: 1,
            };
        }
        let mut bytes = write_checkpoint(&executor, &cursor)?;
        drop(executor);
        let original = case.to_json()?;
        if corrupt_version {
            let mut invalid: serde_json::Value = serde_json::from_slice(&bytes)?;
            *invalid.get_mut("version").ok_or("missing version")? = json!(99);
            bytes = serde_json::to_vec(&invalid)?;
        }
        let budget = MemoryBudget::new(16 * MIB);
        assert!(read_checkpoint(&mut case, &plan, &policy, &bytes, Some(&budget)).is_err());
        assert_eq!(case.to_json()?, original);
        assert_eq!(budget.snapshot()?.used_bytes, 0);
    }
    Ok(())
}
