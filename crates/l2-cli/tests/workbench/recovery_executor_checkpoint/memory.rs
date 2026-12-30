use super::test_support::{
    MIB, TestResult, assert_memory_limit_error, open_cache_with_budget, read_checkpoint, stage_key,
    write_checkpoint,
};
use super::*;
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{JobProgress, resume::RecoveryResume},
};
use l2_workbench::job::{Counter, Job, MemoryBudget, MemoryClass};
use serde_json::json;

#[test]
fn restored_case_index_admits_derived_entries_and_releases_the_charge() -> TestResult {
    let mut case = Case::new();
    for input in 1..=64 {
        case.add_bytes_node(
            "decoding_output",
            b"shared decoded bytes",
            Vec::new(),
            json!({"shared_transform_receipt": 1, "source_input_node": input}),
        )?;
    }
    let cursor = CaseIndex::new(&case)?.checkpoint_cursor();
    let denied = MemoryBudget::new(0);
    let error = CaseIndex::restore_from_checkpoint(&case, cursor, Some(&denied), false)
        .err()
        .ok_or("the Case index ignored its memory budget")?;
    assert_memory_limit_error(&error, None);
    assert_eq!(denied.snapshot()?.used_bytes, 0);

    let budget = MemoryBudget::new(MIB);
    let restored = CaseIndex::restore_from_checkpoint(&case, cursor, Some(&budget), false)?;
    let blob = case
        .node(1)
        .and_then(|n| n.blob.as_deref())
        .ok_or("output blob")?;
    for input in 1..=64 {
        let key = super::super::contextual_view_key(blob, 1, input)?;
        assert_eq!(restored.contextual_decoding_views.get(&key)?, Some(input));
    }
    assert!(budget.snapshot()?.used(MemoryClass::Executor) > 0);
    drop(restored);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn loaded_work_metadata_stays_admitted_while_the_resume_session_is_live() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let options = RecoveryOptions {
        memory_limit: 64 * MIB,
        cache_max_bytes: 128 * MIB,
        ..RecoveryOptions::default()
    };
    let memory = MemoryBudget::new(options.memory_limit);
    let cache = open_cache_with_budget(tmp.path(), options.cache_max_bytes, &memory)?;
    let key = stage_key("loaded_work_memory", "d", &json!({}))?;
    let job = Job::with_memory_budget("loaded work memory", &memory);
    let scope = job.work_scope(key.as_str())?;
    scope.increment(Counter::CandidatesExamined, 7)?;
    let mut case = Case::with_memory_budget(&memory)?;
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &options, Some(&memory));
    resume.prepare(&mut case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.job = Some(JobProgress::new(scope));
    executor.memory = Some(memory.clone());
    resume.save(&executor, &SchedulerCursor::default())?;
    drop(executor);
    let loaded = resume
        .load(&std::env::temp_dir())?
        .ok_or("checkpoint missing")?;
    assert_eq!(
        loaded
            .work
            .as_ref()
            .ok_or("work metadata missing")?
            .counter(Counter::CandidatesExamined),
        7
    );
    assert!(memory.snapshot()?.used(MemoryClass::Executor) > loaded.state_memory.bytes());
    drop(loaded);
    assert!(memory.snapshot()?.used(MemoryClass::Executor) > 0);
    drop(resume);
    assert_eq!(memory.snapshot()?.used(MemoryClass::Executor), 0);
    Ok(())
}

#[test]
fn checkpoint_read_and_write_enforce_memory_budget_accounting() -> TestResult {
    let mut case = Case::new();
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let bytes = write_checkpoint(&executor, &SchedulerCursor::default())?;
    drop(executor);

    // Reader retains metadata charge until dropped and refuses zero budgets cleanly
    let budget = MemoryBudget::new(4 * MIB);
    let (restored, _) = read_checkpoint(&mut case, &plan, &policy, &bytes, Some(&budget))?;
    assert!(budget.snapshot()?.used_bytes > 0);
    drop(restored);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let original = case.to_json()?;
    let zero = MemoryBudget::new(0);
    let err = read_checkpoint(&mut case, &plan, &policy, &bytes, Some(&zero))
        .err()
        .ok_or("checkpoint reader ignored zero memory budget")?;
    assert_memory_limit_error(&err, None);
    assert_eq!(case.to_json()?, original);
    assert_eq!(zero.snapshot()?.used_bytes, 0);

    // Writer charges its retained buffer and releases it, or rejects zero budget untouched
    let write_budget = MemoryBudget::new(MIB);
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.memory = Some(write_budget.clone());
    let output = write_checkpoint(&executor, &SchedulerCursor::default())?;
    let usage = write_budget.snapshot()?;
    assert!(usage.peak_bytes > 0 && usage.used_bytes == 0 && !output.is_empty());

    executor.memory = Some(zero.clone());
    let mut untouched = b"original".to_vec();
    let err = checkpoint::write(
        &executor,
        &SchedulerCursor::default(),
        &mut untouched,
        1024 * 1024,
    )
    .err()
    .ok_or("checkpoint writer ignored zero memory budget")?;
    assert_memory_limit_error(&err, None);
    assert_eq!(untouched, b"original");
    assert_eq!(zero.snapshot()?.used_bytes, 0);
    Ok(())
}
