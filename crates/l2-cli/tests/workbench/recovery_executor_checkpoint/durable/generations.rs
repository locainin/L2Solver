use super::*;

#[test]
fn resume_memory_ledger_sharing_and_admission_policies() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let small = opts(1024, RecoveryOptions::default().cache_max_bytes, false);
    let cache = open_cache(tmp.path(), small.cache_max_bytes)?;
    let mut lease = cache.lease(&stage_key("shared_session_memory", "f", &json!({}))?)?;
    for attached in [None, Some(MemoryBudget::new(1024))] {
        let resume = RecoveryResume::new(&mut lease, &small, attached.as_ref());
        let first = attached.clone().unwrap_or_else(|| resume.session_memory());
        let second = resume.session_memory();
        let held = first.try_reserve(MemoryClass::Executor, 800)?;
        assert!(second.try_reserve(MemoryClass::Executor, 300).is_err());
        drop(held);
        assert!(second.try_reserve(MemoryClass::Executor, 300).is_ok());
    }
    drop(lease);

    let big = opts(8 * MIB, small.cache_max_bytes, false);
    let oversized = MemoryBudget::new(16 * MIB);
    let mut case = Case::new();
    let mut lease = cache.lease(&stage_key("oversized_session_memory", "f", &json!({}))?)?;
    let err = RecoveryResume::new(&mut lease, &big, Some(&oversized))
        .prepare(&mut case)
        .err()
        .ok_or("oversized accepted")?;
    assert!(matches!(
        crate::memory_error::find(&err),
        Some(MemoryError::IncompatibleWorkingSet)
    ));
    assert_eq!(case.charged_memory_bytes(), None);
    Ok(())
}

#[test]
fn budgetless_resume_charges_and_reuses_session_ledgers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let o = opts(8 * MIB, RecoveryOptions::default().cache_max_bytes, false);
    let cache = open_cache(tmp.path(), o.cache_max_bytes)?;
    let key = stage_key("budgetless_resume", "c", &json!({}))?;
    let mut native = Case::new();
    native.add_bytes_node("native", b"native evidence", Vec::new(), json!({}))?;
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, None);
    resume.prepare(&mut native)?;
    let mem = resume.session_memory();
    let charged = native.charged_memory_bytes().ok_or("Case not admitted")?;
    assert!(charged > 0 && mem.snapshot()?.used(MemoryClass::Case) == charged);
    let (plan, policy) = (RecoveryPlan::default(), normal_policy(&native)?);
    let exec = test_support::build_executor(&mut native, &plan, &policy)?;
    let avail = mem.snapshot()?.limit_bytes - mem.snapshot()?.used_bytes;
    let held = mem.try_reserve(MemoryClass::Executor, avail - 1)?;
    let err = resume
        .save(&exec, &SchedulerCursor::default())
        .err()
        .ok_or("save succeeded")?;
    assert_memory_limit_error(&err, None);
    drop((held, exec, resume));
    drop(lease);

    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, None);
    resume.prepare(&mut native)?;
    assert!(
        resume.session_memory().same_ledger(&mem) && native.charged_memory_bytes().unwrap_or(0) > 0
    );
    drop(resume);
    drop(lease);

    let attached = MemoryBudget::new(o.memory_limit);
    let ac = open_cache_with_budget(&tmp.path().join("attached"), o.cache_max_bytes, &attached)?;
    let mut fresh = Case::new();
    let mut lease = ac.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, None);
    resume.prepare(&mut fresh)?;
    assert!(resume.session_memory().same_ledger(&attached));
    Ok(())
}

#[test]
fn memory_skips_cannot_advance_a_durable_checkpoint() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let options = opts(64 * MIB, 128 * MIB, true);
    let cache = open_cache(tmp.path(), options.cache_max_bytes)?;
    let mut lease = cache.lease(&stage_key("memory_skip", "e", &json!({}))?)?;
    let mut case = Case::new();
    let (plan, policy) = (RecoveryPlan::default(), normal_policy(&case)?);
    let mut exec = test_support::build_executor(&mut case, &plan, &policy)?;
    let cursor = SchedulerCursor::default();
    let mut resume = RecoveryResume::new(&mut lease, &options, None);
    resume.prepare(exec.case)?;
    exec.memory_limited = true;
    resume.save(&exec, &cursor)?;
    resume.save_at_cancel_boundary(&exec, &cursor)?;
    resume.save_incremental(&exec, &cursor)?;
    drop(resume);
    assert!(lease.load_active(checkpoint_limits(&options))?.is_none());
    Ok(())
}

#[test]
fn failed_checkpoint_saves_preserve_the_prior_durable_generation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let o = opts(64 * MIB, 128 * MIB, true);
    let key = stage_key("checkpoint_metadata_memory", "e", &json!({}))?;
    let mem = MemoryBudget::new(16 * MIB);
    let cache = open_cache_with_budget(tmp.path(), o.cache_max_bytes, &mem)?;
    let mut case = Case::new();
    let (plan, policy) = (RecoveryPlan::default(), normal_policy(&case)?);
    let mut exec = test_support::build_executor(&mut case, &plan, &policy)?;
    let job = Job::with_memory_budget("checkpoint metadata", &mem);
    exec.job = Some(JobProgress::new(job.work_scope(key.as_str())?));
    let cursor = SchedulerCursor::default();
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, Some(&mem));
    resume.prepare(exec.case)?;
    resume.save(&exec, &cursor)?;
    drop(resume);

    let limits = checkpoint_limits(&o);
    let active = lease.load_active(limits)?.ok_or("missing checkpoint")?;
    let (meta, bytes, prior) = (
        active.metadata().clone(),
        active.executor_bytes(),
        active.generation().clone(),
    );
    drop(active);

    let snap = mem.snapshot()?;
    let rem = snap.limit_bytes.checked_sub(snap.used_bytes).ok_or("bad")?;
    assert!(rem > 1);
    let held = mem.try_reserve(MemoryClass::Executor, rem - 1)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, Some(&mem));
    resume.prepare(exec.case)?;
    assert!(
        crate::memory_error::find(&resume.save(&exec, &cursor).err().ok_or("save ok")?).is_some()
    );
    drop((resume, held));
    let active = lease.load_active(limits)?.ok_or("checkpoint lost")?;
    assert_eq!((active.metadata(), active.executor_bytes()), (&meta, bytes));
    drop(active);
    drop(lease);
    assert_gen_restores(&cache, &key, &o, &mem, &prior, &plan, &policy)?;

    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, Some(&mem));
    resume.prepare(exec.case)?;
    resume.cancel_after_next_case_snapshot();
    assert!(matches!(
        resume.save(&exec, &cursor),
        Err(RecoveryExecutionError::Job(JobError::Cancelled))
    ));
    drop(resume);
    drop(lease);
    assert_eq!(active_generation(&cache, &key, &o)?, prior);
    Ok(())
}

#[test]
fn oversized_case_checkpoint_preserves_the_prior_generation_and_cache_policy() -> TestResult {
    let blob_bytes = 16 * 1024 * 1024 + 1;
    for strict in [true, false] {
        let f = WorkerRig::open("oversized_case_checkpoint", "d", 64 * MIB, 16 * MIB, strict)?;
        let mut case = Case::new();
        case.use_working_set(&f.worker)?;
        let (plan, policy) = (RecoveryPlan::default(), normal_policy(&case)?);
        let mut exec = test_support::build_executor(&mut case, &plan, &policy)?;
        let job = Job::with_memory_budget("oversized Case", f.worker.budget());
        exec.job = Some(JobProgress::new(job.work_scope(f.key.as_str())?));
        let cursor = SchedulerCursor::default();
        let mut lease = f.cache.lease(&f.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &f.opts, Some(f.worker.budget()));
        resume.prepare(exec.case)?;
        resume.save(&exec, &cursor)?;
        drop(resume);
        drop(lease);
        let prior = active_generation(&f.cache, &f.key, &f.opts)?;

        let mut lease = f.cache.lease(&f.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &f.opts, Some(f.worker.budget()));
        resume.prepare(exec.case)?;
        assert_eq!(
            resume
                .load()?
                .ok_or("no restore")?
                .case
                .resource_usage()
                .blob_bytes,
            0
        );
        exec.case.add_bytes_node(
            "checkpoint_growth",
            &vec![0x5a; blob_bytes],
            Vec::new(),
            json!({}),
        )?;
        assert_eq!(exec.case.resource_usage().blob_bytes, blob_bytes);
        let res = resume.save_or_fallback(&exec, &cursor);
        let max = usize::try_from(f.opts.cache_max_bytes)?;
        if strict {
            let err = res.err().ok_or("strict succeeded")?;
            assert!(
                matches!(err.source().and_then(|c| c.downcast_ref::<EvidenceError>()), Some(EvidenceError::CaseTooLarge { length, maximum }) if *length == blob_bytes && *maximum == max)
            );
        } else {
            res?;
            assert!(!resume.due());
            assert!(
                job.snapshot()?
                    .cache_fallbacks
                    .records()
                    .iter()
                    .any(|r| r.stage() == CacheStage::Checkpoint
                        && r.kind() == CacheFallbackKind::CommitFailed)
            );
        }
        drop(resume);
        drop(lease);
        assert_gen_restores(
            &f.cache,
            &f.key,
            &f.opts,
            f.worker.budget(),
            &prior,
            &plan,
            &policy,
        )?;
        assert!(f.memory.snapshot()?.peak_bytes <= f.opts.memory_limit);
    }
    Ok(())
}

#[test]
fn historical_case_checkpoint_restores_across_shared_memory_sizes() -> TestResult {
    for limit in [64 * MIB, 128 * MIB, 512 * MIB] {
        let f = WorkerRig::open("historical_case_checkpoint", "b", limit, 128 * MIB, true)?;
        let mut native = Case::with_memory_budget(f.worker.budget())?;
        native.add_bytes_node(
            "native",
            &vec![0x31; 8 * 1024 * 1024],
            Vec::new(),
            json!({}),
        )?;
        let mut recovered = native.try_clone()?;
        recovered.add_bytes_node(
            "recovered",
            &vec![0x52; 31_311_328 - 8 * 1024 * 1024],
            Vec::new(),
            json!({}),
        )?;
        assert_eq!(recovered.resource_usage().blob_bytes, 31_311_328);

        let (plan, policy) = f.save_running(&mut recovered, Some(&mut native))?;
        drop(recovered);

        let native_charge = native.charged_memory_bytes().ok_or("native uncharged")?;
        let mut lease = f.cache.lease(&f.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &f.opts, Some(f.worker.budget()));
        resume.prepare(&mut native)?;
        let mut loaded = resume.load()?.ok_or("checkpoint missing")?;
        assert_eq!(loaded.case.resource_usage().blob_bytes, 31_311_328);
        assert!(native.checkpoint_prefix()?.matches(&loaded.case)?);
        assert!(f.memory.snapshot()?.used(MemoryClass::Case) > native_charge);
        read_validate(
            &mut loaded,
            &plan,
            &policy,
            resume.executor_limit(),
            f.worker.budget(),
        )?;
        assert!(f.memory.snapshot()?.peak_bytes <= f.opts.memory_limit);
    }
    Ok(())
}

#[test]
fn checkpoint_restore_refuses_when_native_and_restored_cases_exceed_the_shared_limit() -> TestResult
{
    let f = WorkerRig::open("restore_case_memory_denial", "a", 64 * MIB, 128 * MIB, true)?;
    let mut native = Case::with_memory_budget(f.worker.budget())?;
    native.add_bytes_node(
        "native",
        &vec![0x73; 34 * 1024 * 1024],
        Vec::new(),
        json!({}),
    )?;
    let (plan, policy) = f.save_running(&mut native, None)?;
    let prior = active_generation(&f.cache, &f.key, &f.opts)?;

    for strict in [true, false] {
        let mut o = f.opts.clone();
        o.strict_cache = strict;
        let mut lease = f.cache.lease(&f.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &o, Some(f.worker.budget()));
        resume.prepare(&mut native)?;
        let load_err = resume.load().err().ok_or("restore exceeded live budget")?;
        let err = resume
            .invalid(load_err, None)
            .err()
            .ok_or("memory denial optional")?;
        assert_memory_limit_error(&err, Some(f.opts.memory_limit));
        native.validate()?;
        assert_eq!(native.resource_usage().blob_bytes, 34 * 1024 * 1024);
        assert!(f.worker.budget().snapshot()?.peak_bytes <= f.opts.memory_limit);
    }
    drop(native);

    let mut empty = Case::with_memory_budget(f.worker.budget())?;
    let mut lease = f.cache.lease(&f.key)?;
    let mut resume = RecoveryResume::new(&mut lease, &f.opts, Some(f.worker.budget()));
    resume.prepare(&mut empty)?;
    let mut loaded = resume.load()?.ok_or("durable gen did not restore")?;
    assert_eq!(loaded.case.resource_usage().blob_bytes, 34 * 1024 * 1024);
    read_validate(
        &mut loaded,
        &plan,
        &policy,
        resume.executor_limit(),
        f.worker.budget(),
    )?;
    drop((loaded, resume));
    drop(lease);
    assert_eq!(active_generation(&f.cache, &f.key, &f.opts)?, prior);
    Ok(())
}
