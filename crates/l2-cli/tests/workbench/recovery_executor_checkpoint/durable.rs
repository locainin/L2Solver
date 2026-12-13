use super::test_support::{
    MIB, TestResult, active_generation, assert_memory_limit_error, assert_same_outcome_summary,
    checkpoint_limits, discovery_plan, execute_profile, open_cache, open_cache_with_budget,
    read_checkpoint, save_witness_checkpoint, stage_key, write_checkpoint,
};
use super::*;
use crate::arguments::RecoveryOptions;
use crate::workbench::recovery_executor::{
    JobProgress, RecoveryExecutionError, RecoveryExecutionPolicy, execution_state::SchedulerPhase,
    recover_case_with_job, resume::RecoveryResume,
};
use l2_workbench::{
    derivation::{Operation, Recipe},
    evidence::EvidenceError,
    job::{
        CacheFallbackKind, CacheStage, Counter, Job, JobError, MemoryBudget, MemoryClass,
        MemoryError, MemoryWorkingSet,
        cache::{
            Cache, CacheError, ExecutionCheckpointLimits, ExecutionGeneration, Lease, StageKey,
        },
    },
};
use serde_json::json;

fn opts(mem: u64, disk: u64, strict: bool) -> RecoveryOptions {
    RecoveryOptions {
        memory_limit: mem,
        cache_max_bytes: disk,
        strict_cache: strict,
        ..RecoveryOptions::default()
    }
}

struct WorkerRig {
    _tmp: tempfile::TempDir,
    opts: RecoveryOptions,
    memory: MemoryBudget,
    worker: MemoryWorkingSet,
    cache: Cache,
    key: StageKey,
}

impl WorkerRig {
    fn open(name: &str, ch: &str, mem: u64, disk: u64, strict: bool) -> TestResult<Self> {
        let tmp = tempfile::tempdir()?;
        let memory = MemoryBudget::new(mem);
        let worker = memory.try_working_set(mem / 2)?;
        let cache = open_cache_with_budget(tmp.path(), disk, &memory)?
            .with_memory_scope(worker.budget())?;
        Ok(Self {
            _tmp: tmp,
            opts: opts(mem, disk, strict),
            memory,
            worker,
            cache,
            key: stage_key(name, ch, &json!({}))?,
        })
    }

    fn save_running(
        &self,
        case: &mut Case,
        native: Option<&mut Case>,
    ) -> TestResult<(RecoveryPlan, RecoveryExecutionPolicy)> {
        let plan = RecoveryPlan::default();
        let policy = normal_policy(native.as_deref().unwrap_or(case))?;
        let mut exec = test_support::build_executor(case, &plan, &policy)?;
        exec.memory = Some(self.worker.budget().clone());
        let mut lease = self.cache.lease(&self.key)?;
        let mut resume = RecoveryResume::new(&mut lease, &self.opts, Some(self.worker.budget()));
        resume.prepare(native.unwrap_or(exec.case))?;
        let mut cursor = SchedulerCursor::default();
        cursor.phase = SchedulerPhase::Running;
        resume.save(&exec, &cursor)?;
        Ok((plan, policy))
    }
}

fn read_validate(
    loaded: &mut super::super::resume::Loaded,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    limit: usize,
    mem: &MemoryBudget,
) -> TestResult {
    let (exec, cursor) = checkpoint::read(
        &mut loaded.case,
        plan,
        policy,
        &loaded.state,
        limit,
        Some(mem),
    )?;
    cursor.validate(&exec)?;
    Ok(())
}

fn assert_gen_restores(
    cache: &Cache,
    key: &StageKey,
    o: &RecoveryOptions,
    mem: &MemoryBudget,
    prior: &ExecutionGeneration,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
) -> TestResult {
    assert_eq!(&active_generation(cache, key, o)?, prior);
    let mut orig = Case::new();
    let mut lease = cache.lease(key)?;
    let mut r = RecoveryResume::new(&mut lease, o, Some(mem));
    r.prepare(&mut orig)?;
    let mut loaded = r.load()?.ok_or("prior checkpoint did not restore")?;
    read_validate(
        &mut loaded,
        plan,
        policy,
        usize::try_from(o.memory_limit / 8)?,
        mem,
    )?;
    assert_eq!(loaded.case, orig);
    Ok(())
}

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

#[test]
fn invalid_state_policy() -> TestResult {
    for legacy in [None, Some(1), Some(2)] {
        for strict_cache in [false, true] {
            let o = RecoveryOptions {
                profile: RecoveryProfile::Fast,
                strict_cache,
                ..RecoveryOptions::default()
            };
            let (tmp, key) = (
                tempfile::tempdir()?,
                stage_key("invalid_executor_state", "b", &json!({}))?,
            );
            let cache = open_cache(tmp.path(), o.cache_max_bytes)?;
            let mut native = Case::new();
            native.add_bytes_node("http_body", b"4142", Vec::new(), json!({}))?;
            let mut expected = native.try_clone()?;
            recover_case_with_job(&mut expected, o.profile, o.memory_limit, None, None, None)?;
            let original = native.to_json()?;
            let mut poisoned = native.try_clone()?;
            poisoned.add_bytes_node(
                "invalid_checkpoint_extension",
                b"not recovered",
                Vec::new(),
                json!({}),
            )?;
            let saved = saved_executor_state(&native, &mut poisoned, &o, legacy)?;
            let job = Job::new("invalid checkpoint fallback");
            let scoped = job.work_scope(key.as_str())?;
            let mut lease = cache.lease(&key)?;
            save_invalid_gen(&mut lease, &poisoned, &o, &job, &scoped, &saved)?;
            let mut resume = RecoveryResume::new(&mut lease, &o, None);
            let res = recover_case_with_job(
                &mut native,
                o.profile,
                o.memory_limit,
                Some(&scoped),
                None,
                Some(&mut resume),
            );
            if strict_cache {
                assert!(
                    res.is_err()
                        && native.to_json()? == original
                        && job.snapshot()?.cache_fallbacks.records().is_empty()
                );
            } else {
                res?;
                assert_eq!(native.to_json()?, expected.to_json()?);
                assert!(
                    job.snapshot()?
                        .cache_fallbacks
                        .records()
                        .iter()
                        .any(|r| r.stage() == CacheStage::Checkpoint
                            && r.kind() == CacheFallbackKind::InvalidEntry)
                );
            }
        }
    }
    Ok(())
}

fn save_invalid_gen(
    lease: &mut Lease,
    poisoned: &Case,
    o: &RecoveryOptions,
    job: &Job,
    scoped: &Job,
    saved: &[u8],
) -> TestResult {
    let limits = ExecutionCheckpointLimits {
        max_encoded_bytes: MIB,
        max_executor_bytes: MIB,
        max_metadata_bytes: MIB,
    };
    lease.save_active(&job.checkpoint_snapshot()?, limits, |w| {
        let (g, b, s) = w.streams();
        let usage = crate::case_snapshot::with_cancellation(None, |c| {
            crate::case_snapshot::write_streams(
                g,
                b,
                poisoned,
                CaseSnapshotLimits::new(o.cache_max_bytes, o.memory_limit),
                None,
                c,
            )
        })
        .map_err(|_| CacheError::CorruptCheckpoint)?;
        s.write_all(saved)?;
        let work = scoped
            .work_snapshot()
            .map_err(|_| CacheError::CorruptCheckpoint)?;
        Ok(json!({"version":1,"usage":usage,"work":work}))
    })?;
    Ok(())
}

fn saved_executor_state(
    native: &Case,
    poisoned: &mut Case,
    o: &RecoveryOptions,
    legacy: Option<u32>,
) -> TestResult<Vec<u8>> {
    let Some(ver) = legacy else {
        return Ok(b"{}".to_vec());
    };
    let plan = discovery_plan();
    let policy = super::super::policy_for_profile(native, o.profile, o.memory_limit)?;
    let mut exec = test_support::build_executor(poisoned, &plan, &policy)?;
    exec.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let bytes = write_checkpoint(&exec, &SchedulerCursor::default())?;
    drop(exec);
    let mut rt = poisoned.try_clone()?;
    drop(read_checkpoint(&mut rt, &plan, &policy, &bytes, None)?);
    let mut saved: serde_json::Value = serde_json::from_slice(&bytes)?;
    *saved.get_mut("version").ok_or("missing version")? = json!(ver);
    Ok(serde_json::to_vec(&saved)?)
}

#[test]
fn relational_fixture_refuses_when_the_real_budget_is_64_mib() -> TestResult {
    let mut fixture = build_session_relative_fixture()?;
    let mem = MemoryBudget::new(64 * MIB);
    fixture.case.admit_memory_budget(&mem)?;
    let prefix = fixture.case.checkpoint_prefix()?;
    let job = Job::with_memory_budget("bounded relational", &mem);
    let err = recover_case_with_job(
        &mut fixture.case,
        RecoveryProfile::Normal,
        64 * MIB,
        Some(&job),
        Some(&mem),
        None,
    )
    .err()
    .ok_or("fixture fit 64 MiB")?;
    assert_memory_limit_error(&err, Some(64 * MIB));
    assert!(prefix.matches(&fixture.case)? && mem.snapshot()?.peak_bytes <= 64 * MIB);
    fixture.case.validate()?;
    Ok(())
}

#[test]
fn bounded_relational_recovery_resumes_without_repeating_committed_candidates() -> TestResult {
    let fixture = build_session_relative_fixture()?;
    let initial = fixture.case.try_clone()?;
    let (o, tmp) = (opts(256 * MIB, 128 * MIB, true), tempfile::tempdir()?);
    let key = stage_key("executor_resume_test", "a", &json!({"profile":"normal"}))?;
    let cache = open_cache(tmp.path(), o.cache_max_bytes)?;
    let plan = RecoveryPlan {
        recipes: vec![Recipe {
            steps: vec![Operation::Reverse {}],
            constraints: Vec::new(),
        }],
        ..RecoveryPlan::default()
    };

    let mut uninterrupted = initial.try_clone()?;
    let exp_mem = MemoryBudget::new(o.memory_limit);
    uninterrupted.admit_memory_budget(&exp_mem)?;
    let exp_job = Job::with_memory_budget("uninterrupted", &exp_mem);
    let expected = execute_profile(
        &mut uninterrupted,
        &plan,
        o.profile,
        o.memory_limit,
        Some(&exp_job),
        Some(&exp_mem),
        None,
    )?;
    assert!(
        uninterrupted
            .nodes()
            .iter()
            .any(|n| n.kind == "decoding_output")
    );

    let committed = save_witness_checkpoint(fixture.case, &plan, &o, &key, &cache, None, |c| {
        c.nodes().iter().any(|n| n.kind == "decoding_output")
    })?;

    let mut resumed = initial;
    let res_mem = MemoryBudget::new(o.memory_limit);
    resumed.admit_memory_budget(&res_mem)?;
    let res_scope = Job::with_memory_budget("second", &res_mem).work_scope(key.as_str())?;
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, Some(&res_mem));
    let actual = execute_profile(
        &mut resumed,
        &plan,
        o.profile,
        o.memory_limit,
        Some(&res_scope),
        Some(&res_mem),
        Some(&mut resume),
    )?;

    assert_eq!(resumed.to_json()?, uninterrupted.to_json()?);
    assert_same_outcome_summary(&actual, &expected);
    let work = res_scope.work_snapshot()?;
    assert_eq!(
        Some(work.counter(Counter::CandidatesExamined)),
        exp_job
            .snapshot()?
            .counters
            .get(&Counter::CandidatesExamined)
            .copied()
    );
    assert!(
        work.counter(Counter::CacheHits) == 1
            && work.counter(Counter::CandidatesExamined) > committed
    );
    Ok(())
}
