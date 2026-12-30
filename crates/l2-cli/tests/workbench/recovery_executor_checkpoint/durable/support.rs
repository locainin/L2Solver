use super::*;

pub(super) fn opts(mem: u64, disk: u64, strict: bool) -> RecoveryOptions {
    RecoveryOptions {
        memory_limit: mem,
        cache_max_bytes: disk,
        strict_cache: strict,
        ..RecoveryOptions::default()
    }
}

pub(super) struct WorkerRig {
    pub(super) _tmp: tempfile::TempDir,
    pub(super) opts: RecoveryOptions,
    pub(super) memory: MemoryBudget,
    pub(super) worker: MemoryWorkingSet,
    pub(super) cache: Cache,
    pub(super) key: StageKey,
}

impl WorkerRig {
    pub(super) fn open(
        name: &str,
        ch: &str,
        mem: u64,
        disk: u64,
        strict: bool,
    ) -> TestResult<Self> {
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

    pub(super) fn save_running(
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

pub(super) fn read_validate(
    loaded: &mut super::super::super::resume::Loaded,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    limit: usize,
    mem: &MemoryBudget,
) -> TestResult {
    let (exec, mut cursor) = checkpoint::read(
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

pub(super) fn assert_gen_restores(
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
    let mut loaded = r
        .load(&std::env::temp_dir())?
        .ok_or("prior checkpoint did not restore")?;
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

pub(super) fn save_invalid_gen(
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

pub(super) fn saved_executor_state(
    native: &Case,
    poisoned: &mut Case,
    o: &RecoveryOptions,
    legacy: Option<u32>,
) -> TestResult<Vec<u8>> {
    let Some(ver) = legacy else {
        return Ok(b"{}".to_vec());
    };
    let plan = discovery_plan();
    let policy = super::super::super::policy_for_profile(native, o.profile, o.memory_limit)?;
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
