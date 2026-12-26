use super::test_support::{
    MIB, TestResult, active_generation, assert_same_outcome_summary, checkpoint_limits,
    discovery_plan, execute_profile, open_cache_with_budget, run_pair, stage_key,
};
use super::*;
use crate::arguments::RecoveryOptions;
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryExecutionOutcome, recover_case_with_job,
    resume::{RecoveryResume, TestCheckpointPart},
};
use l2_workbench::job::{
    CacheFallbackKind, Counter, Job, JobError, MemoryBudget, MemoryError, MemoryWorkingSet,
    cache::{Cache, ExecutionGeneration, StageKey},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CHILD_ROOT: &str = "L2_TEST_RELATIONAL_RESUME_CRASH_ROOT";
const CHILD_INTERRUPT: &str = "L2_TEST_RELATIONAL_RESUME_INTERRUPT";
const CHILD_TEST: &str = "workbench::recovery_executor::checkpoint_tests::relational_interrupt::relational_checkpoint_crash_child";
const AGGREGATE_MEMORY: u64 = 512 * MIB;
const WORKER_MEMORY: u64 = 128 * MIB;
const WORK_POLICY_MEMORY: u64 = 64 * MIB;

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interruption {
    Kill,
    Interrupt,
}

fn options() -> RecoveryOptions {
    RecoveryOptions {
        memory_limit: AGGREGATE_MEMORY,
        cache_max_bytes: 128 * MIB,
        strict_cache: true,
        ..RecoveryOptions::default()
    }
}

fn relational_stage_key() -> TestResult<StageKey> {
    stage_key("relational_cursor_crash", "c", &json!({"profile":"normal"}))
}

fn recover_bounded(
    case: &mut Case,
    profile: RecoveryProfile,
    job: Option<&Job>,
    mem: Option<&MemoryBudget>,
    resume: Option<&mut RecoveryResume<'_>>,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    execute_profile(
        case,
        &discovery_plan(),
        profile,
        WORK_POLICY_MEMORY,
        job,
        mem,
        resume,
    )
}

fn admit_case(case: &mut Case, memory: &MemoryBudget) -> TestResult<MemoryWorkingSet> {
    let worker = memory.try_working_set(WORKER_MEMORY)?;
    case.use_working_set(&worker)?;
    Ok(worker)
}

fn build_fixture_case() -> TestResult<(Case, Vec<u8>)> {
    let mut f = build_session_relative_fixture()?;
    f.case.add_bytes_node(
        "previous_recovery_output",
        b"preserved output",
        Vec::new(),
        json!({}),
    )?;
    Ok((f.case, f.plaintext))
}

fn work_json(scope: &Job) -> TestResult<Value> {
    without_cache_hits(serde_json::to_value(scope.work_snapshot()?)?)
}

struct Attempt {
    result: Result<RecoveryExecutionOutcome, RecoveryExecutionError>,
    job: Job,
    scope: Job,
    restored: Option<u64>,
    forced_gen: Option<ExecutionGeneration>,
}

fn cancel_after_load(resume: &mut RecoveryResume<'_>) {
    resume.cancel_after_loading_relational_checkpoint();
}

fn fail_alloc_during_load(resume: &mut RecoveryResume<'_>) {
    resume.fail_allocation_during_relational_load();
}

fn run_resumed(
    cache: &Cache,
    key: &StageKey,
    opts: &RecoveryOptions,
    mem: &MemoryBudget,
    case: &mut Case,
    label: &str,
    cfg: impl FnOnce(&mut RecoveryResume<'_>),
) -> TestResult<Attempt> {
    let worker = admit_case(case, mem)?;
    let scoped = cache.with_memory_scope(worker.budget())?;
    let job = Job::with_memory_budget(label, worker.budget());
    let scope = job.work_scope(key.as_str())?;
    let mut lease = scoped.lease(key)?;
    let mut resume = RecoveryResume::new(&mut lease, opts, Some(worker.budget()));
    cfg(&mut resume);
    let result = recover_bounded(
        case,
        opts.profile,
        Some(&scope),
        Some(worker.budget()),
        Some(&mut resume),
    );
    let (restored, forced_gen) = (
        resume.restored_relational_candidates(),
        resume.forced_boundary_generation(),
    );
    Ok(Attempt {
        result,
        job,
        scope,
        restored,
        forced_gen,
    })
}

struct ReferenceRun {
    initial: Case,
    uninterrupted: Case,
    expected: RecoveryExecutionOutcome,
    work: Value,
    options: RecoveryOptions,
    key: StageKey,
}

impl ReferenceRun {
    fn build(label: &str) -> TestResult<Self> {
        let (options, key, (initial, plaintext)) =
            (options(), relational_stage_key()?, build_fixture_case()?);
        let mut uninterrupted = initial.try_clone()?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let worker = admit_case(&mut uninterrupted, &mem)?;
        let scope = Job::with_memory_budget(label, worker.budget()).work_scope(key.as_str())?;
        let expected = recover_bounded(
            &mut uninterrupted,
            options.profile,
            Some(&scope),
            Some(worker.budget()),
            None,
        )?;
        assert!(uninterrupted.blobs().iter().any(|b| b.bytes == plaintext));
        let work = work_json(&scope)?;
        Ok(Self {
            initial,
            uninterrupted,
            expected,
            work,
            options,
            key,
        })
    }

    fn assert_fallback_ok(
        &self,
        case: &Case,
        attempt: &Attempt,
        kind: CacheFallbackKind,
    ) -> TestResult {
        assert_eq!(case.to_json()?, self.uninterrupted.to_json()?);
        assert_eq!(work_json(&attempt.scope)?, self.work);
        assert!(
            attempt
                .job
                .snapshot()?
                .cache_fallbacks
                .records()
                .iter()
                .any(|r| r.kind() == kind)
        );
        Ok(())
    }

    fn exercise_overflow(&self, part: TestCheckpointPart, strict: bool) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut actual_case = self.initial.try_clone()?;
        let prefix = actual_case.checkpoint_prefix()?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let cache = open_cache_with_budget(tmp.path(), self.options.cache_max_bytes, &mem)?;
        let mut opts = self.options.clone();
        opts.strict_cache = strict;
        let attempt = run_resumed(
            &cache,
            &self.key,
            &opts,
            &mem,
            &mut actual_case,
            "overflow",
            |r| {
                r.force_inner_checkpoint_limit(part, 1);
            },
        )?;
        let prior = attempt.forced_gen.clone().ok_or("missing prior gen")?;
        if strict {
            let err = attempt.result.err().ok_or("strict overflow succeeded")?;
            if part == TestCheckpointPart::Cursor {
                assert!(caused_by_cursor_size_limit(&err));
            } else {
                assert_eq!(
                    super::checkpoint::unavailable_reason(&err),
                    Some(super::checkpoint::CheckpointUnavailable::SizeLimit)
                );
            }
            assert!(prefix.matches(&actual_case)?);
            actual_case.validate()?;
        } else {
            let actual = attempt.result.as_ref().map_err(|e| format!("{e}"))?;
            assert_same_outcome_summary(actual, &self.expected);
            self.assert_fallback_ok(&actual_case, &attempt, CacheFallbackKind::CommitFailed)?;
        }
        assert_eq!(active_generation(&cache, &self.key, &opts)?, prior);
        Ok(())
    }
}

#[test]
#[ignore = "run by the interruption tests"]
fn relational_checkpoint_crash_child() -> TestResult {
    let root = std::env::var_os(CHILD_ROOT).ok_or("missing relational checkpoint child root")?;
    let (root, opts, key) = (Path::new(&root), options(), relational_stage_key()?);
    let (mut case, _) = build_fixture_case()?;
    let mem = MemoryBudget::new(AGGREGATE_MEMORY);
    let worker = admit_case(&mut case, &mem)?;
    let cache = open_cache_with_budget(root, opts.cache_max_bytes, &mem)?
        .with_memory_scope(worker.budget())?;
    let job = Job::with_memory_budget("relational checkpoint child", worker.budget());
    let handler = l2_cli::job_ui::CancellationHandler::install()?;
    let _active = handler.activate(job.clone())?;
    let scope = job.work_scope(key.as_str())?;
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &opts, Some(worker.budget()));
    resume.pause_after_populated_relational_checkpoint(root.join("ready"));
    let result = recover_bounded(
        &mut case,
        opts.profile,
        Some(&scope),
        Some(worker.budget()),
        Some(&mut resume),
    );
    if std::env::var_os(CHILD_INTERRUPT).is_some() && job.is_cancelled() {
        return match result {
            Err(RecoveryExecutionError::Job(JobError::Cancelled)) => Ok(()),
            other => Err(format!("expected cooperative cancellation, got {other:?}").into()),
        };
    }
    Err("recovery finished before the parent killed the committed search".into())
}

#[test]
fn relational_child_guard() -> TestResult {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["--exact", CHILD_TEST])
        .env_remove(CHILD_ROOT)
        .env_remove(CHILD_INTERRUPT);
    let normal = cmd.output()?;
    assert!(
        normal.status.success() && String::from_utf8_lossy(&normal.stdout).contains("1 ignored")
    );
    let explicit = cmd.arg("--ignored").output()?;
    assert!(
        !explicit.status.success()
            && String::from_utf8_lossy(&explicit.stdout)
                .contains("missing relational checkpoint child root")
    );
    Ok(())
}

#[test]
fn interrupted_populated_relational_search_resumes_committed_candidates() -> TestResult {
    let reference = ReferenceRun::build("uninterrupted relational recovery")?;
    let interruptions = [Interruption::Kill, Interruption::Interrupt];
    run_pair(interruptions, |interruption| {
        let tmp = tempfile::tempdir()?;
        let committed = run_interrupted_child(tmp.path(), interruption)?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let cache = open_cache_with_budget(tmp.path(), reference.options.cache_max_bytes, &mem)?;
        if interruption == Interruption::Kill {
            corrupt_inner_cursor(&cache, &reference, &mem)?;
        }
        let mut cancelled = reference.initial.try_clone()?;
        let ca = run_resumed(
            &cache,
            &reference.key,
            &reference.options,
            &mem,
            &mut cancelled,
            "cancel",
            cancel_after_load,
        )?;
        assert!(matches!(
            ca.result,
            Err(RecoveryExecutionError::Job(JobError::Cancelled))
        ));
        assert_eq!(
            (ca.restored, cancelled.to_json()?),
            (Some(committed), reference.initial.to_json()?)
        );

        let mut resumed = reference.initial.try_clone()?;
        let attempt = run_resumed(
            &cache,
            &reference.key,
            &reference.options,
            &mem,
            &mut resumed,
            "resumed",
            |_| {},
        )?;
        let actual = attempt.result?;
        assert_eq!(
            (attempt.restored, resumed.to_json()?),
            (Some(committed), reference.uninterrupted.to_json()?)
        );
        assert_same_outcome_summary(&actual, &reference.expected);
        assert_eq!(
            attempt.scope.work_snapshot()?.counter(Counter::CacheHits),
            1
        );
        assert_eq!(work_json(&attempt.scope)?, reference.work);
        let snap = mem.snapshot()?;
        assert!(snap.peak_bytes > 0 && snap.peak_bytes <= AGGREGATE_MEMORY);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn oversized_inner_checkpoint_preserves_prior_generation_and_respects_cache_mode() -> TestResult {
    let reference = ReferenceRun::build("uninterrupted overflow reference")?;
    let parts = [TestCheckpointPart::Gate, TestCheckpointPart::Cursor];
    run_pair(parts, |part| {
        for strict in [true, false] {
            reference.exercise_overflow(part, strict)?;
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn relational_fixture_respects_its_configured_shared_memory_limit() -> TestResult {
    let mut opts = options();
    opts.memory_limit = WORK_POLICY_MEMORY;
    let (mut case, plaintext) = build_fixture_case()?;
    let native = case.checkpoint_prefix()?;
    let mem = MemoryBudget::new(opts.memory_limit);
    let worker = mem.try_working_set(opts.memory_limit / 2)?;
    case.use_working_set(&worker)?;
    let job = Job::with_memory_budget("bounded relational", worker.budget());
    let res = recover_case_with_job(
        &mut case,
        opts.profile,
        opts.memory_limit,
        Some(&job),
        Some(worker.budget()),
        None,
    );
    let obs = mem.snapshot()?;
    assert!(obs.peak_bytes <= opts.memory_limit && native.matches(&case)?);
    case.validate()?;
    match res {
        Ok(_) => assert!(case.blobs().iter().any(|b| b.bytes == plaintext)),
        Err(error) => {
            assert!(
                matches!(crate::memory_error::find(&error), Some(MemoryError::Limit { limit, used, requested }) if limit == opts.memory_limit && requested > limit.saturating_sub(used))
            );
            assert!(obs.rejected > 0);
        }
    }
    Ok(())
}

#[test]
fn allocation_failure_during_relational_restore_does_not_restart_optional_cache() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut opts, key, (mut case, _)) =
        (options(), relational_stage_key()?, build_fixture_case()?);
    let native = case.to_json()?;
    run_interrupted_child(tmp.path(), Interruption::Kill)?;
    opts.strict_cache = false;
    let mem = MemoryBudget::new(AGGREGATE_MEMORY);
    let cache = open_cache_with_budget(tmp.path(), opts.cache_max_bytes, &mem)?;
    let prior = active_generation(&cache, &key, &opts)?;
    let attempt = run_resumed(
        &cache,
        &key,
        &opts,
        &mem,
        &mut case,
        "restore alloc",
        fail_alloc_during_load,
    )?;
    let err = attempt
        .result
        .err()
        .ok_or("allocation failure restarted recovery")?;
    assert!(matches!(
        err,
        RecoveryExecutionError::Coordinator(
            l2_workbench::recovery::RecoveryError::AllocationFailed
        )
    ));
    assert_eq!(case.to_json()?, native);
    assert_eq!(attempt.job.snapshot()?.cache_fallbacks.records().len(), 0);
    assert_eq!(active_generation(&cache, &key, &opts)?, prior);
    Ok(())
}

fn caused_by_cursor_size_limit(error: &(dyn Error + 'static)) -> bool {
    let mut cur = Some(error);
    while let Some(err) = cur {
        if matches!(
            err.downcast_ref::<l2_workbench::protocol::RelationalCursorError<RecoveryExecutionError>>(),
            Some(l2_workbench::protocol::RelationalCursorError::CheckpointTooLarge)
        ) {
            return true;
        }
        cur = err.source();
    }
    false
}

fn run_interrupted_child(root: &Path, interruption: Interruption) -> TestResult<u64> {
    let log = fs::File::create(root.join("child.log"))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(CHILD_ROOT, root)
        .env_remove(CHILD_INTERRUPT)
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log));
    if interruption == Interruption::Interrupt {
        cmd.env(CHILD_INTERRUPT, "1");
    }
    let mut child = OwnedChild(cmd.spawn()?);
    let ready = root.join("ready");
    let deadline = Instant::now() + Duration::from_mins(3);
    while !ready.exists() && Instant::now() < deadline {
        if child.0.try_wait()?.is_some() {
            return Err(format!(
                "child exited early: {}",
                fs::read_to_string(root.join("child.log"))?
            )
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ready.exists(),
        "no populated relational checkpoint committed"
    );
    let marker: Value = serde_json::from_slice(&fs::read(&ready)?)?;
    let f = |k: &str| {
        marker
            .get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("missing {k}"))
    };
    let committed = f("candidates_examined")?;
    assert!(committed > 0 && f("work_candidates_examined")? >= committed && f("work_bytes")? > 0);
    let hb = f("history_storage_bytes")?;
    assert!(hb <= f("history_ceiling_bytes")? && (f("history_entries")? == 0 || hb > 0));
    assert!(f("cached_plans")? > 0 && (1..=AGGREGATE_MEMORY).contains(&f("aggregate_peak_bytes")?));
    interrupt_child(&mut child, interruption, root)?;
    Ok(committed)
}

fn interrupt_child(child: &mut OwnedChild, interruption: Interruption, root: &Path) -> TestResult {
    match interruption {
        Interruption::Kill => {
            child.0.kill()?;
            assert_eq!(child.0.wait()?.signal(), Some(libc::SIGKILL));
        }
        Interruption::Interrupt => {
            let pid = i32::try_from(child.0.id())?;
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGINT,
            )?;
            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                if let Some(s) = child.0.try_wait()? {
                    break s;
                }
                if Instant::now() >= deadline {
                    return Err("child did not stop after SIGINT".into());
                }
                thread::sleep(Duration::from_millis(20));
            };
            assert!(
                status.success(),
                "child did not cancel: {}",
                fs::read_to_string(root.join("child.log"))?
            );
        }
    }
    Ok(())
}

fn corrupt_inner_cursor(cache: &Cache, reference: &ReferenceRun, mem: &MemoryBudget) -> TestResult {
    let limits = checkpoint_limits(&reference.options);
    let mut lease = cache.lease(&reference.key)?;
    let mut active = lease.load_active(limits)?.ok_or("missing cursor")?;
    let (mut generation, snap, meta) = (
        active.generation().clone(),
        active.snapshot().clone(),
        active.metadata().clone(),
    );
    let mut original = Vec::new();
    active.streams().2.read_to_end(&mut original)?;
    drop(active);

    let mut corrupted: Value = serde_json::from_slice(&original)?;
    *corrupted
        .pointer_mut("/cursor/active_relational/active/cursor")
        .ok_or("missing cursor")? = json!("e30=");
    let bytes = serde_json::to_vec(&corrupted)?;
    lease.update_active_executor(&mut generation, &snap, limits, |out| {
        out.write_all(&bytes)?;
        Ok(&meta)
    })?;
    drop(lease);

    for strict in [true, false] {
        let mut native = reference.initial.try_clone()?;
        let before = native.to_json()?;
        let mut opts = reference.options.clone();
        opts.strict_cache = strict;
        let attempt = run_resumed(
            cache,
            &reference.key,
            &opts,
            mem,
            &mut native,
            "corrupt",
            |_| {},
        )?;
        if strict {
            assert!(attempt.result.is_err() && native.to_json()? == before);
        } else {
            attempt.result.as_ref().map_err(|e| format!("{e}"))?;
            reference.assert_fallback_ok(&native, &attempt, CacheFallbackKind::InvalidEntry)?;
        }
    }
    cache
        .lease(&reference.key)?
        .update_active_executor(&mut generation, &snap, limits, |out| {
            out.write_all(&original)?;
            Ok(&meta)
        })?;
    Ok(())
}
