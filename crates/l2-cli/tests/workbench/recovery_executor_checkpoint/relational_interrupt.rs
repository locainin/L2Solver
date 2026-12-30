use super::test_support::{
    MIB, TestResult, active_generation, assert_same_outcome_summary, checkpoint_limits,
    discovery_plan, execute_profile, open_cache_with_budget, run_pair, run_together, stage_key,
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
use std::{path::Path, process::Command};

#[path = "relational_interrupt/child.rs"]
mod child;

const CHILD_ROOT: &str = "L2_TEST_RELATIONAL_RESUME_CRASH_ROOT";
const CHILD_INTERRUPT: &str = "L2_TEST_RELATIONAL_RESUME_INTERRUPT";
const CHILD_TEST: &str = "workbench::recovery_executor::checkpoint_tests::relational_interrupt::relational_checkpoint_crash_child";
const AGGREGATE_MEMORY: u64 = 512 * MIB;
const WORKER_MEMORY: u64 = 128 * MIB;
const WORK_POLICY_MEMORY: u64 = 64 * MIB;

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

// Late saves stage a complete replacement alongside the committed graph.
// Give full recovery the CLI cache capacity independently of live memory
fn full_checkpoint_options() -> RecoveryOptions {
    RecoveryOptions {
        cache_max_bytes: RecoveryOptions::default().cache_max_bytes,
        ..options()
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

struct Fixture {
    initial: Case,
    plaintext: Vec<u8>,
    options: RecoveryOptions,
    key: StageKey,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let (initial, plaintext) = build_fixture_case()?;
        Ok(Self {
            initial,
            plaintext,
            options: options(),
            key: relational_stage_key()?,
        })
    }
}

fn evidence_bytes(case: &Case) -> TestResult<Vec<u8>> {
    if case.relationship_limit() != l2_workbench::evidence::MAX_PAGED_EDGES {
        return Ok(case.to_json()?);
    }
    let mut bytes = Vec::new();
    l2_workbench::evidence::write_published_case(
        case,
        &json!({"kind":"test"}),
        1,
        &mut bytes,
        None,
    )?;
    Ok(bytes)
}

struct ReferenceRun {
    // Both signal paths compare against the same validated, immutable bytes
    evidence: Vec<u8>,
    expected: RecoveryExecutionOutcome,
    work: Value,
}

impl ReferenceRun {
    fn build(fixture: &Fixture, label: &str) -> TestResult<Self> {
        let mut uninterrupted = fixture.initial.try_clone()?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let worker = admit_case(&mut uninterrupted, &mem)?;
        let scope =
            Job::with_memory_budget(label, worker.budget()).work_scope(fixture.key.as_str())?;
        let expected = recover_bounded(
            &mut uninterrupted,
            fixture.options.profile,
            Some(&scope),
            Some(worker.budget()),
            None,
        )?;
        assert!(
            uninterrupted
                .blobs()
                .iter()
                .any(|b| b.bytes == fixture.plaintext)
        );
        let work = work_json(&scope)?;
        Ok(Self {
            evidence: evidence_bytes(&uninterrupted)?,
            expected,
            work,
        })
    }

    fn assert_fallback_ok(
        &self,
        case: &Case,
        attempt: &Attempt,
        kind: CacheFallbackKind,
    ) -> TestResult {
        assert_eq!(evidence_bytes(case)?, self.evidence);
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

    fn exercise_overflow(
        &self,
        fixture: &Fixture,
        part: TestCheckpointPart,
        strict: bool,
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut actual_case = fixture.initial.try_clone()?;
        let prefix = actual_case.checkpoint_prefix()?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let cache = open_cache_with_budget(tmp.path(), fixture.options.cache_max_bytes, &mem)?;
        let mut opts = fixture.options.clone();
        opts.strict_cache = strict;
        let attempt = run_resumed(
            &cache,
            &fixture.key,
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
        assert_eq!(active_generation(&cache, &fixture.key, &opts)?, prior);
        Ok(())
    }
}

#[test]
#[ignore = "run by the interruption tests"]
fn relational_checkpoint_crash_child() -> TestResult {
    let root = std::env::var_os(CHILD_ROOT).ok_or("missing relational checkpoint child root")?;
    let (root, key) = (Path::new(&root), relational_stage_key()?);
    let workspace = root.join("workspace");
    let dedicated = workspace.is_dir();
    let opts = if dedicated {
        full_checkpoint_options()
    } else {
        options()
    };
    let (mut case, _) = build_fixture_case()?;
    let mem = MemoryBudget::new(AGGREGATE_MEMORY);
    if dedicated && cfg!(target_pointer_width = "64") {
        case.enable_paged_relationships();
    }
    let worker = admit_case(&mut case, &mem)?;
    let cache = if dedicated {
        Cache::open_job(&workspace, mem.clone())?
    } else {
        open_cache_with_budget(root, opts.cache_max_bytes, &mem)?
    }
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

// Each signal has an independent on-disk checkpoint and aggregate memory budget
struct Interrupted {
    cache: Cache,
    mem: MemoryBudget,
    committed: u64,
    _root: tempfile::TempDir,
}

impl Interrupted {
    fn prepare(fixture: &Fixture, interruption: Interruption) -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let committed = child::run_interrupted_child(root.path(), interruption)?;
        let mem = MemoryBudget::new(AGGREGATE_MEMORY);
        let cache = open_cache_with_budget(root.path(), fixture.options.cache_max_bytes, &mem)?;
        assert!((1..=options().cache_max_bytes).contains(&cache.stats()?.entry_bytes));
        Ok(Self {
            cache,
            mem,
            committed,
            _root: root,
        })
    }
}

#[test]
fn interrupted_populated_relational_search_resumes_committed_candidates() -> TestResult {
    // Both children commit with the original 128 MiB cache. Reopen those
    // exact checkpoints with room for overlapping generations on long runs
    let fixture = Fixture {
        options: full_checkpoint_options(),
        ..Fixture::new()?
    };
    let [killed, interrupted] = run_pair([Interruption::Kill, Interruption::Interrupt], |mode| {
        Interrupted::prepare(&fixture, mode)
    })?;
    // Pair the two full runs, then release the fallback state before either resume
    let reference = {
        let (reference, (fallback, attempt)) = run_together(
            || ReferenceRun::build(&fixture, "uninterrupted relational recovery"),
            || corrupt_inner_cursor(&killed.cache, &fixture, &killed.mem),
        )?;
        reference.assert_fallback_ok(&fallback, &attempt, CacheFallbackKind::InvalidEntry)?;
        reference
    };
    run_pair([killed, interrupted], |state| {
        let Interrupted {
            cache,
            mem,
            committed,
            _root,
        } = state;
        let mut cancelled = fixture.initial.try_clone()?;
        let ca = run_resumed(
            &cache,
            &fixture.key,
            &fixture.options,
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
            (Some(committed), fixture.initial.to_json()?)
        );

        let mut resumed = fixture.initial.try_clone()?;
        let attempt = run_resumed(
            &cache,
            &fixture.key,
            &fixture.options,
            &mem,
            &mut resumed,
            "resumed",
            |_| {},
        )?;
        let actual = attempt.result?;
        assert_eq!(attempt.restored, Some(committed));
        assert_eq!(evidence_bytes(&resumed)?, reference.evidence);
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
    let fixture = Fixture::new()?;
    let reference = ReferenceRun::build(&fixture, "uninterrupted overflow reference")?;
    let parts = [TestCheckpointPart::Gate, TestCheckpointPart::Cursor];
    run_pair(parts, |part| {
        for strict in [true, false] {
            reference.exercise_overflow(&fixture, part, strict)?;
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
        &std::env::temp_dir(),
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
    let mut fixture = Fixture::new()?;
    let native = fixture.initial.to_json()?;
    let interrupted = Interrupted::prepare(&fixture, Interruption::Kill)?;
    fixture.options.strict_cache = false;
    let cache = &interrupted.cache;
    let prior = active_generation(cache, &fixture.key, &fixture.options)?;
    let attempt = run_resumed(
        cache,
        &fixture.key,
        &fixture.options,
        &interrupted.mem,
        &mut fixture.initial,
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
    assert_eq!(fixture.initial.to_json()?, native);
    assert_eq!(attempt.job.snapshot()?.cache_fallbacks.records().len(), 0);
    assert_eq!(
        active_generation(cache, &fixture.key, &fixture.options)?,
        prior
    );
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

fn corrupt_inner_cursor(
    cache: &Cache,
    fixture: &Fixture,
    mem: &MemoryBudget,
) -> TestResult<(Case, Attempt)> {
    let limits = checkpoint_limits(&fixture.options);
    let mut lease = cache.lease(&fixture.key)?;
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

    let attempt = |strict: bool| -> TestResult<(Case, Attempt)> {
        let mut native = fixture.initial.try_clone()?;
        let mut opts = fixture.options.clone();
        opts.strict_cache = strict;
        let outcome = run_resumed(
            cache,
            &fixture.key,
            &opts,
            mem,
            &mut native,
            "corrupt",
            |_| {},
        )?;
        Ok((native, outcome))
    };
    {
        let before = fixture.initial.to_json()?;
        let (strict, rejected) = attempt(true)?;
        assert!(rejected.result.is_err() && strict.to_json()? == before);
    }
    let (fallback, accepted) = attempt(false)?;
    accepted.result.as_ref().map_err(|e| format!("{e}"))?;

    // Restore the original bytes before the two signal paths resume
    cache
        .lease(&fixture.key)?
        .update_active_executor(&mut generation, &snap, limits, |out| {
            out.write_all(&original)?;
            Ok(&meta)
        })?;
    Ok((fallback, accepted))
}

#[test]
fn workspace_crash_reopens_graph_at_committed_cursor() -> TestResult {
    let root = tempfile::tempdir()?;
    let job = root.path().join("workspace");
    std::fs::create_dir(&job)?;
    let mut fixture = Fixture {
        options: full_checkpoint_options(),
        ..Fixture::new()?
    };
    // Cursor restoration and uninterrupted execution must share the same
    // admission policy, including when the fixture exhausts legacy edge slots
    if cfg!(target_pointer_width = "64") {
        fixture.initial.enable_paged_relationships();
    }
    let committed = child::run_interrupted_child(root.path(), Interruption::Kill)?;
    let mem = MemoryBudget::new(AGGREGATE_MEMORY);
    let cache = Cache::open_job(&job, mem.clone())?;
    {
        let lease = cache.lease(&fixture.key)?;
        let mut active = lease
            .load_active(checkpoint_limits(&fixture.options))?
            .ok_or("missing active generation")?;
        let mut header = [0; 16];
        active.streams().0.read_exact(&mut header)?;
        assert_eq!(&header, b"SQLite format 3\0");
    }
    let reference = ReferenceRun::build(&fixture, "uninterrupted workspace")?;
    let mut resumed = fixture.initial.try_clone()?;
    let attempt = run_resumed(
        &cache,
        &fixture.key,
        &fixture.options,
        &mem,
        &mut resumed,
        "restored workspace",
        |_| {},
    )?;
    assert_same_outcome_summary(&attempt.result?, &reference.expected);
    assert_eq!(attempt.restored, Some(committed));
    assert_eq!(evidence_bytes(&resumed)?, reference.evidence);
    assert_eq!(work_json(&attempt.scope)?, reference.work);
    // Exercise a late full snapshot even when the periodic timer never fired
    let limits = l2_workbench::evidence::CaseSnapshotLimits::new(
        fixture.options.cache_max_bytes,
        fixture.options.memory_limit,
    );
    let bytes = crate::case_snapshot::with_cancellation(None, |cancel| {
        crate::case_snapshot::database::write_checkpoint(
            &job,
            &mut std::io::sink(),
            &resumed,
            limits,
            Some(&mem),
            cancel,
        )
    })?;
    eprintln!("final workspace graph uses {bytes} bytes");
    Ok(())
}
