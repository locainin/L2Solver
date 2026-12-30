use crate::support::TestResult;
use l2_workbench::job::{
    Counter, Job, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState,
};
use std::{io, thread, time::Duration};

pub(super) fn phase(snapshot: &JobSnapshot, phase: Phase) -> Result<&PhaseSnapshot, io::Error> {
    snapshot
        .phase(phase)
        .ok_or_else(|| io::Error::other("expected phase is missing"))
}

#[test]
fn restored_source_read_observations_keep_the_current_invocation_separate() -> TestResult {
    let first = Job::new("first read invocation");
    first.increment(Counter::SourceReadBytes, 1234)?;
    let resumed = Job::new("resumed read invocation");
    resumed.increment(Counter::SourceReadBytes, 567)?;
    resumed.restore(first.snapshot()?)?;
    let snapshot = resumed.snapshot()?;
    assert_eq!(
        (
            snapshot.counters.get(&Counter::SourceReadBytes),
            snapshot.counters.get(&Counter::PriorSourceReadBytes)
        ),
        (Some(&567), Some(&1234))
    );
    Ok(())
}

#[test]
fn phase_progress_bounds_eta_and_current_selection() -> TestResult {
    // 1. Progress percentage, elapsed time, and counters
    let job = Job::new("capture recovery");
    job.start(Phase::Ingestion, Some(4))?;
    job.advance(Phase::Ingestion, 1)?;
    job.increment(Counter::Bytes, 128)?;
    thread::sleep(Duration::from_millis(10));
    let snapshot = job.snapshot()?;
    let ingestion = phase(&snapshot, Phase::Ingestion)?;
    assert_eq!(
        (
            snapshot.label.as_str(),
            ingestion.state,
            ingestion.completed,
            ingestion.total,
            ingestion.progress_percent,
            snapshot.counters.get(&Counter::Bytes),
        ),
        (
            "capture recovery",
            PhaseState::InProgress,
            1,
            Some(4),
            Some(25),
            Some(&128)
        )
    );
    assert!(ingestion.elapsed_ms > 0);

    // 2. Bounded progress caps at 100%, absolute set does not double-count, unknown total has no %/ETA
    let bounded = Job::new("bounded ingestion");
    bounded.start(Phase::Ingestion, Some(2))?;
    bounded.advance(Phase::Ingestion, 3)?;
    let bounded_snap = bounded.snapshot()?;
    let ing = phase(&bounded_snap, Phase::Ingestion)?;
    assert_eq!(
        (ing.completed, ing.progress_percent, ing.eta_seconds),
        (3, Some(100), None)
    );

    bounded.start(Phase::FramingRecordDiscovery, None)?;
    bounded.advance(Phase::FramingRecordDiscovery, 500)?;
    let disc_snap = bounded.snapshot()?;
    let disc = phase(&disc_snap, Phase::FramingRecordDiscovery)?;
    assert_eq!(
        (disc.completed, disc.progress_percent, disc.eta_seconds),
        (500, None, None)
    );

    let replay = Job::new("replayed work");
    replay.start(Phase::Ingestion, Some(10))?;
    replay.set_completed(Phase::Ingestion, 4)?;
    replay.set_completed(Phase::Ingestion, 4)?;
    assert_eq!(phase(&replay.snapshot()?, Phase::Ingestion)?.completed, 4);

    // 3. Known work produces an ETA only after a measured interval
    let eta_job = Job::new("bounded work");
    eta_job.start(Phase::Ingestion, Some(10))?;
    eta_job.advance(Phase::Ingestion, 1)?;
    let mut checkpoint = eta_job.snapshot()?;
    assert_eq!(phase(&checkpoint, Phase::Ingestion)?.eta_seconds, None);
    checkpoint
        .phases
        .iter_mut()
        .find(|p| p.phase == Phase::Ingestion)
        .ok_or_else(|| io::Error::other("ingestion phase missing"))?
        .elapsed_ms = 1_000;
    let resumed = Job::new("bounded work");
    resumed.restore(checkpoint)?;
    resumed.start(Phase::Ingestion, Some(10))?;
    let measured = resumed.snapshot()?;
    let ing = phase(&measured, Phase::Ingestion)?;
    assert!(ing.rate_per_second.is_some());
    assert_eq!(ing.eta_seconds, Some(9));
    Ok(())
}

#[test]
fn setting_current_selects_the_reported_phase() -> TestResult {
    let multi = Job::new("interleaved discovery");
    multi.start(Phase::Expansion, None)?;
    multi.start(Phase::TransformDiscovery, None)?;
    multi.set_current(Phase::Expansion, "expanding validated containers")?;
    let snap = multi.snapshot()?;
    assert_eq!(snap.current_phase, Some(Phase::Expansion));
    assert_eq!(
        phase(&snap, Phase::Expansion)?.message.as_deref(),
        Some("expanding validated containers")
    );
    assert_eq!(
        phase(&snap, Phase::TransformDiscovery)?.state,
        PhaseState::InProgress
    );
    Ok(())
}

#[test]
fn record_work_and_overflow_checks_are_atomic() -> TestResult {
    // Active phase updates counter and phase together
    let job = Job::new("counted candidate search");
    job.start(Phase::TransformDiscovery, None)?;
    job.start(Phase::Expansion, None)?;
    job.record_work(Phase::TransformDiscovery, Counter::CandidatesExamined, 7)?;
    let snap = job.snapshot()?;
    assert_eq!(
        (
            phase(&snap, Phase::TransformDiscovery)?.completed,
            snap.current_phase,
            snap.counters.get(&Counter::CandidatesExamined)
        ),
        (7, Some(Phase::TransformDiscovery), Some(&7))
    );

    // Inactive phase counts standalone work without starting phase
    let standalone = Job::new("inactive candidate search");
    standalone.record_work(Phase::TransformDiscovery, Counter::CandidatesExamined, 3)?;
    let snap = standalone.snapshot()?;
    let disc = phase(&snap, Phase::TransformDiscovery)?;
    assert_eq!(
        (
            disc.state,
            disc.completed,
            snap.current_phase,
            snap.counters.get(&Counter::CandidatesExamined)
        ),
        (PhaseState::Pending, 0, None, Some(&3))
    );

    // Counter overflow and phase overflow leave neither measurement partially updated
    let counter_ovf = Job::new("candidate counter overflow");
    counter_ovf.start(Phase::TransformDiscovery, None)?;
    counter_ovf.advance(Phase::TransformDiscovery, 5)?;
    counter_ovf.increment(Counter::CandidatesExamined, u64::MAX)?;
    assert_eq!(
        counter_ovf.record_work(Phase::TransformDiscovery, Counter::CandidatesExamined, 1),
        Err(JobError::CounterOverflow(Counter::CandidatesExamined))
    );
    let snap = counter_ovf.snapshot()?;
    assert_eq!(
        (
            phase(&snap, Phase::TransformDiscovery)?.completed,
            snap.counters.get(&Counter::CandidatesExamined)
        ),
        (5, Some(&u64::MAX))
    );

    let phase_ovf = Job::new("phase count overflow");
    phase_ovf.start(Phase::TransformDiscovery, None)?;
    phase_ovf.advance(Phase::TransformDiscovery, u64::MAX)?;
    assert_eq!(
        phase_ovf.record_work(Phase::TransformDiscovery, Counter::CandidatesExamined, 1),
        Err(JobError::PhaseOverflow(Phase::TransformDiscovery))
    );
    let snap = phase_ovf.snapshot()?;
    assert_eq!(
        (
            phase(&snap, Phase::TransformDiscovery)?.completed,
            snap.counters.get(&Counter::CandidatesExamined)
        ),
        (u64::MAX, Some(&0))
    );

    // Direct advance/increment overflows return errors without wrapping
    let direct = Job::new("overflow checks");
    direct.start(Phase::Ingestion, Some(u64::MAX))?;
    direct.advance(Phase::Ingestion, u64::MAX)?;
    assert_eq!(
        direct.advance(Phase::Ingestion, 1),
        Err(JobError::PhaseOverflow(Phase::Ingestion))
    );
    direct.increment(Counter::Bytes, u64::MAX)?;
    assert_eq!(
        direct.increment(Counter::Bytes, 1),
        Err(JobError::CounterOverflow(Counter::Bytes))
    );
    let snap = direct.snapshot()?;
    assert_eq!(
        (
            phase(&snap, Phase::Ingestion)?.completed,
            snap.counters.get(&Counter::Bytes)
        ),
        (u64::MAX, Some(&u64::MAX))
    );
    Ok(())
}

#[test]
fn cancellation_json_round_trip_and_restore_rules() -> TestResult {
    // Cooperative cancellation
    let cancelled = Job::new("cancelled recovery");
    cancelled.request_cancel();
    assert!(cancelled.is_cancelled());
    assert!(matches!(
        cancelled.check_cancelled(),
        Err(JobError::Cancelled)
    ));
    assert!(cancelled.snapshot()?.cancel_requested);

    // Restore rejects active jobs
    let active = Job::new("active recovery");
    active.start(Phase::TransformDiscovery, Some(2))?;
    assert_eq!(
        active.restore(active.snapshot()?),
        Err(JobError::RestoreAfterStart)
    );
    assert_eq!(
        phase(&active.snapshot()?, Phase::TransformDiscovery)?.state,
        PhaseState::InProgress
    );

    // JSON snapshot round-trip
    let done = Job::new("snapshot round trip");
    done.start(Phase::Preparation, Some(1))?;
    done.advance(Phase::Preparation, 1)?;
    done.finish(Phase::Preparation, PhaseOutcome::Completed)?;
    let snap = done.snapshot()?;
    assert_eq!(
        serde_json::from_str::<JobSnapshot>(&serde_json::to_string(&snap)?)?,
        snap
    );

    // Restoring an interrupted job preserves counts, elapsed time, and fresh cancel state
    let previous = Job::new("resumable recovery");
    previous.start(Phase::Ingestion, Some(8))?;
    previous.advance(Phase::Ingestion, 3)?;
    thread::sleep(Duration::from_millis(10));
    let checkpoint = previous.snapshot()?;
    let prior_job_elapsed = checkpoint.elapsed_ms;
    let prior_elapsed = phase(&checkpoint, Phase::Ingestion)?.elapsed_ms;

    let resumed = Job::new("resumable recovery");
    let watched = resumed.clone();
    resumed.increment(Counter::CacheHits, 1)?;
    resumed.restore(checkpoint.clone())?;
    let pending = resumed.snapshot()?;
    assert!(!pending.cancel_requested);
    assert_eq!(phase(&watched.snapshot()?, Phase::Ingestion)?.completed, 3);
    assert!(pending.elapsed_ms >= prior_job_elapsed);
    let ing = phase(&pending, Phase::Ingestion)?;
    assert_eq!(
        (
            ing.state,
            ing.completed,
            pending.counters.get(&Counter::CacheHits)
        ),
        (PhaseState::Pending, 3, Some(&1))
    );
    assert!(ing.elapsed_ms >= prior_elapsed);

    let mut old_cancelled = checkpoint.clone();
    old_cancelled.cancel_requested = true;
    let fresh = Job::new("fresh invocation");
    fresh.restore(old_cancelled)?;
    assert!(!fresh.is_cancelled());

    let cancelled_lookup = Job::new("cancelled during lookup");
    cancelled_lookup.request_cancel();
    cancelled_lookup.restore(checkpoint)?;
    assert!(cancelled_lookup.is_cancelled());

    resumed.start(Phase::Ingestion, Some(8))?;
    resumed.set_completed(Phase::Ingestion, 3)?;
    resumed.advance(Phase::Ingestion, 5)?;
    resumed.finish(Phase::Ingestion, PhaseOutcome::Completed)?;
    let completed = resumed.snapshot()?;
    let ing = phase(&completed, Phase::Ingestion)?;
    assert_eq!((ing.completed, ing.progress_percent), (8, Some(100)));
    assert!(ing.elapsed_ms >= prior_elapsed);
    Ok(())
}

#[test]
fn cloned_job_handles_share_counter_updates_across_threads() -> TestResult {
    let job = Job::new("concurrent counters");
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let job = job.clone();
            thread::spawn(move || {
                for _ in 0..100 {
                    job.increment(Counter::CandidatesExamined, 1)?;
                }
                Ok::<(), JobError>(())
            })
        })
        .collect();
    for worker in workers {
        worker
            .join()
            .map_err(|_| io::Error::other("counter worker panicked"))??;
    }
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CandidatesExamined),
        Some(&400)
    );
    Ok(())
}

#[test]
fn child_captures_have_independent_phases_and_shared_cancellation() -> TestResult {
    let tree = Job::new("tree");
    let first = tree.child("first");
    let second = tree.child("second");
    first.start(Phase::TransformDiscovery, None)?;
    second.start(Phase::TransformDiscovery, None)?;
    tree.request_cancel();
    assert!(first.is_cancelled() && second.is_cancelled() && tree.child("late").is_cancelled());
    Ok(())
}
