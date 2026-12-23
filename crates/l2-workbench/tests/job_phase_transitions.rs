use std::{error::Error, io};

use l2_workbench::job::{
    Job, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState,
};

type TestResult = Result<(), Box<dyn Error>>;

const PHASES: [Phase; 10] = [
    Phase::Preparation,
    Phase::Ingestion,
    Phase::Reconstruction,
    Phase::NativeExtraction,
    Phase::FramingRecordDiscovery,
    Phase::TransformDiscovery,
    Phase::AssemblyValidation,
    Phase::Expansion,
    Phase::Reports,
    Phase::Publication,
];

fn phase(snapshot: &JobSnapshot, phase: Phase) -> Result<&PhaseSnapshot, io::Error> {
    snapshot
        .phase(phase)
        .ok_or_else(|| io::Error::other("expected phase is missing"))
}

#[test]
fn zero_work_phase_reaches_one_hundred_percent_only_when_completed() -> TestResult {
    let job = Job::new("zero work");
    job.start(Phase::Ingestion, Some(0))?;

    let running = job.snapshot()?;
    assert_eq!(
        phase(&running, Phase::Ingestion)?.state,
        PhaseState::InProgress
    );
    assert_eq!(phase(&running, Phase::Ingestion)?.progress_percent, Some(0));

    job.finish(Phase::Ingestion, PhaseOutcome::Completed)?;
    let completed = job.snapshot()?;
    assert_eq!(
        phase(&completed, Phase::Ingestion)?.state,
        PhaseState::Completed
    );
    assert_eq!(
        phase(&completed, Phase::Ingestion)?.progress_percent,
        Some(100)
    );
    Ok(())
}

const OUTCOMES: [(PhaseOutcome, PhaseState); 4] = [
    (PhaseOutcome::Completed, PhaseState::Completed),
    (PhaseOutcome::Failed, PhaseState::Failed),
    (PhaseOutcome::Cancelled, PhaseState::Cancelled),
    (PhaseOutcome::Skipped, PhaseState::Skipped),
];

#[test]
fn finish_requires_running_work_or_an_unstarted_skip() -> TestResult {
    for stage in PHASES {
        for (outcome, terminal) in OUTCOMES {
            let job = Job::new(stage.label());
            if outcome != PhaseOutcome::Skipped {
                assert_eq!(
                    job.finish(stage, outcome),
                    Err(JobError::PhaseNotInProgress(stage))
                );
                assert_eq!(phase(&job.snapshot()?, stage)?.state, PhaseState::Pending);
            }
            job.start(stage, None)?;
            job.finish(stage, outcome)?;
            let stopped = job.snapshot()?;
            assert_eq!(phase(&stopped, stage)?.state, terminal);
            for (next, _) in OUTCOMES {
                assert_eq!(
                    job.finish(stage, next),
                    Err(JobError::PhaseNotInProgress(stage))
                );
            }
            assert_eq!(job.snapshot()?.phases, stopped.phases);
        }
    }
    Ok(())
}

#[test]
fn initial_snapshot_has_distinct_display_labels() -> TestResult {
    use std::collections::BTreeSet;

    let snapshot = Job::new("new job").snapshot()?;
    let phases: Vec<_> = snapshot.phases.iter().map(|stage| stage.phase).collect();
    assert_eq!(phases, PHASES);
    let phase_names: BTreeSet<_> = phases.iter().map(|stage| stage.label()).collect();
    assert_eq!(phase_names.len(), phases.len());
    assert!(!phase_names.contains(""));
    let counters: BTreeSet<_> = snapshot
        .counters
        .keys()
        .map(|counter| counter.label())
        .collect();
    assert_eq!(counters.len(), snapshot.counters.len());
    assert!(!counters.contains(""));
    assert!(counters.contains("files") && counters.contains("bytes"));
    assert!(snapshot.counters.values().all(|value| *value == 0));
    Ok(())
}

#[test]
fn restore_rejects_a_target_with_a_skipped_stage_and_no_current_phase() -> TestResult {
    let source = Job::new("pending source");
    let snapshot = source.snapshot()?;

    let target = Job::new("restore target");
    target.finish(Phase::Ingestion, PhaseOutcome::Skipped)?;
    let target_snapshot = target.snapshot()?;
    assert_eq!(target_snapshot.current_phase, None);
    assert_eq!(
        phase(&target_snapshot, Phase::Ingestion)?.state,
        PhaseState::Skipped
    );
    assert_eq!(target.restore(snapshot), Err(JobError::RestoreAfterStart));
    Ok(())
}

#[test]
fn restore_rejects_a_target_when_every_stage_was_skipped() -> TestResult {
    let source = Job::new("pending source");
    let snapshot = source.snapshot()?;

    let target = Job::new("fully skipped target");
    // A job with no current phase can still contain completed stage decisions
    for phase in PHASES {
        target.finish(phase, PhaseOutcome::Skipped)?;
    }

    let target_snapshot = target.snapshot()?;
    assert_eq!(target_snapshot.current_phase, None);
    assert!(
        target_snapshot
            .phases
            .iter()
            .all(|phase| phase.state == PhaseState::Skipped)
    );
    assert_eq!(target.restore(snapshot), Err(JobError::RestoreAfterStart));
    Ok(())
}

#[test]
fn terminal_phases_reject_edits_without_disturbing_running_work() -> TestResult {
    let done = Phase::Ingestion;
    let active = Phase::Reports;
    for (outcome, expected) in OUTCOMES {
        let job = Job::new("overlapping phases");
        job.start(done, Some(8))?;
        job.advance(done, 3)?;
        job.start(active, Some(2))?;
        job.set_current(active, "writing")?;
        job.finish(done, outcome)?;
        let before = job.snapshot()?;
        let frozen = phase(&before, done)?;
        assert_eq!(frozen.state, expected);
        assert_eq!(frozen.completed, 3);

        assert_eq!(
            job.start(done, None),
            Err(JobError::PhaseAlreadyStarted(done))
        );
        let inactive = Err(JobError::PhaseNotInProgress(done));
        assert_eq!(job.advance(done, 1), inactive);
        assert_eq!(job.set_completed(done, 0), inactive);
        assert_eq!(job.set_current(done, "late update"), inactive);
        assert_eq!(job.finish(done, PhaseOutcome::Skipped), inactive);

        job.advance(active, 1)?;
        let after = job.snapshot()?;
        assert_eq!(phase(&after, done)?, frozen);
        assert_eq!(after.current_phase, Some(active));
        assert_eq!(phase(&after, active)?.message.as_deref(), Some("writing"));
        assert_eq!(phase(&after, active)?.completed, 1);
    }
    Ok(())
}
