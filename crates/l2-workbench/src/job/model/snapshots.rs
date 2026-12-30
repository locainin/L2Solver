//! Job snapshot capture, checkpoint projection, restoration, and preview timing

use super::{
    RecoveryTransitionSummary,
    handle::{Job, State, duration_millis, find_phase_mut, next_phase_value},
    types::{Counter, JobError, JobSnapshot, Phase, PhaseSnapshot, PhaseState},
};
use crate::job::{
    MemoryBudget, MemoryClass, MemoryLease,
    recovery_transition::{MAX_FUNNEL_COHORTS, cohort_capacity_charge},
};

impl Job {
    /// Returns a serializable point-in-time view of the shared job state
    ///
    /// # Errors
    /// Returns an error when job state or the live memory observer is unavailable
    pub fn snapshot(&self) -> Result<JobSnapshot, JobError> {
        self.snapshot_with_result_projection(None)
    }

    /// Observe counters and bounded transition samples without copying cohort contents
    ///
    /// The progress projection counts omitted cohort rows under `progress_view`
    /// Use [`Self::snapshot`] for a report and [`Self::checkpoint_snapshot`] for restart
    ///
    /// # Errors
    /// Returns an error when job state or the live memory observer is unavailable
    pub fn progress_snapshot(&self) -> Result<JobSnapshot, JobError> {
        let state = self.lock_state()?;
        // Select the projection before copying either base or scoped measurements
        let mut snapshot = state
            .snapshot
            .copy_with_transitions(state.snapshot.recovery_transitions.progress_copy());
        snapshot.cancel_requested = self.is_cancelled();
        apply_timing(&state, &mut snapshot, state.elapsed_base_ms);
        state
            .work
            .apply_to(&mut snapshot, RecoveryTransitionSummary::progress_copy)?;
        drop(state);
        self.with_memory_observation(snapshot)
    }

    /// Returns live progress with bounded recovery details for a result receipt
    ///
    /// Cohort stage counts are retained when `retain_cohorts` is true. Otherwise,
    /// omitted cohort and transition details are reported in the snapshot
    ///
    /// # Errors
    /// Returns an error when job state or the live memory observer is unavailable
    pub fn result_snapshot(&self, retain_cohorts: bool) -> Result<JobSnapshot, JobError> {
        self.snapshot_with_result_projection(Some(retain_cohorts))
    }

    fn snapshot_with_result_projection(
        &self,
        retain_cohorts: Option<bool>,
    ) -> Result<JobSnapshot, JobError> {
        let state = self.lock_state()?;
        let admission =
            reserve_funnel_snapshot(self.inner.memory.as_ref(), state.funnel_cohort_count());
        let memory_limit = admission.cohort_limit;
        let mut snapshot = timed_snapshot(&state, self.is_cancelled(), memory_limit);
        state.work.apply_to(&mut snapshot, |summary| {
            summary.snapshot_copy(MAX_FUNNEL_COHORTS, memory_limit)
        })?;
        if let Some(retain_cohorts) = retain_cohorts {
            snapshot.recovery_transitions.project_result(retain_cohorts);
        }
        snapshot
            .recovery_transitions
            .freeze_funnel(admission.memory);
        drop(state);
        self.with_memory_observation(snapshot)
    }

    /// Returns progress whose durable state belongs to the job rather than a Case
    ///
    /// Scoped measurements belong to their own committed generations. Leaving them out
    /// prevents a background display checkpoint from duplicating restored Case work.
    ///
    /// # Errors
    /// Returns an error when job state or the live memory observer is unavailable
    pub fn checkpoint_snapshot(&self) -> Result<JobSnapshot, JobError> {
        let state = self.lock_state()?;
        let count = state.snapshot.recovery_transitions.funnel_cohort_count();
        let admission = reserve_funnel_snapshot(self.inner.memory.as_ref(), count);
        let memory_limit = admission.cohort_limit;
        let mut snapshot = timed_snapshot(&state, self.is_cancelled(), memory_limit);
        snapshot.recovery_transitions.limit_checkpoint();
        snapshot
            .recovery_transitions
            .freeze_funnel(admission.memory);
        drop(state);
        self.with_memory_observation(snapshot)
    }

    /// Restores a saved snapshot into this shared job handle
    ///
    /// Interrupted stages return to pending while their completed counts and elapsed times
    /// remain available. A live preparation stage keeps its clock, work and message. Counters
    /// collected during the current invocation are added to saved totals, and the live
    /// cancellation flag remains owned by this handle. Source reads from earlier invocations
    /// remain separate from reads performed during this invocation
    ///
    /// # Errors
    /// Returns an error for invalid saved phases or progress, unavailable shared state,
    /// overflowing measurements, or other live pipeline or scoped work
    pub fn restore(&self, mut snapshot: JobSnapshot) -> Result<(), JobError> {
        // Refuse malformed phases before reserving memory or changing live state
        if !snapshot.is_valid_checkpoint() {
            return Err(JobError::InvalidCheckpoint);
        }
        let mut state = self.lock_state()?;
        live_preparation(&state)?;
        let existing = state.snapshot.recovery_transitions.funnel_cohort_count();
        let cohort_limit = MAX_FUNNEL_COHORTS.saturating_sub(existing);
        let required = existing.saturating_add(
            snapshot
                .recovery_transitions
                .funnel_cohort_count()
                .min(cohort_limit),
        );
        let allowed = state
            .ensure_funnel_slots(self.inner.memory.as_ref(), required)
            .saturating_sub(existing);
        snapshot
            .recovery_transitions
            .thaw_funnel(cohort_limit, allowed);
        let snapshot =
            match restored_snapshot(&state, snapshot, self.is_cancelled(), MAX_FUNNEL_COHORTS) {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    state.release_funnel_slots();
                    return Err(error);
                }
            };
        state.elapsed_base_ms = snapshot.elapsed_ms;
        state.snapshot = snapshot;
        state.release_funnel_slots();
        // Preparation retains its original runtime clock through the restore
        state
            .phase_started_at
            .retain(|phase, _| *phase == Phase::Preparation);
        drop(state);
        Ok(())
    }

    /// Computes a safe checkpoint before an optional restore without changing the live job
    ///
    /// Preparation elapsed time includes the current invocation. Both a fresh checkpoint and
    /// a restored checkpoint reject live discovery stages and scoped work
    ///
    /// # Errors
    /// Returns an error for invalid saved phases or progress, unavailable shared state,
    /// overflowing measurements, or other live pipeline or scoped work
    pub fn preview_checkpoint(&self, saved: Option<&JobSnapshot>) -> Result<JobSnapshot, JobError> {
        if saved.is_some_and(|snapshot| !snapshot.is_valid_checkpoint()) {
            return Err(JobError::InvalidCheckpoint);
        }
        let state = self.lock_state()?;
        let cancel_requested = self.is_cancelled();
        let live_count = state.snapshot.recovery_transitions.funnel_cohort_count();
        let saved_limit = MAX_FUNNEL_COHORTS.saturating_sub(live_count);
        let saved_count = saved.map_or(0, |snapshot| {
            snapshot.recovery_transitions.funnel_cohort_count()
        });
        let count = live_count.saturating_add(saved_count.min(saved_limit));
        let admission = reserve_funnel_snapshot(self.inner.memory.as_ref(), count);
        let memory_limit = admission.cohort_limit;
        let mut snapshot = if let Some(saved) = saved {
            let snapshot = saved.snapshot_copy(saved_limit, memory_limit);
            let mut snapshot = restored_snapshot(&state, snapshot, cancel_requested, memory_limit)?;
            let elapsed_base_ms = snapshot.elapsed_ms;
            apply_timing(&state, &mut snapshot, elapsed_base_ms);
            snapshot
        } else {
            live_preparation(&state)?;
            timed_snapshot(&state, cancel_requested, memory_limit)
        };
        snapshot.recovery_transitions.limit_checkpoint();
        snapshot
            .recovery_transitions
            .freeze_funnel(admission.memory);
        drop(state);
        self.with_memory_observation(snapshot)
    }
}

fn live_preparation(state: &State) -> Result<Option<&PhaseSnapshot>, JobError> {
    let preparation = state
        .snapshot
        .phase(Phase::Preparation)
        .filter(|phase| phase.state == PhaseState::InProgress);
    let expected_current = preparation.map(|_| Phase::Preparation);
    let phases_are_restorable = state.snapshot.current_phase == expected_current
        && state.snapshot.phases.iter().all(|phase| {
            phase.state == PhaseState::Pending
                || (phase.phase == Phase::Preparation && phase.state == PhaseState::InProgress)
        })
        && state.work.is_empty();
    if phases_are_restorable {
        Ok(preparation)
    } else {
        Err(JobError::RestoreAfterStart)
    }
}

fn restored_snapshot(
    state: &State,
    mut snapshot: JobSnapshot,
    cancel_requested: bool,
    memory_limit: usize,
) -> Result<JobSnapshot, JobError> {
    let preparation = live_preparation(state)?;
    snapshot.memory_admission = None;

    // Saved source reads describe prior work, not I/O performed by this process
    let previous_reads = snapshot
        .counters
        .remove(&Counter::SourceReadBytes)
        .unwrap_or_default();
    let prior_reads = snapshot
        .counters
        .entry(Counter::PriorSourceReadBytes)
        .or_insert(0);
    *prior_reads = prior_reads
        .checked_add(previous_reads)
        .ok_or(JobError::CounterOverflow(Counter::PriorSourceReadBytes))?;

    // Cache lookups may have recorded work before restoration
    for (counter, value) in &state.snapshot.counters {
        let restored_value = snapshot.counters.entry(*counter).or_insert(0);
        *restored_value = restored_value
            .checked_add(*value)
            .ok_or(JobError::CounterOverflow(*counter))?;
    }
    snapshot
        .cache_fallbacks
        .merge(state.snapshot.cache_fallbacks.clone());
    snapshot.recovery_transitions.merge(
        state
            .snapshot
            .recovery_transitions
            .snapshot_copy(MAX_FUNNEL_COHORTS, memory_limit),
    );
    snapshot.cancel_requested = cancel_requested;
    for phase in &mut snapshot.phases {
        if phase.state == PhaseState::InProgress {
            phase.state = PhaseState::Pending;
            phase.refresh_measurements();
        }
    }

    if let Some(preparation) = preparation {
        let saved = find_phase_mut(&mut snapshot.phases, Phase::Preparation)
            .ok_or(JobError::RestoreAfterStart)?;
        let completed =
            next_phase_value(saved.completed, Phase::Preparation, preparation.completed)?;
        let elapsed_ms = saved.elapsed_ms.saturating_add(preparation.elapsed_ms);
        // Keep the live state and message while retaining previously observed work
        *saved = preparation.clone();
        saved.completed = completed;
        saved.elapsed_ms = elapsed_ms;
        saved.refresh_measurements();
        snapshot.current_phase = Some(Phase::Preparation);
    }
    Ok(snapshot)
}

fn timed_snapshot(state: &State, cancel_requested: bool, memory_limit: usize) -> JobSnapshot {
    let mut snapshot = state
        .snapshot
        .snapshot_copy(MAX_FUNNEL_COHORTS, memory_limit);
    snapshot.cancel_requested = cancel_requested;
    apply_timing(state, &mut snapshot, state.elapsed_base_ms);
    snapshot
}

pub(super) struct FunnelSnapshotAdmission {
    pub(super) memory: Option<MemoryLease>,
    pub(super) cohort_limit: usize,
}

pub(super) fn reserve_funnel_snapshot(
    memory: Option<&MemoryBudget>,
    count: usize,
) -> FunnelSnapshotAdmission {
    if count == 0 {
        return FunnelSnapshotAdmission {
            memory: None,
            cohort_limit: MAX_FUNNEL_COHORTS,
        };
    }
    let Some(memory) = memory else {
        return FunnelSnapshotAdmission {
            memory: None,
            cohort_limit: MAX_FUNNEL_COHORTS,
        };
    };
    let lease = u64::try_from(cohort_capacity_charge())
        .ok()
        .and_then(|unit| {
            u64::try_from(count)
                .ok()
                .and_then(|count| unit.checked_mul(count))
        })
        .and_then(|bytes| memory.try_reserve(MemoryClass::Executor, bytes).ok());
    let cohort_limit = if lease.is_some() {
        MAX_FUNNEL_COHORTS
    } else {
        0
    };
    FunnelSnapshotAdmission {
        memory: lease,
        cohort_limit,
    }
}

fn apply_timing(state: &State, snapshot: &mut JobSnapshot, elapsed_base_ms: u64) {
    snapshot.elapsed_ms =
        elapsed_base_ms.saturating_add(duration_millis(state.created_at.elapsed()));
    // Runtime clocks stay outside the serialized model and are applied only to this copy
    for phase in &mut snapshot.phases {
        if let Some(started_at) = state.phase_started_at.get(&phase.phase) {
            phase.elapsed_ms = phase
                .elapsed_ms
                .saturating_add(duration_millis(started_at.elapsed()));
            phase.refresh_measurements();
        }
    }
}
