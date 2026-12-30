//! Shared `Job` handle, live state mutations, funnel telemetry updates, and cancellation

use super::{
    types::{Counter, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState},
    work::{WorkLedger, WorkOwner},
};
use crate::job::{
    MemoryBudget, MemoryClass, MemoryLease,
    cache_fallback::{CacheFallbackKind, CacheFallbackSummary, CacheStage, bounded_escaped_sample},
    recovery_transition::{
        FunnelOmissionReason, MAX_FUNNEL_COHORTS, RecoveryCandidateSample, RecoveryFunnelEvent,
        RecoveryFunnelIdentity, RecoveryFunnelRegistration, RecoveryTransition,
        RecoveryTransitionOutcome, RecoveryTransitionStage, RecoveryTransitionSummary,
        cohort_capacity_charge,
    },
};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// A cloneable handle to shared progress and cooperative cancellation state
#[derive(Clone, Debug)]
pub struct Job {
    pub(super) inner: Arc<Inner>,
    pub(super) work: Option<Arc<WorkOwner>>,
}

#[derive(Debug)]
pub(super) struct Inner {
    pub(super) state: Mutex<State>,
    pub(super) cancel_requested: Arc<AtomicBool>,
    pub(super) memory: Option<MemoryBudget>,
}

#[derive(Debug)]
pub(super) struct State {
    pub(super) snapshot: JobSnapshot,
    pub(super) created_at: Instant,
    pub(super) elapsed_base_ms: u64,
    pub(super) phase_started_at: BTreeMap<Phase, Instant>,
    pub(super) work: WorkLedger,
    pub(super) funnel_memory: Option<MemoryLease>,
}

impl State {
    pub(super) fn funnel_cohort_count(&self) -> usize {
        self.snapshot
            .recovery_transitions
            .funnel_cohort_count()
            .saturating_add(self.work.funnel_cohort_count(None))
    }

    pub(super) fn ensure_funnel_slots(
        &mut self,
        memory: Option<&MemoryBudget>,
        requested: usize,
    ) -> usize {
        let requested = requested.min(MAX_FUNNEL_COHORTS);
        let Some(memory) = memory else {
            return requested;
        };
        let Ok(per_cohort) = u64::try_from(cohort_capacity_charge()) else {
            return 0;
        };
        let Some(bytes) = u64::try_from(requested)
            .ok()
            .and_then(|count| count.checked_mul(per_cohort))
        else {
            return 0;
        };
        if let Some(lease) = &mut self.funnel_memory {
            if lease.bytes() >= bytes || lease.try_resize(bytes).is_ok() {
                return requested;
            }
            return usize::try_from(lease.bytes() / per_cohort).unwrap_or(MAX_FUNNEL_COHORTS);
        }
        if requested == 0 {
            return 0;
        }
        match memory.try_reserve(MemoryClass::Executor, bytes) {
            Ok(lease) => {
                self.funnel_memory = Some(lease);
                requested
            }
            Err(_) => 0,
        }
    }

    pub(super) fn release_funnel_slots(&mut self) {
        let desired = self.funnel_cohort_count();
        let Some(lease) = &mut self.funnel_memory else {
            return;
        };
        let Some(bytes) = u64::try_from(cohort_capacity_charge())
            .ok()
            .and_then(|unit| {
                u64::try_from(desired)
                    .ok()
                    .and_then(|count| count.checked_mul(unit))
            })
        else {
            return;
        };
        if bytes < lease.bytes() {
            let _ = lease.try_resize(bytes);
        }
    }
}

impl Job {
    /// Creates a job with all pipeline stages pending
    #[must_use]
    pub fn new(label: impl Into<String>) -> Self {
        Self::from_parts(label.into(), None, Arc::default())
    }

    /// Creates a job whose snapshots observe the supplied shared admission budget
    ///
    /// Workers must use this same budget for the observations to describe their allocations
    #[must_use]
    pub fn with_memory_budget(label: impl Into<String>, memory: &MemoryBudget) -> Self {
        Self::from_parts(label.into(), Some(memory.clone()), Arc::default())
    }

    /// Returns the live budget shared by this job and its workers, when configured
    #[must_use]
    pub fn memory_budget(&self) -> Option<&MemoryBudget> {
        self.inner.memory.as_ref()
    }

    /// Start an independent phase ledger sharing the parent budget and cancellation
    ///
    /// A cancellation requested by any child applies to the whole investigation
    #[must_use]
    pub fn child(&self, label: impl Into<String>) -> Self {
        Self::from_parts(
            label.into(),
            self.inner.memory.clone(),
            Arc::clone(&self.inner.cancel_requested),
        )
    }

    fn from_parts(
        label: String,
        memory: Option<MemoryBudget>,
        cancel_requested: Arc<AtomicBool>,
    ) -> Self {
        let created_at = Instant::now();
        let snapshot = JobSnapshot {
            label,
            created_at_unix_ms: unix_time_millis(),
            elapsed_ms: 0,
            current_phase: None,
            phases: Phase::ALL.into_iter().map(PhaseSnapshot::pending).collect(),
            counters: Counter::ALL
                .into_iter()
                .map(|counter| (counter, 0))
                .collect(),
            cache_fallbacks: CacheFallbackSummary::default(),
            recovery_transitions: RecoveryTransitionSummary::default(),
            memory_admission: None,
            cancel_requested: false,
        };

        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    snapshot,
                    created_at,
                    elapsed_base_ms: 0,
                    phase_started_at: BTreeMap::new(),
                    work: WorkLedger::default(),
                    funnel_memory: None,
                }),
                cancel_requested,
                memory,
            }),
            work: None,
        }
    }

    /// Starts a stage with an optional known work count
    ///
    /// Open-ended discovery stages should pass `None`, which keeps the estimate unknown
    /// instead of presenting a guessed completion time
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] when a worker previously panicked while holding
    /// the state lock, or [`JobError::PhaseAlreadyStarted`] when this stage is not pending
    pub fn start(&self, phase: Phase, total: Option<u64>) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        let phase_snapshot = find_phase_mut(&mut state.snapshot.phases, phase)
            .ok_or(JobError::PhaseAlreadyStarted(phase))?;
        if phase_snapshot.state != PhaseState::Pending {
            return Err(JobError::PhaseAlreadyStarted(phase));
        }

        phase_snapshot.state = PhaseState::InProgress;
        phase_snapshot.total = total;
        phase_snapshot.message = None;
        phase_snapshot.refresh_measurements();

        // Only one start instant is kept because each phase describes one pipeline pass
        state.phase_started_at.insert(phase, Instant::now());
        state.snapshot.current_phase = Some(phase);
        drop(state);
        Ok(())
    }

    /// Adds observed work to an active stage
    ///
    /// A known total bounds the displayed percentage, while `completed` retains the exact
    /// number observed if work expands during execution
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`], [`JobError::PhaseNotInProgress`], or
    /// [`JobError::PhaseOverflow`] when the update cannot be recorded
    pub fn advance(&self, phase: Phase, amount: u64) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.advance(&mut state, phase, amount);
        }
        state
            .work
            .check_phase(&state.snapshot, None, phase, amount)?;
        let phase_snapshot = find_phase_mut(&mut state.snapshot.phases, phase)
            .ok_or(JobError::PhaseNotInProgress(phase))?;
        if phase_snapshot.state != PhaseState::InProgress {
            return Err(JobError::PhaseNotInProgress(phase));
        }

        phase_snapshot.completed = next_phase_value(phase_snapshot.completed, phase, amount)?;
        phase_snapshot.refresh_measurements();
        drop(state);
        Ok(())
    }

    /// Replaces the observed work count for an active stage with an absolute value
    ///
    /// Replayed cache work can report the same cumulative value again without incrementing it
    /// a second time
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] or [`JobError::PhaseNotInProgress`] when the stage
    /// is not active
    pub fn set_completed(&self, phase: Phase, completed: u64) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.set_completed(&mut state, phase, completed);
        }
        state.work.check_base_phase_replacement(phase, completed)?;
        let phase_snapshot = find_phase_mut(&mut state.snapshot.phases, phase)
            .ok_or(JobError::PhaseNotInProgress(phase))?;
        if phase_snapshot.state != PhaseState::InProgress {
            return Err(JobError::PhaseNotInProgress(phase));
        }

        phase_snapshot.completed = completed;
        phase_snapshot.refresh_measurements();
        drop(state);
        Ok(())
    }

    /// Replaces the detail message for an active stage
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] or [`JobError::PhaseNotInProgress`] when the stage
    /// is not active
    pub fn set_current(&self, phase: Phase, message: impl Into<String>) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        {
            let phase_snapshot = find_phase_mut(&mut state.snapshot.phases, phase)
                .ok_or(JobError::PhaseNotInProgress(phase))?;
            if phase_snapshot.state != PhaseState::InProgress {
                return Err(JobError::PhaseNotInProgress(phase));
            }

            phase_snapshot.message = Some(message.into());
        }

        // Overlapping work can make the most recently updated phase differ from the last one started
        state.snapshot.current_phase = Some(phase);
        drop(state);
        Ok(())
    }

    /// Adds work to a cumulative typed counter
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] or [`JobError::CounterOverflow`] when the value
    /// cannot be recorded
    pub fn increment(&self, counter: Counter, amount: u64) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.increment(&mut state, counter, amount);
        }
        state
            .work
            .check_counter(&state.snapshot, None, counter, amount)?;
        let current = state
            .snapshot
            .counters
            .get(&counter)
            .copied()
            .unwrap_or_default();
        let next = next_counter_value(current, counter, amount)?;
        state.snapshot.counters.insert(counter, next);
        drop(state);
        Ok(())
    }

    /// Records a typed cumulative counter and active phase work as one update
    ///
    /// The global counter always advances, while phase work changes only if the phase is active
    /// Standalone library work does not start or finish a phase
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`], [`JobError::CounterOverflow`], or
    /// [`JobError::PhaseOverflow`] when the update cannot be recorded without partial changes
    pub fn record_work(&self, phase: Phase, counter: Counter, amount: u64) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.record_work(&mut state, phase, counter, amount);
        }
        state
            .work
            .check_counter(&state.snapshot, None, counter, amount)?;
        if state
            .snapshot
            .phase(phase)
            .is_some_and(|entry| entry.state == PhaseState::InProgress)
        {
            state
                .work
                .check_phase(&state.snapshot, None, phase, amount)?;
        }
        let JobSnapshot {
            counters,
            current_phase,
            phases,
            ..
        } = &mut state.snapshot;
        let phase_snapshot = find_phase_mut(phases, phase);
        let next_completed = phase_snapshot
            .as_deref()
            .filter(|snapshot| snapshot.state == PhaseState::InProgress)
            .map(|snapshot| next_phase_value(snapshot.completed, phase, amount))
            .transpose()?;
        let current_counter = counters.get(&counter).copied().unwrap_or_default();
        let next_counter = next_counter_value(current_counter, counter, amount)?;

        // Validate both totals before mutating so overflow cannot split the measurements
        counters.insert(counter, next_counter);
        if let (Some(phase_snapshot), Some(next_completed)) = (phase_snapshot, next_completed) {
            phase_snapshot.completed = next_completed;
            phase_snapshot.refresh_measurements();

            // Overlapping work can make this the most recently visible phase
            *current_phase = Some(phase);
        }
        drop(state);
        Ok(())
    }

    /// Records a bounded cache fallback without retaining cache keys or recovered bytes
    ///
    /// The detail describes the failure without source names, cache keys, or recovered data
    ///
    /// The sample is escaped and truncated before the shared job lock is acquired. Repeated
    /// events are grouped by stage and kind, and the lexicographically smallest sample is kept
    /// so concurrent updates produce stable snapshots
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] when a worker panicked while holding the job state
    pub fn record_cache_fallback(
        &self,
        cache_stage: CacheStage,
        kind: CacheFallbackKind,
        sample_detail: fmt::Arguments<'_>,
    ) -> Result<(), JobError> {
        let sample_detail = bounded_escaped_sample(sample_detail);
        let mut state = self.lock_state()?;
        state
            .snapshot
            .cache_fallbacks
            .record(cache_stage, kind, sample_detail);
        drop(state);
        Ok(())
    }

    /// Records one bounded recovery transition without retaining candidate bytes
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] if shared state cannot be accessed
    pub fn record_recovery_transition(&self, event: RecoveryTransition) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.record_transition(&mut state, event);
        }
        state.snapshot.recovery_transitions.record(event);
        drop(state);
        Ok(())
    }

    /// Associates source-backed session inputs with one bounded cohort funnel
    ///
    /// # Errors
    /// Returns an error when shared job state cannot be accessed
    pub fn register_recovery_cohort(
        &self,
        registration: RecoveryFunnelRegistration<'_>,
    ) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.register_cohort(&mut state, registration);
        }
        if !state
            .snapshot
            .recovery_transitions
            .has_funnel_cohort(registration.identity)
        {
            let required = state.funnel_cohort_count().saturating_add(1);
            if state.ensure_funnel_slots(self.inner.memory.as_ref(), required) < required {
                let reason = if required > MAX_FUNNEL_COHORTS {
                    FunnelOmissionReason::CohortLimit
                } else {
                    FunnelOmissionReason::MemoryAdmission
                };
                state
                    .snapshot
                    .recovery_transitions
                    .omit_funnel_registration(reason);
                return Ok(());
            }
        }
        state
            .snapshot
            .recovery_transitions
            .register_cohort(registration);
        drop(state);
        Ok(())
    }

    /// Attributes a candidate outcome to its known source cohorts
    ///
    /// # Errors
    /// Returns an error when shared job state cannot be accessed
    pub fn record_recovery_funnel_candidate(
        &self,
        event: RecoveryFunnelEvent<'_>,
    ) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.record_funnel_candidate(&mut state, event);
        }
        state
            .snapshot
            .recovery_transitions
            .record_funnel_candidate(event);
        drop(state);
        Ok(())
    }

    /// Records a discovery outcome for the exact cohort whose report produced it
    ///
    /// # Errors
    /// Returns an error when shared job state cannot be accessed
    pub fn record_recovery_funnel_cohort_candidate(
        &self,
        identity: RecoveryFunnelIdentity,
        transition_stage: RecoveryTransitionStage,
        outcome: RecoveryTransitionOutcome,
        candidate: RecoveryCandidateSample,
    ) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        if let Some(work) = &self.work {
            return work.record_funnel_cohort_candidate(
                &mut state,
                identity,
                transition_stage,
                outcome,
                candidate,
            );
        }
        state
            .snapshot
            .recovery_transitions
            .record_funnel_cohort_candidate(identity, transition_stage, outcome, candidate);
        drop(state);
        Ok(())
    }

    /// Records the final outcome for a stage
    ///
    /// A skipped stage may finish while pending; other outcomes require a running stage
    ///
    /// # Errors
    /// Returns [`JobError::LockPoisoned`] or [`JobError::PhaseNotInProgress`] when the
    /// outcome cannot be applied
    pub fn finish(&self, phase: Phase, outcome: PhaseOutcome) -> Result<(), JobError> {
        let mut state = self.lock_state()?;
        let current_state = state
            .snapshot
            .phase(phase)
            .map(|phase_snapshot| phase_snapshot.state)
            .ok_or(JobError::PhaseNotInProgress(phase))?;
        let can_finish = current_state == PhaseState::InProgress
            || (outcome == PhaseOutcome::Skipped && current_state == PhaseState::Pending);
        if !can_finish {
            return Err(JobError::PhaseNotInProgress(phase));
        }

        // Remove the runtime clock before borrowing the public snapshot for mutation
        let elapsed_ms = state
            .phase_started_at
            .remove(&phase)
            .map(|started_at| duration_millis(started_at.elapsed()));
        let phase_snapshot = find_phase_mut(&mut state.snapshot.phases, phase)
            .ok_or(JobError::PhaseNotInProgress(phase))?;
        phase_snapshot.state = match outcome {
            PhaseOutcome::Completed => PhaseState::Completed,
            PhaseOutcome::Failed => PhaseState::Failed,
            PhaseOutcome::Cancelled => PhaseState::Cancelled,
            PhaseOutcome::Skipped => PhaseState::Skipped,
        };

        // A skipped stage has no clock entry, and completed stages freeze their elapsed time
        if let Some(elapsed_ms) = elapsed_ms {
            phase_snapshot.elapsed_ms = phase_snapshot.elapsed_ms.saturating_add(elapsed_ms);
        }
        phase_snapshot.refresh_measurements();
        drop(state);
        Ok(())
    }

    /// Requests cooperative cancellation for every clone of this job handle
    pub fn request_cancel(&self) {
        self.inner.cancel_requested.store(true, Ordering::Release);
    }

    /// Reports whether cooperative cancellation has been requested
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancel_requested.load(Ordering::Acquire)
    }

    /// Stops a worker at its next cancellation check when cancellation was requested
    ///
    /// # Errors
    /// Returns [`JobError::Cancelled`] when cancellation was requested
    pub fn check_cancelled(&self) -> Result<(), JobError> {
        if self.is_cancelled() {
            return Err(JobError::Cancelled);
        }
        Ok(())
    }

    pub(super) fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, State>, JobError> {
        self.inner.state.lock().map_err(|_| JobError::LockPoisoned)
    }

    pub(super) fn with_memory_observation(
        &self,
        mut snapshot: JobSnapshot,
    ) -> Result<JobSnapshot, JobError> {
        // Read the budget after releasing the job lock so observation cannot block worker updates
        snapshot.memory_admission = self
            .inner
            .memory
            .as_ref()
            .map(MemoryBudget::snapshot)
            .transpose()
            .map_err(JobError::Memory)?;
        Ok(snapshot)
    }
}

pub(super) fn find_phase_mut(
    phases: &mut [PhaseSnapshot],
    phase: Phase,
) -> Option<&mut PhaseSnapshot> {
    phases.iter_mut().find(|snapshot| snapshot.phase == phase)
}

pub(super) fn next_phase_value(current: u64, phase: Phase, amount: u64) -> Result<u64, JobError> {
    current
        .checked_add(amount)
        .ok_or(JobError::PhaseOverflow(phase))
}

pub(super) fn next_counter_value(
    current: u64,
    counter: Counter,
    amount: u64,
) -> Result<u64, JobError> {
    current
        .checked_add(amount)
        .ok_or(JobError::CounterOverflow(counter))
}

pub(super) fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, duration_millis)
}
