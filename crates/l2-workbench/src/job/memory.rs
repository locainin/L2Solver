//! Shared admission for explicitly charged live memory

mod buffering;
mod helpers;
mod system;
mod working_set;

pub use helpers::LeaseAllocError;

pub use buffering::{BufferedCase, BufferedCaseSnapshot};
pub use system::{CgroupMemoryEvents, CgroupMemorySnapshot, SystemMemorySnapshot};
pub use working_set::{MemoryWorkingSet, ProcessWorkingSet, WorkingSetSnapshot};

use super::Job;
use serde::Serialize;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// A timed wait lets a job cancellation stop admission without coupling job and budget locks
const CANCELLATION_POLL: Duration = Duration::from_millis(50);

/// Class of live allocations represented by a memory lease
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryClass {
    /// Shared capture, index, and other job-wide data
    Base,
    /// Retained Case records and graph indexes
    Case,
    /// Active candidate, frontier, and expansion data
    Executor,
    /// Live cache input, decoding, and output buffers
    Cache,
    /// Data retained while publishing artifacts or evidence
    Publication,
}

/// Failure to reserve or inspect a shared live-memory budget
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryError {
    /// The requested growth cannot fit within the shared limit
    Limit {
        /// Selected aggregate byte limit
        limit: u64,
        /// Admission bytes already committed, including other working sets
        used: u64,
        /// Additional bytes requested
        requested: u64,
    },
    /// The job was cancelled before admission
    Cancelled,
    /// Capacity was still unavailable when the caller's deadline arrived
    TimedOut {
        /// Selected aggregate byte limit
        limit: u64,
        /// Admission bytes already committed at the deadline, including working sets
        used: u64,
        /// Bytes requested for the new lease
        requested: u64,
    },
    /// Another thread panicked while updating the budget
    StatePoisoned,
    /// Buffered-result telemetry cannot represent another observation
    ObservationOverflow,
    /// A working set cannot be nested inside another working set
    NestedWorkingSet,
    /// Allocation ownership cannot move between unrelated or active working sets
    IncompatibleWorkingSet,
    /// A recent kernel observation leaves insufficient room for another working set
    Pressure {
        /// Observed headroom after active reservations and the admission safety margin
        available: u64,
        /// Expected additional bytes for the proposed Case
        requested: u64,
    },
    /// Another observer is still reading the operating-system memory state
    SystemObservationBusy,
    /// The latest operating-system memory read failed
    SystemObservationUnavailable {
        /// Error category returned by the provider
        kind: io::ErrorKind,
        /// Operating-system error code, when the provider supplied one
        raw_os_error: Option<i32>,
    },
    /// The latest operating-system memory sample is too old for admission
    SystemObservationStale {
        /// Age of the sample when admission checked it
        age_ms: u64,
    },
    /// A cgroup that was observed earlier is no longer available
    SystemCgroupUnavailable,
}

impl fmt::Display for MemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit {
                limit,
                used,
                requested,
            } => write!(
                formatter,
                "memory limit {limit} bytes cannot admit {requested} bytes with {used} bytes already committed"
            ),
            Self::Cancelled => formatter.write_str("memory admission was cancelled"),
            Self::TimedOut {
                limit,
                used,
                requested,
            } => write!(
                formatter,
                "memory admission timed out requesting {requested} bytes with {used} of {limit} bytes committed"
            ),
            Self::StatePoisoned => formatter.write_str("memory admission state was poisoned"),
            Self::ObservationOverflow => formatter.write_str("memory admission telemetry overflow"),
            Self::NestedWorkingSet => {
                formatter.write_str("working-set admission requires the shared root budget")
            }
            Self::IncompatibleWorkingSet => formatter
                .write_str("memory allocation belongs to another budget or active working set"),
            Self::Pressure {
                available,
                requested,
            } => write!(
                formatter,
                "memory pressure leaves {available} bytes for a recovery worker requiring {requested} bytes"
            ),
            Self::SystemObservationBusy => {
                formatter.write_str("system memory observation is already in progress")
            }
            Self::SystemObservationUnavailable { kind, raw_os_error } => {
                write!(formatter, "system memory observation unavailable ({kind:?}")?;
                if let Some(code) = raw_os_error {
                    write!(formatter, ", OS error {code}")?;
                }
                formatter.write_str(")")
            }
            Self::SystemObservationStale { age_ms } => {
                write!(
                    formatter,
                    "system memory observation is stale ({age_ms} ms old)"
                )
            }
            Self::SystemCgroupUnavailable => {
                formatter.write_str("previously observed cgroup memory is unavailable")
            }
        }
    }
}

impl Error for MemoryError {}

/// Atomic snapshot of explicitly charged live bytes
///
/// This reports the caller's charges, not allocator overhead or process RSS
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct MemorySnapshot {
    /// Selected aggregate byte limit
    pub limit_bytes: u64,
    /// Bytes charged to all live leases
    pub used_bytes: u64,
    /// Largest aggregate live charge since the budget was created
    pub peak_bytes: u64,
    /// Number of requests immediately rejected by the limit
    pub rejected: u64,
    /// Number of fresh reservations currently waiting for capacity
    pub waiting: usize,
    /// Number of fresh reservations that reached their deadline
    pub timed_out: u64,
    /// Completed Cases waiting for ordered collection, already included in live charges
    pub buffered_cases: BufferedCaseSnapshot,
    /// Future Case capacity reserved separately from live allocation charges
    pub working_sets: WorkingSetSnapshot,
    /// Latest independently observed process and cgroup usage
    pub system: Option<SystemMemorySnapshot>,
    /// Age of the latest OS observation, which can be used to reject stale pressure data
    pub system_sample_age_ms: Option<u64>,
    /// Failed OS observations during this invocation
    pub system_observation_failures: u64,
    /// Current provider failure, kept out of persisted progress snapshots
    #[serde(skip)]
    pub system_observation_error: Option<MemoryError>,
    by_class: ClassCharges,
}

impl MemorySnapshot {
    /// Return the current live charge for one allocation class
    #[must_use]
    pub const fn used(&self, class: MemoryClass) -> u64 {
        *self.by_class.get(class)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
struct ClassCharges {
    base: u64,
    case: u64,
    executor: u64,
    cache: u64,
    publication: u64,
}

impl ClassCharges {
    const fn get(&self, class: MemoryClass) -> &u64 {
        match class {
            MemoryClass::Base => &self.base,
            MemoryClass::Case => &self.case,
            MemoryClass::Executor => &self.executor,
            MemoryClass::Cache => &self.cache,
            MemoryClass::Publication => &self.publication,
        }
    }

    const fn get_mut(&mut self, class: MemoryClass) -> &mut u64 {
        match class {
            MemoryClass::Base => &mut self.base,
            MemoryClass::Case => &mut self.case,
            MemoryClass::Executor => &mut self.executor,
            MemoryClass::Cache => &mut self.cache,
            MemoryClass::Publication => &mut self.publication,
        }
    }
}

#[derive(Debug)]
struct State {
    used: u64,
    peak: u64,
    rejected: u64,
    waiting: usize,
    timed_out: u64,
    by_class: ClassCharges,
    buffered_cases: BufferedCaseSnapshot,
    system_observation: system::ObservationState,
    system_observation_failures: u64,
    working_sets: WorkingSetSnapshot,
    scopes: BTreeMap<u64, working_set::ScopeState>,
    next_scope: u64,
}

#[derive(Debug)]
struct Shared {
    limit: u64,
    state: Mutex<State>,
    observation: Mutex<()>,
    released: Condvar,
}

/// Cloneable admission budget shared by workers in one job
///
/// Callers must reserve a conservative charge before allocating and retain the lease for the
/// lifetime of the represented data. The budget accounts only for allocations callers charge
#[derive(Clone, Debug)]
pub struct MemoryBudget {
    shared: Arc<Shared>,
    scope: Option<Arc<working_set::Scope>>,
}

impl MemoryBudget {
    /// Return whether both budgets share the same aggregate admission ledger
    #[must_use]
    pub fn same_ledger(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// Create an aggregate allowance shared by live charges and reserved future capacity
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self {
            shared: Arc::new(Shared {
                limit,
                state: Mutex::new(State {
                    used: 0,
                    peak: 0,
                    rejected: 0,
                    waiting: 0,
                    timed_out: 0,
                    by_class: ClassCharges::default(),
                    buffered_cases: BufferedCaseSnapshot::default(),
                    system_observation: system::ObservationState::default(),
                    system_observation_failures: 0,
                    working_sets: WorkingSetSnapshot::default(),
                    scopes: BTreeMap::new(),
                    next_scope: 0,
                }),
                observation: Mutex::new(()),
                released: Condvar::new(),
            }),
            scope: None,
        }
    }

    /// Try to reserve a new live charge without waiting for other workers
    ///
    /// # Errors
    /// Returns a limit error when the request cannot fit or a poisoned-state error
    pub fn try_reserve(&self, class: MemoryClass, bytes: u64) -> Result<MemoryLease, MemoryError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| MemoryError::StatePoisoned)?;
        charge(self, &mut state, class, bytes)?;
        Ok(MemoryLease {
            budget: self.clone(),
            class,
            bytes,
        })
    }

    /// Wait for a fresh reservation until a deadline while checking cancellation
    ///
    /// Call only while holding no other leases: waiting while retaining a charge can deadlock
    /// Requests larger than the entire budget fail immediately
    ///
    /// # Errors
    /// Returns a limit, cancellation, timeout, or poisoned-state error
    pub fn wait_reserve(
        &self,
        class: MemoryClass,
        bytes: u64,
        job: Option<&Job>,
        deadline: Instant,
    ) -> Result<MemoryLease, MemoryError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| MemoryError::StatePoisoned)?;
        loop {
            if job.is_some_and(Job::is_cancelled) {
                return Err(MemoryError::Cancelled);
            }
            if bytes > self.shared.limit {
                state.rejected = state.rejected.saturating_add(1);
                return Err(MemoryError::Limit {
                    limit: self.shared.limit,
                    used: state.used,
                    requested: bytes,
                });
            }
            let committed = working_set::committed_for(self, &state)?;
            if bytes <= self.shared.limit - committed {
                charge(self, &mut state, class, bytes)?;
                return Ok(MemoryLease {
                    budget: self.clone(),
                    class,
                    bytes,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.timed_out = state.timed_out.saturating_add(1);
                return Err(MemoryError::TimedOut {
                    limit: self.shared.limit,
                    used: committed,
                    requested: bytes,
                });
            }
            // The predicate is checked again after wakeups, including spurious ones
            state.waiting += 1;
            state = self
                .shared
                .released
                .wait_timeout(state, remaining.min(CANCELLATION_POLL))
                .map_err(|_| MemoryError::StatePoisoned)?
                .0;
            state.waiting -= 1;
        }
    }

    /// Read all current charges and high-water telemetry under one lock
    ///
    /// # Errors
    /// Returns an error if another thread poisoned the budget state
    pub fn snapshot(&self) -> Result<MemorySnapshot, MemoryError> {
        let state = self
            .shared
            .state
            .lock()
            .map_err(|_| MemoryError::StatePoisoned)?;
        let observation = state.system_observation.current();
        Ok(MemorySnapshot {
            limit_bytes: self.shared.limit,
            used_bytes: state.used,
            peak_bytes: state.peak,
            rejected: state.rejected,
            waiting: state.waiting,
            timed_out: state.timed_out,
            by_class: state.by_class,
            buffered_cases: state.buffered_cases,
            working_sets: state.working_sets,
            system: observation.map(|(sample, _)| sample),
            system_sample_age_ms: observation.map(|(_, observed)| {
                u64::try_from(observed.elapsed().as_millis()).unwrap_or(u64::MAX)
            }),
            system_observation_failures: state.system_observation_failures,
            system_observation_error: state.system_observation.error(),
        })
    }
}

/// One live charge released when its owner is dropped
#[derive(Debug)]
pub struct MemoryLease {
    budget: MemoryBudget,
    class: MemoryClass,
    bytes: u64,
}

impl MemoryLease {
    pub(crate) const fn budget(&self) -> &MemoryBudget {
        &self.budget
    }

    pub(crate) fn matches_budget(&self, budget: Option<&MemoryBudget>, class: MemoryClass) -> bool {
        self.class == class && budget.is_none_or(|budget| self.budget.same_ledger(budget))
    }

    pub(crate) fn try_duplicate(&self) -> Result<Self, MemoryError> {
        self.budget.try_reserve(self.class, self.bytes)
    }

    pub(crate) fn try_sibling(&self, bytes: u64) -> Result<Self, MemoryError> {
        self.budget.try_reserve(self.class, bytes)
    }

    /// Move part of this charge to another owner without changing total admission
    ///
    /// Returns `None` without changing this lease if the requested part is too large
    #[must_use]
    pub fn split_off(&mut self, bytes: u64) -> Option<Self> {
        self.bytes = self.bytes.checked_sub(bytes)?;
        // Both owners keep the original budget and working-set credit
        Some(Self {
            budget: self.budget.clone(),
            class: self.class,
            bytes,
        })
    }

    pub(crate) fn absorb(&mut self, other: Self) {
        assert!(
            self.try_absorb(other).is_ok(),
            "memory charges must share one budget and class"
        );
    }

    /// Combine charges from the same budget scope and class without new admission
    ///
    /// A mismatched charge is returned intact so its owner can keep or release it
    ///
    /// # Errors
    /// Returns the other lease if its budget scope or allocation class differs
    pub fn try_absorb(&mut self, mut other: Self) -> Result<(), Self> {
        if !self.budget.same_owner(&other.budget) || self.class != other.class {
            return Err(other);
        }
        // Both charges are already included in the same bounded aggregate
        self.bytes += other.bytes;
        other.bytes = 0;
        Ok(())
    }

    /// Return the bytes currently represented by this lease
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Return the aggregate byte limit of the underlying memory budget
    #[must_use]
    pub(crate) fn budget_limit_bytes(&self) -> u64 {
        self.budget.shared.limit
    }

    /// Resize the charge without waiting, retaining the previous charge on failure
    ///
    /// Reserve growth before allocating; release bytes only after the allocation is gone
    ///
    /// # Errors
    /// Returns a limit error when growth cannot fit or a poisoned-state error
    pub fn try_resize(&mut self, bytes: u64) -> Result<(), MemoryError> {
        let mut state = self
            .budget
            .shared
            .state
            .lock()
            .map_err(|_| MemoryError::StatePoisoned)?;
        if bytes > self.bytes {
            charge(&self.budget, &mut state, self.class, bytes - self.bytes)?;
        } else if bytes < self.bytes {
            release(&mut state, self.class, self.bytes - bytes);
            working_set::release_scope(&self.budget, &mut state, self.bytes - bytes);
            self.budget.shared.released.notify_all();
        }
        self.bytes = bytes;
        Ok(())
    }

    /// Grow to at least `minimum`, preferring `preferred` when it fits without counting a rejection
    pub(crate) fn try_grow_at_least(
        &mut self,
        minimum: u64,
        preferred: u64,
    ) -> Result<(), MemoryError> {
        if minimum <= self.bytes {
            return Ok(());
        }
        let target = preferred.max(minimum);
        let mut state = self
            .budget
            .shared
            .state
            .lock()
            .map_err(|_| MemoryError::StatePoisoned)?;
        let committed = working_set::committed_for(&self.budget, &state)?;
        let available = self.budget.shared.limit - committed;
        let extra = (target - self.bytes)
            .min(available)
            .max(minimum - self.bytes);
        charge(&self.budget, &mut state, self.class, extra)?;
        drop(state);
        self.bytes += extra;
        Ok(())
    }
}

impl Drop for MemoryLease {
    fn drop(&mut self) {
        // A poisoned budget is already unusable and must not trigger a second panic here
        if let Ok(mut state) = self.budget.shared.state.lock() {
            release(&mut state, self.class, self.bytes);
            working_set::release_scope(&self.budget, &mut state, self.bytes);
            self.budget.shared.released.notify_all();
        }
    }
}

fn charge(
    budget: &MemoryBudget,
    state: &mut State,
    class: MemoryClass,
    bytes: u64,
) -> Result<(), MemoryError> {
    let committed = working_set::committed_for(budget, state)?;
    if bytes > budget.shared.limit - committed {
        state.rejected = state.rejected.saturating_add(1);
        return Err(MemoryError::Limit {
            limit: budget.shared.limit,
            used: committed,
            requested: bytes,
        });
    }
    working_set::charge_scope(budget, state, bytes)?;
    // Each class is a subset of the aggregate, so neither addition can overflow
    state.used += bytes;
    *state.by_class.get_mut(class) += bytes;
    state.peak = state.peak.max(state.used);
    Ok(())
}

const fn release(state: &mut State, class: MemoryClass, bytes: u64) {
    // A lease releases only bytes it previously charged to this same class
    state.used -= bytes;
    *state.by_class.get_mut(class) -= bytes;
}
