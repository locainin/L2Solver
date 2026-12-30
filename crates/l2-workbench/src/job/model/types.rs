//! Pipeline phases, typed counters, serializable snapshots, and job progress errors

use crate::job::{
    MemoryError, MemorySnapshot, cache_fallback::CacheFallbackSummary,
    recovery_transition::RecoveryTransitionSummary,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

// Short samples swing too much to support a useful ETA
const MINIMUM_ETA_SAMPLE_MS: u64 = 1_000;

/// One named stage in the recovery pipeline
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Input checks and recovery setup
    Preparation,
    /// Input bytes and metadata are loaded
    Ingestion,
    /// Protocol and packet reconstruction runs
    Reconstruction,
    /// Native file formats are extracted
    NativeExtraction,
    /// Framing and record candidates are discovered
    FramingRecordDiscovery,
    /// Candidate transformations are discovered
    TransformDiscovery,
    /// Candidate results are assembled and validated
    AssemblyValidation,
    /// Validated containers are expanded
    Expansion,
    /// Reports are generated
    Reports,
    /// Results are committed to their destination
    Publication,
}

impl Phase {
    pub(super) const ALL: [Self; 10] = [
        Self::Preparation,
        Self::Ingestion,
        Self::Reconstruction,
        Self::NativeExtraction,
        Self::FramingRecordDiscovery,
        Self::TransformDiscovery,
        Self::AssemblyValidation,
        Self::Expansion,
        Self::Reports,
        Self::Publication,
    ];

    /// Returns the short display name used by text renderers
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Preparation => "preparation",
            Self::Ingestion => "ingestion",
            Self::Reconstruction => "reconstruction",
            Self::NativeExtraction => "native extraction",
            Self::FramingRecordDiscovery => "framing and record discovery",
            Self::TransformDiscovery => "transform discovery",
            Self::AssemblyValidation => "assembly and validation",
            Self::Expansion => "expansion",
            Self::Reports => "reports",
            Self::Publication => "publication",
        }
    }
}

/// A measurable quantity collected while recovery runs
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum Counter {
    /// Input files examined
    Files,
    /// Bytes read or written
    Bytes,
    /// Source and manifest bytes actually returned by reads during this invocation
    SourceReadBytes,
    /// Source read bytes observed in earlier invocations of the restored job
    PriorSourceReadBytes,
    /// Packet records indexed during a fresh capture ingestion
    ///
    /// Reusing a cached index does not add packet work
    Packets,
    /// Flows reconstructed
    Flows,
    /// Cohorts grouped
    Cohorts,
    /// Candidate work items examined
    CandidatesExamined,
    /// Candidate work items rejected
    CandidatesRejected,
    /// Validated artifact objects committed by one Case recovery or source-analysis pass
    ///
    /// Objects are unique within that pass; separate passes may count the same bytes again
    ValidatedArtifacts,
    /// Archive member entries retained by one Case recovery or source-analysis pass
    ///
    /// Different entries count separately even when they contain the same bytes
    ExpandedMembers,
    /// Results reused from the persistent cache
    CacheHits,
    /// Results computed without a persistent cache entry
    CacheMisses,
    /// Strictly parsed records in committed record assemblies
    ///
    /// Failed or rolled-back assemblies do not add record work
    Records,
    /// Record input applications recorded by committed strict-parser receipts
    ///
    /// The same frame can count more than once when different schemas are tried
    RecordInputApplications,
    /// Transformations discovered
    Transforms,
    /// Reports written
    Reports,
}

impl Counter {
    pub(super) const ALL: [Self; 17] = [
        Self::Files,
        Self::Bytes,
        Self::SourceReadBytes,
        Self::PriorSourceReadBytes,
        Self::Packets,
        Self::Flows,
        Self::Cohorts,
        Self::CandidatesExamined,
        Self::CandidatesRejected,
        Self::ValidatedArtifacts,
        Self::ExpandedMembers,
        Self::CacheHits,
        Self::CacheMisses,
        Self::Records,
        Self::RecordInputApplications,
        Self::Transforms,
        Self::Reports,
    ];

    /// Returns the short display name used by text renderers
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Bytes => "bytes",
            Self::SourceReadBytes => "source read bytes",
            Self::PriorSourceReadBytes => "prior source read bytes",
            Self::Packets => "packets",
            Self::Flows => "flows",
            Self::Cohorts => "cohorts",
            Self::CandidatesExamined => "candidates examined",
            Self::CandidatesRejected => "candidates rejected",
            Self::ValidatedArtifacts => "validated artifacts",
            Self::ExpandedMembers => "expanded members",
            Self::CacheHits => "cache hits",
            Self::CacheMisses => "cache misses",
            Self::Records => "records",
            Self::RecordInputApplications => "record input applications",
            Self::Transforms => "transforms",
            Self::Reports => "reports",
        }
    }
}

/// The current disposition of one recovery stage
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PhaseState {
    /// Stage has not started
    Pending,
    /// Stage is still processing work
    InProgress,
    /// Stage finished successfully
    Completed,
    /// Stage stopped after an error
    Failed,
    /// Stage stopped after a cancellation request
    Cancelled,
    /// Stage was intentionally omitted
    Skipped,
}

/// The outcome recorded when a stage stops running
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PhaseOutcome {
    /// Stage finished successfully
    Completed,
    /// Stage stopped after an error
    Failed,
    /// Stage stopped after a cancellation request
    Cancelled,
    /// Stage was intentionally omitted
    Skipped,
}

/// Serializable measurements for one recovery stage
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PhaseSnapshot {
    /// Stage represented by this entry
    pub phase: Phase,
    /// Current state of the stage
    pub state: PhaseState,
    /// Work items observed so far
    pub completed: u64,
    /// Known work item count, absent while discovery is open-ended
    pub total: Option<u64>,
    /// Most recent detail for the active stage
    pub message: Option<String>,
    /// Time spent in the stage, in milliseconds
    pub elapsed_ms: u64,
    /// Bounded progress as a whole percentage when the total is known
    pub progress_percent: Option<u8>,
    /// Measured work rate in units per second
    pub rate_per_second: Option<u64>,
    /// Estimated remaining time for bounded work after one second of measurement
    pub eta_seconds: Option<u64>,
}

impl PhaseSnapshot {
    pub(super) const fn pending(phase: Phase) -> Self {
        Self {
            phase,
            state: PhaseState::Pending,
            completed: 0,
            total: None,
            message: None,
            elapsed_ms: 0,
            progress_percent: None,
            rate_per_second: None,
            eta_seconds: None,
        }
    }

    pub(super) fn refresh_measurements(&mut self) {
        self.progress_percent = self.progress_percent();
        self.rate_per_second = self.rate_per_second();
        self.eta_seconds = self.eta_seconds();
    }

    fn progress_percent(&self) -> Option<u8> {
        let total = self.total?;
        if total == 0 {
            return Some(u8::from(self.state == PhaseState::Completed) * 100);
        }

        // Clamp the displayed percentage while preserving the exact observed count
        let completed = self.completed.min(total);
        let percent = u128::from(completed) * 100 / u128::from(total);
        Some(u8::try_from(percent).unwrap_or(100))
    }

    fn rate_per_second(&self) -> Option<u64> {
        if self.completed == 0 || self.elapsed_ms == 0 {
            return None;
        }

        // Use a wider intermediate so large jobs do not overflow during unit conversion
        let rate = u128::from(self.completed) * 1_000 / u128::from(self.elapsed_ms);
        Some(u64::try_from(rate).unwrap_or(u64::MAX))
    }

    fn eta_seconds(&self) -> Option<u64> {
        if self.state != PhaseState::InProgress {
            return None;
        }
        let total = self.total?;
        let remaining = total.saturating_sub(self.completed);

        // An ETA needs remaining work and a full second of measured progress
        if remaining == 0 || self.completed == 0 || self.elapsed_ms < MINIMUM_ETA_SAMPLE_MS {
            return None;
        }

        // Keep fractional units per second in the estimate instead of rounding the rate down
        let numerator = u128::from(remaining) * u128::from(self.elapsed_ms);
        let denominator = u128::from(self.completed) * 1_000;
        let eta = numerator.div_ceil(denominator);
        Some(u64::try_from(eta).unwrap_or(u64::MAX))
    }
}

/// Serializable view of all progress and counters for one job
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct JobSnapshot {
    /// Human-readable description of the work
    pub label: String,
    /// Wall-clock creation time as milliseconds since the Unix epoch
    pub created_at_unix_ms: u64,
    /// Monotonic elapsed job time in milliseconds
    pub elapsed_ms: u64,
    /// Most recently started stage
    pub current_phase: Option<Phase>,
    /// Ordered stage measurements
    pub phases: Vec<PhaseSnapshot>,
    /// Cumulative measurements collected by workers
    pub counters: BTreeMap<Counter, u64>,
    /// Bounded reasons cache-backed work continued without reusing an entry
    #[serde(default)]
    pub cache_fallbacks: CacheFallbackSummary,
    /// Bounded stage and outcome counts for observed recovery transitions
    #[serde(default)]
    pub recovery_transitions: RecoveryTransitionSummary,
    /// Current invocation's explicitly charged memory, excluding allocator overhead and RSS
    ///
    /// Serialized observations are never restored as live allocation state
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub memory_admission: Option<MemorySnapshot>,
    /// Whether a cooperative cancellation request has been sent
    pub cancel_requested: bool,
}

impl JobSnapshot {
    pub(super) fn snapshot_copy(&self, cohort_limit: usize, memory_limit: usize) -> Self {
        self.copy_with_transitions(
            self.recovery_transitions
                .snapshot_copy(cohort_limit, memory_limit),
        )
    }

    pub(super) fn copy_with_transitions(
        &self,
        recovery_transitions: RecoveryTransitionSummary,
    ) -> Self {
        Self {
            label: self.label.clone(),
            created_at_unix_ms: self.created_at_unix_ms,
            elapsed_ms: self.elapsed_ms,
            current_phase: self.current_phase,
            phases: self.phases.clone(),
            counters: self.counters.clone(),
            cache_fallbacks: self.cache_fallbacks.clone(),
            recovery_transitions,
            memory_admission: self.memory_admission,
            cancel_requested: self.cancel_requested,
        }
    }

    /// Check the phase topology and progress values required for a saved job snapshot
    #[must_use]
    pub fn is_valid_checkpoint(&self) -> bool {
        // Restoration needs exactly one entry for every known phase
        self.phases.len() == Phase::ALL.len()
            && Phase::ALL.iter().all(|phase| {
                self.phases
                    .iter()
                    .filter(|entry| entry.phase == *phase)
                    .count()
                    == 1
            })
            && self
                .phases
                .iter()
                .all(|phase| phase.progress_percent.is_none_or(|percent| percent <= 100))
    }

    /// Finds the recorded measurements for one stage
    #[must_use]
    pub fn phase(&self, phase: Phase) -> Option<&PhaseSnapshot> {
        self.phases.iter().find(|snapshot| snapshot.phase == phase)
    }
}

/// Errors returned when a progress update cannot be applied
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum JobError {
    /// The shared memory observer could not read its live admission state
    Memory(MemoryError),
    /// Shared job state was poisoned by a panicking worker
    LockPoisoned,
    /// Requested phase has already started or finished
    PhaseAlreadyStarted(Phase),
    /// Requested phase is not currently running
    PhaseNotInProgress(Phase),
    /// A cumulative counter would overflow its stored value
    CounterOverflow(Counter),
    /// A phase work count would overflow its stored value
    PhaseOverflow(Phase),
    /// Checkpoint preparation conflicts with other pipeline or scoped work
    RestoreAfterStart,
    /// Saved phase topology or progress cannot form a valid checkpoint
    InvalidCheckpoint,
    /// A work scope must have a lowercase SHA-256 identity
    InvalidWorkIdentity,
    /// The same work identity is already owned by an active handle
    WorkAlreadyActive,
    /// The operation requires a scoped work handle
    WorkScopeRequired,
    /// A saved contribution has a different identity or an unsupported format
    InvalidWorkSnapshot,
    /// Cooperative cancellation was requested
    Cancelled,
}

impl fmt::Display for JobError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(error) => write!(formatter, "job memory observation failed: {error}"),
            Self::LockPoisoned => formatter.write_str("job state lock is poisoned"),
            Self::PhaseAlreadyStarted(phase) => {
                write!(formatter, "{} phase has already started", phase.label())
            }
            Self::PhaseNotInProgress(phase) => {
                write!(formatter, "{} phase is not in progress", phase.label())
            }
            Self::CounterOverflow(counter) => {
                write!(formatter, "{} counter overflowed", counter.label())
            }
            Self::PhaseOverflow(phase) => {
                write!(formatter, "{} phase count overflowed", phase.label())
            }
            Self::RestoreAfterStart => formatter
                .write_str("job checkpoint cannot be prepared after other live work started"),
            Self::InvalidCheckpoint => {
                formatter.write_str("job checkpoint has invalid phase topology or progress")
            }
            Self::Cancelled => formatter.write_str("job cancellation was requested"),
            Self::InvalidWorkIdentity => {
                formatter.write_str("work identity must be a SHA-256 digest")
            }
            Self::WorkAlreadyActive => formatter.write_str("work identity is already active"),
            Self::WorkScopeRequired => formatter.write_str("a scoped work handle is required"),
            Self::InvalidWorkSnapshot => {
                formatter.write_str("work snapshot is incompatible with this scope")
            }
        }
    }
}

impl std::error::Error for JobError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Memory(error) => Some(error),
            _ => None,
        }
    }
}
