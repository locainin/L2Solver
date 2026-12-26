//! Shared recovery job handle, progress snapshots, counters, and scoped work coordination

use super::recovery_transition::{
    RecoveryCandidateSample, RecoveryFunnelEvent, RecoveryFunnelIdentity,
    RecoveryFunnelRegistration, RecoveryTransition, RecoveryTransitionOutcome,
    RecoveryTransitionStage, RecoveryTransitionSummary,
};
use std::{collections::BTreeMap, sync::Arc};

mod handle;
mod snapshots;
mod types;
#[path = "../work.rs"]
mod work;

pub use handle::Job;
use handle::{Inner, State, find_phase_mut, next_counter_value, next_phase_value};
use snapshots::reserve_funnel_snapshot;
pub use types::{Counter, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState};
pub use work::WorkSnapshot;
