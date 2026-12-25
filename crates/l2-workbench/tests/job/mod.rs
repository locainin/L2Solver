use crate::support::TestResult;
use l2_workbench::job::{Counter, Job, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseState};

mod cache;
mod cache_fallback;
mod checkpoint_bytes;
mod checkpoint_relational_output;
mod checkpoint_validation;
mod json_memory;
mod memory;
mod memory_snapshot;
mod model;
mod phase_transitions;
mod recovery_funnel_attribution;
mod recovery_funnel_checkpoint;
mod recovery_funnel_memory;
mod recovery_transition;
mod work;

mod core;

use core::phase;
