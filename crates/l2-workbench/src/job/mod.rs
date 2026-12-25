//! Shared progress and cancellation state for one recovery job

pub mod cache;
pub mod checkpoint_bytes;
pub mod checkpoint_relational_output;

mod bounded_serde;
mod cache_fallback;
mod json_memory;
mod memory;
mod model;
mod recovery_transition;
mod resource_plan;

pub use cache_fallback::{
    CacheFallbackKind, CacheFallbackRecord, CacheFallbackSummary, CacheStage,
};
pub use json_memory::{JsonMemoryAdmission, JsonMemoryError, admit_json};
pub(crate) use memory::LeaseAllocError;
pub use memory::{
    BufferedCase, BufferedCaseSnapshot, CgroupMemoryEvents, CgroupMemorySnapshot, MemoryBudget,
    MemoryClass, MemoryError, MemoryLease, MemorySnapshot, MemoryWorkingSet, ProcessWorkingSet,
    SystemMemorySnapshot, WorkingSetSnapshot,
};
pub use model::{
    Counter, Job, JobError, JobSnapshot, Phase, PhaseOutcome, PhaseSnapshot, PhaseState,
    WorkSnapshot,
};

pub use recovery_transition::{
    MAX_RECOVERY_FUNNEL_INPUTS, RecoveryArtifactSample, RecoveryCandidateSample,
    RecoveryCohortReason, RecoveryCohortSample, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
    RecoveryPublicationSample, RecoveryPublicationSourceBasis, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionRecord, RecoveryTransitionSample,
    RecoveryTransitionSourceRange, RecoveryTransitionStage, RecoveryTransitionSummary,
};

pub(super) use bounded_serde::{deserialize_bounded_unique_vec, deserialize_bounded_vec};
pub use resource_plan::{
    HostCapacity, InputSize, ObjectLimitMode, ResourceLimits, ResourcePlan, ResourcePlanError,
    workspace_capacity,
};
