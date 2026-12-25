//! Bounded summaries of observed recovery transitions

pub(super) mod checkpoint;
mod digest;
mod funnel;
mod publication;
mod summary;
mod types;

pub(super) use funnel::{
    FunnelOmissionReason, MAX_COHORTS as MAX_FUNNEL_COHORTS, cohort_capacity_charge,
};
pub use funnel::{
    MAX_RECOVERY_FUNNEL_INPUTS, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
};
pub use summary::RecoveryTransitionSummary;
pub use types::{
    RecoveryArtifactSample, RecoveryCandidateSample, RecoveryCohortReason, RecoveryCohortSample,
    RecoveryPublicationSample, RecoveryPublicationSourceBasis, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionRecord, RecoveryTransitionSample,
    RecoveryTransitionSourceRange, RecoveryTransitionStage,
};
