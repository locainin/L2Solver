//! Bounded cohort progress based only on observed candidate transitions

mod cohort;
mod model;
mod serde;
mod state;
#[cfg(test)]
#[path = "../../../../tests/job/unit_extracted/funnel_unit.rs"]
mod tests;

pub(super) use cohort::Cohort;
pub(super) use model::FunnelOmissionReasons;
pub(in crate::job) use model::{FunnelOmissionReason, MAX_COHORTS, cohort_capacity_charge};
pub use model::{
    MAX_RECOVERY_FUNNEL_INPUTS, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
};
pub(super) use serde::bounded_cohorts;
pub(super) use state::Funnel;
