//! Evidence-backed passive and bounded active wireless policy assessment

#![forbid(unsafe_code)]

mod active;
mod catalog;
mod error;
mod evaluate;
mod model;
mod policy;

pub use active::{ActiveCheckObservation, ActiveCheckObservationInput, ActiveCheckOutcome};
pub use catalog::{RiskClass, WirelessCheckDescriptor, active_catalog, active_descriptor};
pub use error::AuditError;
pub use evaluate::{assess, assess_with_active, passive_coverage};
pub use model::{Assessment, Coverage, CoverageStatus, Exposure, Finding, Severity, Verdict};
pub use policy::{PmfRequirement, WirelessNetworkPolicy, WirelessPolicy};
