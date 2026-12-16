//! Bounded IPv6 router discovery (`ICMPv6` Type 133/134) over an active link

mod guard;
mod plan;
mod report;
mod session;
mod wire;

pub use guard::{RA_GUARD_INTERVAL, RaGuardAssessment, RaGuardPlanError};
pub use plan::{RouterPlanError, RouterProbe};
pub use report::{
    AdvertisedPrefix, RouterAdvertisement, RouterObservation, RouterPreference, RouterReport,
    RouterStatus,
};
