//! Bounded IPv6 router discovery (`ICMPv6` Type 133/134) over an active link

mod plan;
mod report;
mod session;
mod wire;

pub use plan::{RouterPlanError, RouterProbe};
pub use report::{
    AdvertisedPrefix, RouterAdvertisement, RouterObservation, RouterPreference, RouterReport,
    RouterStatus,
};
