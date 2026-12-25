//! DNS header observations and bounded capture-order correlations

mod model;
mod tracker;

pub use model::{DnsAddressUse, DnsObservation, DnsResponseMatch};
pub use tracker::DnsTracker;
