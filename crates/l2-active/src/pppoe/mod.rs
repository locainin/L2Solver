//! Bounded `PPPoE` Access Concentrator discovery without session establishment

mod plan;
mod report;
mod session;
mod wire;

pub use plan::{
    MAX_EXPECTED_ACCESS_CONCENTRATORS, MAX_SERVICE_NAME_LEN, PppoeDiscoveryPlanError,
    PppoeDiscoveryProbe,
};
pub use report::{
    PppoeDiscoveryObservation, PppoeDiscoveryReport, PppoeDiscoveryStatus, PppoePado,
};
