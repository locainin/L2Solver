//! Bounded active `DHCPv6` discovery (RFC 8415 Solicit/Advertise)

mod plan;
mod report;
mod session;
mod wire;

pub use plan::{Dhcpv6PlanError, Dhcpv6Probe};
pub use report::{Dhcpv6Advertise, Dhcpv6Observation, Dhcpv6Report, Dhcpv6Status};
