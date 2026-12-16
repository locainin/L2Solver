//! Bounded active `DHCPv4` discovery over an explicitly selected link
//!
//! A discover asks for offers but does not request a lease or configure the host
//! Replies are untrusted network claims even when their transaction fields match

mod decode;
mod encode;
mod error;
mod load;
mod options;
mod plan;
mod release;
mod report;
mod server;
mod session;

pub use error::DhcpError;
pub use load::{
    DHCP_DISCOVER_FRAME_LEN, DHCP_DISCOVER_LOAD_INTERVAL, DHCP_DISCOVER_LOAD_MAX_CLIENTS,
    DhcpDiscoverClient, DhcpDiscoverLoadError, DhcpDiscoverLoadObservation, DhcpDiscoverLoadProbe,
    DhcpDiscoverLoadReport,
};
pub use plan::DhcpProbe;
pub use release::{DhcpReleaseError, DhcpReleaseProbe};
pub use report::{DhcpObservation, DhcpReport, DhcpStatus};
pub use server::{
    DhcpRogueServerError, DhcpRogueServerOutcome, DhcpRogueServerProbe, DhcpRogueServerReport,
    DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
};
