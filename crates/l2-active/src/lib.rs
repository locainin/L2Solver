//! Bounded protocol operations over an explicitly selected active link

#![forbid(unsafe_code)]

#[macro_use]
mod macros;

mod arp;
pub mod canary;
mod capability;
mod cisco_snap;
pub mod dhcp;
pub mod dhcpv6;
pub mod discovery;
pub mod dot1q;
pub mod dot1x;
mod error;
pub mod first_hop;
pub mod isl;
pub mod lacp;
mod limits;
mod link;
pub mod mka;
pub mod mpls;
mod ndp;
mod neighbor;
pub mod pagp;
pub mod pppoe;
mod report;
pub mod router;
mod session;
pub mod stp;
pub mod switching;
pub mod udld;
pub mod vxlan;
mod wire;

pub use arp::{ArpObservation, ArpProbe, ArpReport, validate_ipv4_target};
pub use capability::{CapabilityId, EXTENDED_CAPABILITIES};
pub use error::{PlanError, RunError};
pub use limits::{Limits, MAX_RECEIVED_BYTES, MAX_RECEIVED_PACKETS, MAX_TIMEOUT};
pub use link::{ActiveLink, PreSendUsage, ReceiveEvent};
pub use ndp::{
    NEIGHBOR_OVERRIDE_INTERVAL, NdpObservation, NdpPlanError, NdpProbe, NdpReport,
    NeighborOverrideAssessment, NeighborOverrideError,
};
pub use neighbor::NeighborStatus;
pub use report::{RunSummary, StopReason};
