//! Checked Linux interface selection and bounded active packet I/O

mod admission;
mod capability;
mod discovery;
mod selector;
mod vlan;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/child_mode.rs"]
mod child_mode;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/exact_child.rs"]
mod exact_child;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/fixtures.rs"]
mod test_fixtures;

/// Hardware and driver capabilities for one selected Ethernet interface
pub mod ethernet_capabilities;

/// Checked IPv6 source discovery and NDP preparation
#[cfg(target_os = "linux")]
pub mod ndp;

#[cfg(target_os = "linux")]
mod pin;

#[cfg(target_os = "linux")]
mod netlink;

#[cfg(target_os = "linux")]
mod route;

#[cfg(target_os = "linux")]
mod packet;

#[cfg(target_os = "linux")]
mod direct;

#[cfg(target_os = "linux")]
mod filter;

#[cfg(target_os = "linux")]
mod listen;

#[cfg(target_os = "linux")]
mod wire;

#[cfg(target_os = "linux")]
mod channel;

#[cfg(target_os = "linux")]
mod buffer;

#[cfg(target_os = "linux")]
mod deadline;

#[cfg(target_os = "linux")]
mod intent;

#[cfg(target_os = "linux")]
mod privileges;

#[cfg(target_os = "linux")]
mod reaper;

#[cfg(target_os = "linux")]
mod worker;

#[cfg(target_os = "linux")]
mod client;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use capability::extended_linux_tags;

#[cfg(target_os = "linux")]
pub use client::{ExtendedPlan, HelperLink};

#[cfg(target_os = "linux")]
pub use intent::ActiveAssessmentAcknowledgement;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use worker::run_helper;

pub use admission::{select_arp_source, select_ipv4_source};
pub use capability::EXTENDED_LINUX_CAPABILITIES;
pub use discovery::{
    InterfaceInfo, Ipv4Assignment, Ipv6PrefixAssignment, discover, discover_until,
};
pub use selector::InterfaceSelector;
pub use vlan::{VlanInfo, VlanProtocol, VlanScopeChanged};

pub(crate) fn invalid_data(
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
}

pub(crate) fn invalid_input(
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
}
