//! Checked Linux interface selection and bounded active packet I/O

mod admission;
mod discovery;
mod selector;
mod vlan;

#[cfg(target_os = "linux")]
mod arp_lab;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/child_mode.rs"]
mod child_mode;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/exact_child.rs"]
mod exact_child;

/// Hardware and driver capabilities for one selected Ethernet interface
pub mod ethernet_capabilities;

/// Checked IPv6 source discovery and NDP preparation
#[cfg(target_os = "linux")]
pub mod ndp;

/// Bounded on-path assessment bridge backed by the isolated Linux ARP lab
#[cfg(target_os = "linux")]
pub mod onpath;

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
pub use client::HelperLink;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use worker::run_helper;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use arp_lab::run_supervisor as run_arp_lab_supervisor;

#[cfg(target_os = "linux")]
pub use arp_lab::{ArpLabCompletion, ArpLabEvidence, ArpLabReport, ArpLabRun, run_arp_lab};

#[cfg(target_os = "linux")]
pub use onpath::{
    ArpLabOutcome, ISOLATED_ARP_BACKEND, OnPathExecution, evaluate_arp_lab_outcome,
    evaluate_arp_lab_run, run_isolated_arp_check, supports_isolated_arp_check,
};

pub use admission::select_arp_source;
pub use discovery::{InterfaceInfo, Ipv4Assignment, discover, discover_until};
pub use selector::InterfaceSelector;
pub use vlan::{VlanInfo, VlanProtocol, VlanScopeChanged};
