//! Operator-facing commands for native Layer-2 assessments

#![forbid(unsafe_code)]

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/cli/fixture_assert.rs"]
mod fixture_assert;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/cli/mock_link.rs"]
mod mock_link;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/first_hop/mod.rs"]
mod first_hop_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/mpls/mod.rs"]
mod mpls_tests;

#[cfg(test)]
#[path = "../tests/observer_arguments/mod.rs"]
mod observer_argument_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/observer_session/mod.rs"]
mod observer_session_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../l2-active/tests/support/mod.rs"]
mod test_support;

mod arguments;
#[cfg(target_os = "linux")]
mod arp_lab;
#[cfg(target_os = "linux")]
mod arp_lab_output;
#[cfg(target_os = "linux")]
mod arp_output;
#[cfg(target_os = "linux")]
mod canary_assess;
#[cfg(target_os = "linux")]
mod canary_output;
mod capabilities;
#[cfg(target_os = "linux")]
mod dhcp_output;
mod dhcp_probe;
#[cfg(target_os = "linux")]
mod dhcpv6_output;
mod dhcpv6_probe;
#[cfg(target_os = "linux")]
mod dot1x_output;
mod dot1x_probe;
mod error;
mod ethernet_view;
mod execution;
#[cfg(target_os = "linux")]
mod first_hop_output;
mod first_hop_probe;
mod interface_capabilities;
mod interface_view;
mod isl_probe;
#[cfg(target_os = "linux")]
mod listen_output;
mod listen_probe;
#[cfg(target_os = "linux")]
mod mpls_output;
mod mpls_probe;
#[cfg(target_os = "linux")]
mod ndp_output;
mod ndp_probe;
mod observer_arguments;
#[cfg(target_os = "linux")]
mod observer_session;
mod preflight;
mod probe;
#[cfg(target_os = "linux")]
mod report_common;
#[cfg(target_os = "linux")]
mod router_output;
mod router_probe;
mod runner;
#[cfg(target_os = "linux")]
mod safe_json;
#[cfg(target_os = "linux")]
mod session_options;
mod switching_probe;
mod vlan_arguments;
mod vlan_assessment;

pub use arguments::{
    ActiveArgs, ActiveCommand, ArpCommand, ArpLabArgs, ArpProbeArgs, CanaryAssessArgs,
    CanaryCommand, CanaryExpectation, Cli, DhcpCommand, DhcpProbeArgs, Dhcpv6ProbeArgs,
    Dot1xCommand, Dot1xProbeArgs, InterfaceArgs, ListenArgs, ListenCommand, NdpCommand,
    NdpProbeArgs, OutputFormat, RouterProbeArgs, SessionArgs,
};
pub use error::{Error, write_error};
pub use execution::{ActiveOutcome, execute, execute_process};
pub use l2_io::BrokenPipeWriter;
pub use observer_arguments::{
    HsrpCommand, HsrpObserveArgs, MplsCommand, MplsObserveArgs, ObserveArgs, ObserveCommand,
    VrrpCommand, VrrpObserveArgs,
};
pub use vlan_arguments::{VlanAssessmentArgs, VlanCommand};

pub(crate) fn format_mac(bytes: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = bytes;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}
