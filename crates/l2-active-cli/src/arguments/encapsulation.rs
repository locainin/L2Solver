//! Encapsulation CLI arguments for Cisco ISL and VXLAN assessments

use std::net::Ipv4Addr;

use clap::{Args, Subcommand};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    parsers::{interface_selector, ipv4_address, mac_address, vxlan_mobility_source},
    root::SessionArgs,
};
use crate::observer_arguments::ObserveArgs;

/// Supported Cisco ISL observation and authenticated-canary operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum IslCommand {
    /// Collect ISL envelopes without transmitting
    Observe(ObserveArgs),
    /// Send one authenticated canary in a scoped ISL envelope and collect peer envelopes
    Assess(IslCanaryArgs),
}

/// Explicit Cisco ISL envelope scope and disruption acknowledgements
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct IslCanaryArgs {
    /// Dedicated physical interface connected to the assessed trunk
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Inner Ethernet destination controlled by the assessment operator
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub destination_mac: MacAddress,

    /// ISL VLAN identifier carried by the authenticated canary
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan: u16,

    /// Two-bit Ethernet ISL priority
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    pub priority: u8,

    /// Nonzero ISL source-port index claim
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub port_index: u16,

    /// Acknowledge that an ISL envelope will be transmitted on the selected interface
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_isl_canary: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported authenticated VXLAN data-plane operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum VxlanCommand {
    /// Send one canary or a two-through-eight-step MAC-mobility sequence
    Assess(VxlanAssessArgs),
}

/// One additional locally assigned virtual VTEP used by a mobility sequence
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VxlanMobilitySource {
    pub(super) mac: MacAddress,
    pub(super) ip: Ipv4Addr,
}

impl VxlanMobilitySource {
    /// Return the explicit virtual Ethernet identity
    #[must_use]
    pub const fn mac(self) -> MacAddress {
        self.mac
    }

    /// Return the locally assigned virtual IPv4 identity
    #[must_use]
    pub const fn ip(self) -> Ipv4Addr {
        self.ip
    }
}

/// Explicit VTEP, VNI, inner identities, and consent for one bounded assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VxlanAssessArgs {
    /// Dedicated non-VLAN interface carrying the VXLAN frames
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// IPv4 address assigned to the selected interface and used by the first step
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Ipv4Addr,

    /// Additional virtual VTEP as `MAC@IP`; repeat for a two-through-eight-step sequence
    #[arg(long, value_name = "MAC@IP", value_parser = vxlan_mobility_source)]
    pub mobility_source: Vec<VxlanMobilitySource>,

    /// Directly connected controlled VTEP Ethernet identity
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub destination_mac: MacAddress,

    /// Directly connected controlled VTEP IPv4 identity
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub destination_ip: Ipv4Addr,

    /// Nonzero 24-bit VXLAN Network Identifier
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(l2_active::vxlan::VXLAN_MAX_VNI)))]
    pub vni: u32,

    /// Controlled inner Ethernet source whose movement is assessed
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub inner_source_mac: MacAddress,

    /// Controlled inner Ethernet destination returning the authenticated canary
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub inner_destination_mac: MacAddress,

    /// Milliseconds between mobility steps; omitted for a single-step assessment
    #[arg(long, value_parser = clap::value_parser!(u64).range(10..=60_000))]
    pub interval_ms: Option<u64>,

    /// Acknowledge that VXLAN frames may affect data-plane MAC learning
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_vxlan: bool,

    /// Assert that the selected interface and all named VTEPs are controlled for this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}
