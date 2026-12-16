//! ARP and IPv6 NDP neighbor/router discovery CLI arguments

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use clap::{Args, Subcommand};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    parsers::{absolute_helper, interface_selector, ipv4_address, mac_address},
    root::SessionArgs,
};

/// Supported bounded ARP operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum ArpCommand {
    /// Send one ARP request and correlate observed replies
    Probe(ArpProbeArgs),
    /// Send one VLAN-tagged ARP claim followed by an exact legitimate-binding restoration
    TaggedAssess(TaggedArpArgs),
    /// Run the fixed ARP redirection self-test in an isolated lab
    Lab(ArpLabArgs),
}

/// Trusted helper selection and one finite isolated-lab deadline
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ArpLabArgs {
    /// Absolute path to the trusted helper when it is not beside this program
    #[arg(long, value_name = "PATH", value_parser = absolute_helper)]
    pub helper: Option<PathBuf>,

    /// Maximum complete lab time in milliseconds
    #[arg(long, default_value_t = 10_000, value_parser = clap::value_parser!(u64).range(1..=l2_active::MAX_TIMEOUT.as_secs() * 1_000))]
    pub timeout_ms: u64,
}

/// Explicit scope and finite receive limits for one ARP probe
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ArpProbeArgs {
    /// Explicit interface carrying the probe
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// One target IPv4 address on the selected interface's network
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub target: Ipv4Addr,

    /// Select one IPv4 address assigned to the interface when needed
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,

    /// Compare observed sender MAC addresses with this expected identity
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_mac: Option<MacAddress>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// One directed tagged ARP claim and mandatory exact restoration
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct TaggedArpArgs {
    /// Dedicated non-VLAN interface carrying the explicitly tagged sequence
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Known legitimate Ethernet owner restored after the assessment claim
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub legitimate_owner_mac: MacAddress,

    /// One directly connected neighbor receiving both directed ARP replies
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub target_mac: MacAddress,

    /// On-link IPv4 binding temporarily named by the assessor and then restored
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub claimed_ip: Ipv4Addr,

    /// On-link IPv4 address of the selected neighbor
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub target_ip: Ipv4Addr,

    /// Explicit IEEE 802.1Q VLAN identifier carried by both frames
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan: u16,

    /// Acknowledge the temporary directed ARP binding claim
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_tagged_arp: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported bounded IPv6 neighbor and router discovery operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum NdpCommand {
    /// Send one neighbor solicitation and collect advertisements
    Probe(NdpProbeArgs),
    /// Send one IPv6 Router Solicitation and collect Router Advertisements
    RouterProbe(RouterProbeArgs),
    /// Send standard and extension-header Router Advertisements followed by withdrawal
    RaGuardAssess(RaGuardArgs),
    /// Send one directed Neighbor Advertisement override followed by restoration
    OverrideAssess(NeighborOverrideArgs),
}

/// One explicit IPv6 target and optional selected source
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct NdpProbeArgs {
    /// Explicit interface carrying the solicitation
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// One IPv6 neighbor on this interface; global targets require a direct route
    #[arg(long, value_name = "IPV6")]
    pub target: Ipv6Addr,

    /// Select an assigned IPv6 source when needed
    #[arg(long, value_name = "IPV6")]
    pub source_ip: Option<Ipv6Addr>,

    /// Compare observed target MAC addresses with this expected identity
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_mac: Option<MacAddress>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// One directed Neighbor Advertisement override and mandatory restoration
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct NeighborOverrideArgs {
    /// Dedicated interface whose MAC is used only for the assessment claim
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Controlled neighbor receiving both directed advertisements
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub observer_mac: MacAddress,

    /// Controlled neighbor IPv6 address receiving both advertisements
    #[arg(long, value_name = "IPV6")]
    pub observer_ip: Ipv6Addr,

    /// Selected on-link prefix length
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=128))]
    pub prefix_len: u8,

    /// Explicitly owned target IPv6 address temporarily claimed and restored
    #[arg(long, value_name = "IPV6")]
    pub target_ip: Ipv6Addr,

    /// Known legitimate Ethernet owner restored after the claim
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub legitimate_owner_mac: MacAddress,

    /// Acknowledge the temporary directed NDP binding claim
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_neighbor_override: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// One finite Router Advertisement Guard parser assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct RaGuardArgs {
    /// Dedicated interface carrying the Router Advertisement sequence
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Assigned link-local IPv6 source; required when more than one is available
    #[arg(long, value_name = "IPV6")]
    pub source_ip: Option<Ipv6Addr>,

    /// Network-aligned non-link-local prefix advertised during the assessment
    #[arg(long, value_name = "IPV6")]
    pub prefix: Ipv6Addr,

    /// Advertised prefix length
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=128))]
    pub prefix_len: u8,

    /// Active Router Lifetime in seconds before the mandatory withdrawal
    #[arg(long, default_value_t = 30)]
    pub router_lifetime_seconds: u16,

    /// Active prefix Valid Lifetime in seconds before the mandatory withdrawal
    #[arg(long, default_value_t = 60)]
    pub valid_lifetime_seconds: u32,

    /// Active prefix Preferred Lifetime in seconds
    #[arg(long, default_value_t = 30)]
    pub preferred_lifetime_seconds: u32,

    /// Acknowledge that Router Advertisements may temporarily affect attached hosts
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_ra_guard: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Link-local IPv6 router discovery arguments
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct RouterProbeArgs {
    /// Explicit interface carrying the Router Solicitation
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Select a specific link-local IPv6 source when multiple exist
    #[arg(long, value_name = "IPV6")]
    pub source_ip: Option<Ipv6Addr>,

    /// Compare responding router MAC addresses with this allowlist; repeat for multiple routers
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_router: Vec<MacAddress>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}
