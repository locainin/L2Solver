//! Arguments for bounded receive-only first-hop observation

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroU8, NonZeroU16},
    path::PathBuf,
};

use clap::{Args, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    SessionArgs,
    arguments::{interface_selector, ipv4_address, mac_address},
};

/// Shared interface, disclosure, and limits for sensitive receive-only evidence
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ObserveArgs {
    /// Explicit interface to observe without transmitting
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Include retained candidate frame bytes, which may contain sensitive data
    #[arg(long)]
    pub include_raw: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported receive-only operations without an additional protocol filter
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum ObserveCommand {
    /// Collect bounded observations without transmitting
    Observe(ObserveArgs),
}

/// Supported bounded MPLS operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum MplsCommand {
    /// Observe MPLS stacks addressed to the selected interface
    Observe(MplsObserveArgs),
    /// Send one authenticated UDP canary beneath one or two MPLS labels
    Probe(MplsProbeArgs),
    /// Send one minimal TCP SYN beneath one or two MPLS labels
    ProbeTcpSyn(MplsTcpSynProbeArgs),
    /// Send one minimal ICMP Echo Request beneath one or two MPLS labels
    ProbeIcmpEcho(MplsIcmpEchoProbeArgs),
}

/// Scope and optional expected top label for an MPLS observation
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct MplsObserveArgs {
    /// Shared receive-only scope and limits
    #[command(flatten)]
    pub observe: ObserveArgs,

    /// Compare the top label with this operator-supplied 20-bit value
    #[arg(long, value_name = "LABEL", value_parser = clap::value_parser!(u32).range(0..=1_048_575))]
    pub expected_top_label: Option<u32>,
}

/// Explicit MPLS label stack and inner IPv4/UDP endpoints for one canary
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct MplsProbeArgs {
    /// Dedicated physical interface carrying the MPLS frame
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Directly connected unicast Ethernet destination
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub destination_mac: MacAddress,

    /// One or two ordinary MPLS labels in outer-to-inner order
    #[arg(long, value_name = "LABEL", required = true, num_args = 1..=2, value_parser = clap::value_parser!(u32).range(16..=1_048_575))]
    pub label: Vec<u32>,

    /// Select one IPv4 source assigned to the interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,

    /// Directly connected inner IPv4 destination
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub destination_ip: Ipv4Addr,

    /// Nonzero inner UDP source port
    #[arg(long, default_value_t = NonZeroU16::new(49_152).unwrap_or(NonZeroU16::MIN))]
    pub source_port: NonZeroU16,

    /// Nonzero inner UDP destination port
    #[arg(long, default_value_t = NonZeroU16::new(33_434).unwrap_or(NonZeroU16::MIN))]
    pub destination_port: NonZeroU16,

    /// Acknowledge that an MPLS-labelled frame will be transmitted
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_mpls_probe: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit MPLS label stack and inner IPv4/TCP endpoints for one SYN
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct MplsTcpSynProbeArgs {
    /// Dedicated physical interface carrying the MPLS frame
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Directly connected unicast Ethernet destination
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub destination_mac: MacAddress,
    /// One or two ordinary MPLS labels in outer-to-inner order
    #[arg(long, value_name = "LABEL", required = true, num_args = 1..=2, value_parser = clap::value_parser!(u32).range(16..=1_048_575))]
    pub label: Vec<u32>,
    /// Select one IPv4 source assigned to the interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,
    /// Directly connected inner IPv4 destination
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub destination_ip: Ipv4Addr,
    /// Nonzero inner TCP source port
    #[arg(long, default_value_t = NonZeroU16::new(49_152).unwrap_or(NonZeroU16::MIN))]
    pub source_port: NonZeroU16,
    /// Nonzero inner TCP destination port
    #[arg(long, default_value_t = NonZeroU16::new(443).unwrap_or(NonZeroU16::MIN))]
    pub destination_port: NonZeroU16,
    /// TCP initial sequence number
    #[arg(long, default_value_t = 0x666)]
    pub sequence: u32,
    /// Acknowledge that an MPLS-labelled frame will be transmitted
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_mpls_probe: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit MPLS label stack and inner IPv4 endpoints for one Echo Request
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct MplsIcmpEchoProbeArgs {
    /// Dedicated physical interface carrying the MPLS frame
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Directly connected unicast Ethernet destination
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub destination_mac: MacAddress,
    /// One or two ordinary MPLS labels in outer-to-inner order
    #[arg(long, value_name = "LABEL", required = true, num_args = 1..=2, value_parser = clap::value_parser!(u32).range(16..=1_048_575))]
    pub label: Vec<u32>,
    /// Select one IPv4 source assigned to the interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,
    /// Directly connected inner IPv4 destination
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub destination_ip: Ipv4Addr,
    /// ICMP Echo identifier
    #[arg(long, default_value_t = 0x42)]
    pub identifier: u16,
    /// ICMP Echo sequence number
    #[arg(long, default_value_t = 0x42)]
    pub sequence: u16,
    /// Acknowledge that an MPLS-labelled frame will be transmitted
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_mpls_probe: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported bounded IPv4 VRRP version 3 operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum VrrpCommand {
    /// Observe VRRP version 3 advertisements without transmitting
    Observe(VrrpObserveArgs),
    /// Send a finite typed `VRRPv3` advertisement sequence
    Advertise(VrrpAdvertiseArgs),
}

/// Scope and disclosure for an IPv4 VRRP version 3 observation
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VrrpObserveArgs {
    /// Shared receive-only scope and limits
    #[command(flatten)]
    pub observe: ObserveArgs,

    /// Observe only this nonzero virtual router identifier
    #[arg(long, value_name = "VRID")]
    pub vrid: Option<NonZeroU8>,
}

/// Explicit scope for one bounded IPv4 or IPv6 `VRRPv3` advertisement sequence
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VrrpAdvertiseArgs {
    /// Dedicated interface connected to the assessed segment
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Assigned IPv4 or link-local IPv6 source; inferred only when unambiguous
    #[arg(long, value_name = "IP")]
    pub source_ip: Option<IpAddr>,

    /// One through sixteen virtual addresses of the same family as the source
    #[arg(long, value_name = "IP", required = true, num_args = 1..=16)]
    pub virtual_ip: Vec<IpAddr>,

    /// Nonzero virtual-router identifier
    #[arg(long)]
    pub vrid: NonZeroU8,

    /// Advertised election priority
    #[arg(long, default_value_t = 100)]
    pub priority: u8,

    /// Advertised master interval in centiseconds
    #[arg(long, default_value = "100")]
    pub advertisement_interval_cs: NonZeroU16,

    /// Number of advertisements to send
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,

    /// Delay between advertisements in milliseconds
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(10..))]
    pub interval_ms: u32,

    /// Acknowledge that advertisements can affect a virtual-router election
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_vrrp_advertisement: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported bounded IPv4 HSRP version 1 operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum HsrpCommand {
    /// Observe HSRP version 1 messages without transmitting
    Observe(HsrpObserveArgs),
    /// Send three priority-255 Coup messages and classify election responses
    ClaimActive(HsrpClaimActiveArgs),
    /// Send a finite typed `HSRPv1` control advertisement sequence
    Advertise(HsrpAdvertiseArgs),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum HsrpOpcodeArg {
    Hello,
    Coup,
    Resign,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum HsrpStateArg {
    Speak,
    Standby,
    Active,
}

/// Scope and disclosure for an IPv4 HSRP version 1 observation
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct HsrpObserveArgs {
    /// Shared receive-only scope and limits
    #[command(flatten)]
    pub observe: ObserveArgs,

    /// Observe only this HSRP group number
    #[arg(long, value_name = "GROUP")]
    pub group: Option<u8>,
}

/// Explicit scope for one bounded `HSRPv1` Active-role claim
#[derive(Clone, Eq, Args, PartialEq)]
pub struct HsrpClaimActiveArgs {
    /// Dedicated physical interface connected to the assessed segment
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Virtual IPv4 address claimed by the assessed HSRP group
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub virtual_ip: Ipv4Addr,

    /// Select one IPv4 source assigned to the interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,

    /// `HSRPv1` group number
    #[arg(long, default_value_t = 0)]
    pub group: u8,

    /// Read a custom cleartext authentication field from an exact 1–8 byte file
    ///
    /// When omitted, the non-secret `cisco` protocol default is used. Custom
    /// authentication is intentionally not accepted through process arguments.
    #[arg(long, value_name = "PATH")]
    pub authentication_file: Option<PathBuf>,

    /// Acknowledge that the claim can change the active router election
    #[arg(long)]
    pub allow_active_claim: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

impl fmt::Debug for HsrpClaimActiveArgs {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpClaimActiveArgs")
            .field("interface", &self.interface)
            .field("virtual_ip", &self.virtual_ip)
            .field("source_ip", &self.source_ip)
            .field("group", &self.group)
            .field(
                "authentication_file",
                &self.authentication_file.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_active_claim", &self.allow_active_claim)
            .field("dedicated_interface", &self.dedicated_interface)
            .field("session", &self.session)
            .finish()
    }
}

/// Explicit profile for one bounded `HSRPv1` advertisement sequence
#[derive(Clone, Eq, Args, PartialEq)]
pub struct HsrpAdvertiseArgs {
    /// Dedicated physical interface connected to the assessed segment
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Virtual IPv4 gateway address advertised in the HSRP payload
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub virtual_ip: Ipv4Addr,
    /// Assigned on-link IPv4 source address when multiple exist
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,
    /// Target `HSRPv1` standby group number
    #[arg(long, default_value_t = 0)]
    pub group: u8,
    /// HSRP hello interval in seconds
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..))]
    pub hello_seconds: u8,
    /// HSRP hold timer in seconds
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u8).range(2..))]
    pub hold_seconds: u8,
    /// Advertised HSRP router priority
    #[arg(long, default_value_t = 100)]
    pub priority: u8,
    /// HSRP control message opcode
    #[arg(long, value_enum, default_value = "hello")]
    pub opcode: HsrpOpcodeArg,
    /// Advertised HSRP router state
    #[arg(long, value_enum, default_value = "speak")]
    pub state: HsrpStateArg,
    /// Read a custom cleartext authentication field from an exact 1–8 byte file
    #[arg(long, value_name = "PATH")]
    pub authentication_file: Option<PathBuf>,
    /// Finite number of advertisements to transmit
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,
    /// Delay between advertisements in milliseconds
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(10..))]
    pub interval_ms: u32,
    /// Acknowledge that HSRP advertisements can affect first-hop standby elections
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_hsrp_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

impl fmt::Debug for HsrpAdvertiseArgs {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpAdvertiseArgs")
            .field("interface", &self.interface)
            .field("virtual_ip", &self.virtual_ip)
            .field("source_ip", &self.source_ip)
            .field("group", &self.group)
            .field("hello_seconds", &self.hello_seconds)
            .field("hold_seconds", &self.hold_seconds)
            .field("priority", &self.priority)
            .field("opcode", &self.opcode)
            .field("state", &self.state)
            .field(
                "authentication_file",
                &self.authentication_file.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sends", &self.sends)
            .field("interval_ms", &self.interval_ms)
            .field("allow_hsrp_advertisement", &self.allow_hsrp_advertisement)
            .field("dedicated_interface", &self.dedicated_interface)
            .field("session", &self.session)
            .finish()
    }
}

/// Supported bounded `GLBPv1` operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum GlbpCommand {
    /// Observe GLBP Hello messages without transmitting
    Observe(GlbpObserveArgs),
    /// Send a finite unauthenticated GLBP Hello sequence
    Advertise(GlbpAdvertiseArgs),
}

/// Receive-only options for bounded `GLBPv1` observation
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct GlbpObserveArgs {
    /// Shared interface selection, raw-frame toggle, and finite receive budgets
    #[command(flatten)]
    pub observe: ObserveArgs,
    /// Optional GLBP group number filter (`0..=1023`)
    #[arg(long, value_parser = clap::value_parser!(u16).range(0..=1023))]
    pub group: Option<u16>,
}

/// Advertised GLBP gateway state
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum GlbpStateArg {
    /// Participate in election as Speak
    Speak,
    /// Claim active virtual gateway status
    Active,
}

/// Explicit profile for one bounded unauthenticated `GLBPv1` Hello sequence
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct GlbpAdvertiseArgs {
    /// Dedicated interface connected to the assessed segment
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// On-link virtual IPv4 gateway address advertised in the GLBP Hello
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub virtual_ip: Ipv4Addr,
    /// Assigned on-link IPv4 source address when multiple exist
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,
    /// Target GLBP group number (`0..=1023`)
    #[arg(long, value_parser = clap::value_parser!(u16).range(0..=1023))]
    pub group: u16,
    /// Advertised GLBP gateway state
    #[arg(long, value_enum, default_value = "speak")]
    pub state: GlbpStateArg,
    /// Advertised GLBP priority
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u8).range(1..))]
    pub priority: u8,
    /// GLBP hello interval in milliseconds
    #[arg(long, default_value_t = 1_000, value_parser = clap::value_parser!(u32).range(10..=60_000))]
    pub hello_ms: u32,
    /// GLBP hold timer in milliseconds
    #[arg(long, default_value_t = 3_000, value_parser = clap::value_parser!(u32).range(11..=180_000))]
    pub hold_ms: u32,
    /// Forwarder redirect timer in seconds
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u16).range(1..))]
    pub redirect_seconds: u16,
    /// Forwarder timeout in seconds
    #[arg(long, default_value_t = 1_200, value_parser = clap::value_parser!(u16).range(2..))]
    pub forwarder_timeout_seconds: u16,
    /// Finite number of GLBP Hellos to transmit
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(2..=8))]
    pub sends: u8,
    /// Acknowledge that GLBP advertisements can affect AVG/AVF elections
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_glbp_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}
