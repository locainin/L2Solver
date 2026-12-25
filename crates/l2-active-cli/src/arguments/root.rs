//! Root CLI entrypoint, shared session options, and generic observe/canary arguments

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;

use super::{
    arp_ndp::{ArpCommand, NdpCommand},
    dhcp::DhcpCommand,
    discovery::DiscoveryCommand,
    encapsulation::{IslCommand, VxlanCommand},
    link::{Dot1xCommand, LinkControlCommand, PppoeCommand},
    parsers::interface_selector,
    switching::{DtpCommand, StpCommand, VtpCommand},
};
use crate::{
    observer_arguments::{GlbpCommand, HsrpCommand, MplsCommand, VrrpCommand},
    vlan_arguments::VlanCommand,
};

/// Standalone parser using the same active-command arguments as `L2Solver`
#[derive(Clone, Debug, Eq, Parser, PartialEq)]
#[command(
    name = "l2solver-active",
    version,
    about = "Bounded active Layer-2 assessments",
    arg_required_else_help = true
)]
pub struct Cli {
    /// Active commands and output selection
    #[command(flatten)]
    pub active: ActiveArgs,
}

/// Active operations suitable for embedding beneath `l2solver active`
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ActiveArgs {
    /// Select human-readable text or a machine-readable JSON result
    #[arg(long, value_enum, default_value = "text", global = true)]
    pub format: OutputFormat,

    /// Selected bounded operation
    #[command(subcommand)]
    pub command: ActiveCommand,
}

/// Presentation of a completed operation or runtime failure
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable output
    Text,
    /// One structured JSON result
    Json,
}

/// Operations backed by the native active-network implementation
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum ActiveCommand {
    /// Inspect a selected interface without transmitting packets
    Capabilities(InterfaceArgs),
    /// Probe an explicit IPv4 neighbor using ARP
    Arp {
        /// Select an implemented ARP operation
        #[command(subcommand)]
        command: ArpCommand,
    },
    /// Discover DHCP offers on the selected interface
    Dhcp {
        /// Select a bounded DHCP operation
        #[command(subcommand)]
        command: DhcpCommand,
    },
    /// Probe an explicit IPv6 neighbor on the selected interface
    Ndp {
        /// Select a bounded NDP operation
        #[command(subcommand)]
        command: NdpCommand,
    },
    /// Observe or actively assess spanning-tree guard behavior
    Stp {
        /// Select observation or superior-BPDU guard assessment
        #[command(subcommand)]
        command: StpCommand,
    },
    /// Observe or actively advertise link discovery identities
    Discovery {
        /// Select observation or active CDP advertisement assessment
        #[command(subcommand)]
        command: DiscoveryCommand,
    },
    /// Assess link aggregation and unidirectional-link control protocols
    Link {
        /// Select one bounded link-control assessment
        #[command(subcommand)]
        command: LinkControlCommand,
    },
    /// Probe 802.1X on a dedicated interface with explicit opt-in
    Dot1x {
        /// Select a bounded EAPOL operation
        #[command(subcommand)]
        command: Dot1xCommand,
    },
    /// Observe or actively assess VRRP version 3 advertisements
    Vrrp {
        /// Select observation or a bounded `VRRPv3` advertisement
        #[command(subcommand)]
        command: VrrpCommand,
    },
    /// Observe or actively assess IPv4 HSRP version 1 elections
    Hsrp {
        /// Select observation or a bounded Active-role claim
        #[command(subcommand)]
        command: HsrpCommand,
    },
    /// Observe or actively assess GLBP version 1 elections
    Glbp {
        /// Select observation or a bounded Hello advertisement
        #[command(subcommand)]
        command: GlbpCommand,
    },
    /// Observe or actively assess Cisco Dynamic Trunking Protocol
    Dtp {
        /// Select observation or active trunk-negotiation assessment
        #[command(subcommand)]
        command: DtpCommand,
    },
    /// Observe or actively assess Cisco VLAN Trunking Protocol handling
    Vtp {
        /// Select observation or a bounded VLAN advertisement assessment
        #[command(subcommand)]
        command: VtpCommand,
    },
    /// Observe or actively assess MPLS forwarding with authenticated payloads
    Mpls {
        /// Select observation or a bounded active MPLS probe
        #[command(subcommand)]
        command: MplsCommand,
    },
    /// Observe or actively assess Cisco ISL encapsulation
    Isl {
        /// Select observation or an authenticated ISL canary assessment
        #[command(subcommand)]
        command: IslCommand,
    },
    /// Discover `PPPoE` Access Concentrators without establishing a session
    Pppoe {
        /// Select a bounded `PPPoE` discovery operation
        #[command(subcommand)]
        command: PppoeCommand,
    },
    /// Send authenticated VXLAN data-plane or finite MAC-mobility canaries
    Vxlan {
        /// Select a bounded VXLAN operation
        #[command(subcommand)]
        command: VxlanCommand,
    },
    /// Compare an explicitly selected ARP canary across two interfaces
    Vlan {
        /// Select the bounded VLAN assessment
        #[command(subcommand)]
        command: VlanCommand,
    },
    /// Verify Layer-2 isolation between two controlled interfaces with signed canaries
    Canary {
        /// Select the authenticated canary operation
        #[command(subcommand)]
        command: CanaryCommand,
    },
}

/// Interface selection for a read-only capability query
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct InterfaceArgs {
    /// Explicit Linux network-interface name
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
}

/// Helper selection and finite receive budgets
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct SessionArgs {
    /// Path to the trusted helper when it is not beside this program
    #[arg(long, value_name = "PATH")]
    pub helper: Option<PathBuf>,

    /// Total time in milliseconds for interface discovery, helper startup, and packet I/O
    #[arg(long, default_value_t = 2_000, value_parser = clap::value_parser!(u64).range(1..=l2_active::MAX_TIMEOUT.as_secs() * 1_000))]
    pub timeout_ms: u64,

    /// Maximum total received frames examined during the probe
    #[arg(long, default_value_t = 2_048, value_parser = clap::value_parser!(u32).range(1..=i64::from(l2_active::MAX_RECEIVED_PACKETS)))]
    pub max_received_packets: u32,

    /// Maximum total received frame bytes examined during the probe
    #[arg(long, default_value_t = 8_388_608, value_parser = clap::value_parser!(u64).range(1..=l2_active::MAX_RECEIVED_BYTES))]
    pub max_received_bytes: u64,
}

/// Shared explicit interface and finite observation/operation budgets
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct InterfaceSessionArgs {
    /// Explicit Linux network interface carrying the operation
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// A selected interface and finite receive-only limits
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ListenArgs {
    /// Explicit interface and finite observation budgets
    #[command(flatten)]
    pub scope: InterfaceSessionArgs,
}

/// Supported authenticated two-interface canary operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum CanaryCommand {
    /// Transmit one signed canary on a source interface and verify receipt on a target interface
    Assess(Box<CanaryAssessArgs>),
}

/// Expected isolation behavior between source and receive interfaces
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CanaryExpectation {
    /// Expect the canary not to reach the receive interface
    Isolated,
    /// Expect the canary to arrive on the receive interface
    Reachable,
}

/// Two controlled interfaces and isolation expectations for an authenticated canary test
#[derive(Clone, Debug, Eq, Args, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent explicit acknowledgements and disclosure flags are safer as named CLI switches"
)]
pub struct CanaryAssessArgs {
    /// Interface that transmits the HMAC-authenticated canary frame
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub source_interface: InterfaceSelector,

    /// Interface monitored for cryptographic arrival of the canary frame
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub receive_interface: InterfaceSelector,

    /// Expected reachability between the two interfaces
    #[arg(long, value_enum, default_value = "isolated")]
    pub expect: CanaryExpectation,

    /// Address the canary directly to the receive interface's MAC instead of broadcast
    #[arg(long)]
    pub unicast: bool,

    /// VLAN for a single-tag boundary assessment
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094), conflicts_with_all = ["outer_vlan", "inner_vlan"])]
    pub vlan: Option<u16>,

    /// Acknowledge that single-tag transmission actively tests VLAN boundary enforcement
    #[arg(long, requires = "vlan")]
    pub allow_single_tag: bool,

    /// Outer/native VLAN for a double-tag VLAN-hop assessment
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub outer_vlan: Option<u16>,

    /// Inner/target VLAN for a double-tag VLAN-hop assessment
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub inner_vlan: Option<u16>,

    /// Acknowledge that double-tag transmission actively tests VLAN boundary enforcement
    #[arg(long, conflicts_with = "vlan")]
    pub allow_double_tag: bool,

    /// Assert that the transmitting interface is dedicated to this assessment
    #[arg(long)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}
