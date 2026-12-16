//! Typed arguments shared by the standalone and main application commands

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    observer_arguments::{HsrpCommand, MplsCommand, ObserveArgs, ObserveCommand, VrrpCommand},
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
    /// Probe 802.1X on a dedicated interface with explicit opt-in
    Dot1x {
        /// Select a bounded EAPOL operation
        #[command(subcommand)]
        command: Dot1xCommand,
    },
    /// Observe IPv4 VRRP version 3 advertisements without transmitting
    Vrrp {
        /// Select the bounded receive-only operation
        #[command(subcommand)]
        command: VrrpCommand,
    },
    /// Observe or actively assess IPv4 HSRP version 1 elections
    Hsrp {
        /// Select observation or a bounded Active-role claim
        #[command(subcommand)]
        command: HsrpCommand,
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
        /// Select the bounded receive-only operation
        #[command(subcommand)]
        command: MplsCommand,
    },
    /// Observe Cisco ISL encapsulation without transmitting
    Isl {
        /// Select the bounded receive-only operation
        #[command(subcommand)]
        command: ObserveCommand,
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

/// Supported bounded ARP operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum ArpCommand {
    /// Send one ARP request and correlate observed replies
    Probe(ArpProbeArgs),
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

/// Supported bounded DHCP operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum DhcpCommand {
    /// Send one `DHCPv4` Discover and collect correlated offers
    Probe(DhcpProbeArgs),
    /// Send two through sixteen deterministic Discover identities and correlate offers
    Load(DhcpDiscoverLoadArgs),
    /// Serve one explicitly identified client with one fixed Offer and ACK or NAK
    ServerAssess(DhcpRogueServerArgs),
    /// Send one `DHCPv6` Solicit and collect correlated Advertise responses
    ProbeV6(Dhcpv6ProbeArgs),
    /// Send one scoped `DHCPRELEASE` for an explicitly identified lease
    Release(DhcpReleaseArgs),
}

/// Supported bounded IPv6 neighbor and router discovery operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum NdpCommand {
    /// Send one neighbor solicitation and collect advertisements
    Probe(NdpProbeArgs),
    /// Send one IPv6 Router Solicitation and collect Router Advertisements
    RouterProbe(RouterProbeArgs),
}

/// Supported authenticated two-interface canary operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum CanaryCommand {
    /// Transmit one signed canary on a source interface and verify receipt on a target interface
    Assess(CanaryAssessArgs),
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

/// Link-local `DHCPv6` discovery arguments
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct Dhcpv6ProbeArgs {
    /// Explicit interface carrying the `DHCPv6` Solicit
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Select a specific link-local IPv6 source when multiple exist
    #[arg(long, value_name = "IPV6")]
    pub source_ip: Option<Ipv6Addr>,

    /// Compare responding `DHCPv6` server MAC addresses with this allowlist; repeat for multiple
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_server: Vec<MacAddress>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported receive-only operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum ListenCommand {
    /// Collect bounded observations on a selected interface
    Observe(ListenArgs),
}

/// Supported bounded 802.1X operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum Dot1xCommand {
    /// Send one EAPOL Start and collect scoped EAP Requests
    Probe(Dot1xProbeArgs),
    /// Relay a bounded EAP exchange between two dedicated interfaces
    Relay(Dot1xRelayArgs),
}

/// Two dedicated links and finite budgets for an EAP-only 802.1X relay
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct Dot1xRelayArgs {
    /// Interface directly connected to the assessed authenticator
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub authenticator_interface: InterfaceSelector,

    /// Interface directly connected to the controlled supplicant
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub supplicant_interface: InterfaceSelector,

    /// Maximum EAP frames relayed before the session stops
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(2..=16))]
    pub max_relay_frames: u8,

    /// Preserve each learned endpoint MAC as the source on the opposite dedicated link
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub transparent_peer_identities: bool,

    /// Acknowledge that relaying EAP can affect port-authentication state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_eap_relay: bool,

    /// Assert that both selected interfaces are dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interfaces: bool,

    /// Shared helper selection and global finite receive budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported DTP observation and active assessment operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum DtpCommand {
    /// Collect DTP advertisements without transmitting
    Observe(ObserveArgs),
    /// Send three Dynamic Desirable advertisements and classify switch responses
    Negotiate(DtpNegotiateArgs),
}

/// Supported VTP observation and bounded add-one-VLAN operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum VtpCommand {
    /// Collect VTP advertisements without transmitting
    Observe(ObserveArgs),
    /// Add one VLAN using a digest-consistent Summary and complete Subset database
    AddVlan(VtpAddVlanArgs),
    /// Delete one VLAN using a digest-consistent complete database transaction
    DeleteVlan(VtpDeleteVlanArgs),
    /// Delete all supplied non-default VLANs using a complete database transaction
    DeleteAllVlans(VtpDeleteAllVlansArgs),
}

/// Explicit fields and acknowledgements for one VTP VLAN advertisement
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VtpAddVlanArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Printable VTP management domain, 1 through 32 bytes
    #[arg(long, value_name = "ASCII", value_parser = vtp_text)]
    pub domain: String,

    /// Current learned configuration revision; the transaction advertises revision + 1
    #[arg(long, value_name = "REVISION", value_parser = clap::value_parser!(u32).range(1..))]
    pub revision: u32,

    /// VTP protocol version copied from the complete snapshot
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub version: u8,

    /// JSON file containing the complete current VLAN record array
    #[arg(
        long,
        value_name = "PATH",
        long_help = "JSON object with a `vlans` array. Each record requires id, status, vlan_type, mtu, said, name, and optional `tlvs` entries containing tag and values. The complete current database is required."
    )]
    pub snapshot: PathBuf,

    /// Updater IPv4 address included in the digest-bearing Summary
    #[arg(long, value_name = "IPV4")]
    pub updater: Ipv4Addr,

    /// VLAN identifier carried by the typed subset record
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan_id: u16,

    /// Printable VLAN name, 1 through 32 bytes
    #[arg(long, value_name = "ASCII", value_parser = vtp_text)]
    pub vlan_name: String,

    /// Acknowledge that VTP advertisements can change a switch VLAN database
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_vlan_advertisement: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit fields for one VTP delete-one database transaction
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VtpDeleteVlanArgs {
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    #[arg(long, value_name = "ASCII", value_parser = vtp_text)]
    pub domain: String,
    #[arg(long, value_name = "REVISION", value_parser = clap::value_parser!(u32).range(1..))]
    pub revision: u32,
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub version: u8,
    #[arg(
        long,
        value_name = "PATH",
        long_help = "JSON object with a `vlans` array. Each record requires id, status, vlan_type, mtu, said, name, and optional `tlvs` entries containing tag and values. The complete current database is required."
    )]
    pub snapshot: PathBuf,
    #[arg(long, value_name = "IPV4")]
    pub updater: Ipv4Addr,
    #[arg(long, value_name = "VLAN", value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan_id: u16,
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_vlan_advertisement: bool,
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit fields for one VTP delete-all-user-VLANs database transaction
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VtpDeleteAllVlansArgs {
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    #[arg(long, value_name = "ASCII", value_parser = vtp_text)]
    pub domain: String,
    #[arg(long, value_name = "REVISION", value_parser = clap::value_parser!(u32).range(1..))]
    pub revision: u32,
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub version: u8,
    #[arg(
        long,
        value_name = "PATH",
        long_help = "JSON object with a `vlans` array. Each record requires id, status, vlan_type, mtu, said, name, and optional `tlvs` entries containing tag and values. The complete current database is required."
    )]
    pub snapshot: PathBuf,
    #[arg(long, value_name = "IPV4")]
    pub updater: Ipv4Addr,
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_vlan_advertisement: bool,
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Supported STP observation and active guard assessment operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum StpCommand {
    /// Collect spanning-tree BPDUs without transmitting
    Observe(ListenArgs),
    /// Send three priority-zero BPDUs and classify the bounded response
    GuardAssess(StpGuardArgs),
    /// Send three IEEE 802.1D Topology Change Notifications and classify acknowledgements
    TcnAssess(StpTcnArgs),
}

/// Supported discovery observation and active advertisement operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum DiscoveryCommand {
    /// Collect LLDP and CDP advertisements without transmitting
    Observe(ListenArgs),
    /// Send three bounded `CDPv2` virtual-device advertisements
    AdvertiseCdp(CdpAdvertiseArgs),
    /// Advertise a bounded sequence of distinct `CDPv2` virtual neighbors
    LoadCdp(CdpLoadArgs),
}

/// Explicit interface and identity fields for a CDP virtual-device assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct CdpAdvertiseArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Printable CDP Device ID, up to 64 bytes
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub device: String,

    /// Printable CDP Port ID, up to 64 bytes
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,

    /// Acknowledge that the advertisement can populate a switch neighbor table
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_cdp_advertisement: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit scope for a bounded CDP neighbor-table load assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct CdpLoadArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Printable Device ID prefix, up to 61 bytes before the fixed index suffix
    #[arg(long, value_name = "ASCII", value_parser = cdp_device_prefix)]
    pub device_prefix: String,

    /// Printable shared CDP Port ID, up to 64 bytes
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,

    /// Number of distinct deterministic identities, hard-capped at sixteen
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=16))]
    pub identity_count: u8,

    /// Acknowledge that multiple identities can consume switch neighbor-table capacity
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_neighbor_load: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit interface and acknowledgements for a superior-BPDU assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct StpGuardArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Acknowledge that a superior BPDU can change spanning-tree state or disable the port
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_superior_bpdu: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit interface and acknowledgements for a topology-change assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct StpTcnArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Acknowledge that a TCN can trigger MAC-table relearning and topology propagation
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_topology_change: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Explicit interface and bounded DTP negotiation parameters
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct DtpNegotiateArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// DTP/VTP domain advertised by the probe; empty uses the protocol default
    #[arg(long, value_name = "ASCII", default_value = "", value_parser = dtp_domain)]
    pub domain: String,

    /// Milliseconds between the three fixed advertisements
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(10..=1_000))]
    pub interval_ms: u64,

    /// Acknowledge that the test can negotiate the selected switch port into trunk mode
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_trunk_negotiation: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// A dedicated interface, explicit disruption acknowledgement, and limits
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct Dot1xProbeArgs {
    /// Explicit dedicated interface carrying the EAPOL Start
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Acknowledge that EAPOL Start can disrupt an existing supplicant; use a dedicated interface
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_eapol_start: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// A selected interface and finite receive-only limits
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ListenArgs {
    /// Explicit interface to observe
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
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

/// An explicit interface, optional server expectations, and receive limits
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct DhcpProbeArgs {
    /// Explicit interface carrying the discovery request
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Compare offered server identifiers with this allowlist; repeat for multiple IDs
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub expected_server: Vec<Ipv4Addr>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Finite DHCP Discover sequence with deterministic virtual-client identities
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct DhcpDiscoverLoadArgs {
    /// Dedicated interface carrying the bounded Discover sequence
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Exact number of distinct client identities to send
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=16))]
    pub identities: u8,

    /// Acknowledge that the operation emits multiple DHCP client identities
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_dhcp_load: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Terminal response for one explicitly scoped DHCP server assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum DhcpServerResponse {
    /// Confirm the single fixed lease after a matching request
    Ack,
    /// Reject the matching request without advertising lease configuration
    Nak,
}

/// One client identity and one fixed lease for a finite DHCP server exchange
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct DhcpRogueServerArgs {
    /// Dedicated interface carrying the isolated server assessment
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// IPv4 address assigned to the selected server interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub server_ip: Ipv4Addr,

    /// Only client Ethernet identity admitted by the exchange
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub client_mac: MacAddress,

    /// Only client transaction identifier admitted by the exchange
    #[arg(long, value_name = "XID", value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub transaction: u32,

    /// Single IPv4 address offered to the authorized client
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub offered_ip: Ipv4Addr,

    /// Contiguous subnet mask advertised with the fixed lease
    #[arg(long, value_name = "IPV4", value_parser = ipv4_literal)]
    pub subnet_mask: Ipv4Addr,

    /// Default router advertised with the fixed lease
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub router: Ipv4Addr,

    /// DNS server advertised with the fixed lease
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub dns_server: Ipv4Addr,

    /// Fixed lease duration in seconds
    #[arg(long, default_value_t = 3_600, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub lease_seconds: u32,

    /// Fixed renewal interval in seconds; must be less than the lease duration
    #[arg(long, default_value_t = 1_800, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub renew_seconds: u32,

    /// ASCII domain advertised with the fixed lease
    #[arg(long, value_name = "DOMAIN")]
    pub domain: String,

    /// Terminal response sent after the matching request
    #[arg(long, value_enum, default_value = "ack")]
    pub final_response: DhcpServerResponse,

    /// Acknowledge that this operation temporarily serves one DHCP client
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_dhcp_server: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Exact client lease and server identity for one bounded `DHCPRELEASE`
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct DhcpReleaseArgs {
    /// Dedicated interface carrying the identified client lease
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// IPv4 address currently assigned to the client interface
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub client_ip: Ipv4Addr,

    /// Directly connected DHCP server identifier and unicast destination
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub server_ip: Ipv4Addr,

    /// Correlated Ethernet identity of the selected DHCP server
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub server_mac: MacAddress,

    /// Acknowledge that the request asks the server to invalidate a live lease
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_lease_release: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
    #[command(flatten)]
    pub session: SessionArgs,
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

pub fn interface_selector(name: &str) -> Result<InterfaceSelector, String> {
    InterfaceSelector::new(name).map_err(|error| error.to_string())
}

fn absolute_helper(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err("helper path must be absolute".into())
    }
}

pub fn ipv4_address(value: &str) -> Result<Ipv4Addr, String> {
    let address = value
        .parse::<Ipv4Addr>()
        .map_err(|error| error.to_string())?;
    l2_active::validate_ipv4_target(address).map_err(|error| error.to_string())?;
    Ok(address)
}

fn ipv4_literal(value: &str) -> Result<Ipv4Addr, String> {
    value.parse::<Ipv4Addr>().map_err(|error| error.to_string())
}

pub fn mac_address(value: &str) -> Result<MacAddress, String> {
    let mut parts = value.split(':');
    let mut bytes = [0_u8; 6];
    for byte in &mut bytes {
        let Some(part) = parts.next() else {
            return Err("MAC address requires six hexadecimal octets".into());
        };
        if part.len() != 2 {
            return Err("MAC address requires two digits per octet".into());
        }
        *byte = u8::from_str_radix(part, 16).map_err(|_| "invalid hexadecimal MAC address")?;
    }
    if parts.next().is_some() {
        return Err("MAC address requires six hexadecimal octets".into());
    }
    MacAddress::new(bytes).map_err(|error| error.to_string())
}

fn dtp_domain(value: &str) -> Result<String, String> {
    if value.len() <= 32 && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("DTP domain must be at most 32 printable ASCII bytes".into())
    }
}

fn vtp_text(value: &str) -> Result<String, String> {
    if (1..=32).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("VTP text must contain 1 through 32 printable ASCII bytes".into())
    }
}

fn cdp_identity(value: &str) -> Result<String, String> {
    if (1..=64).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("CDP identity must contain 1 through 64 printable ASCII bytes".to_owned())
    }
}

fn cdp_device_prefix(value: &str) -> Result<String, String> {
    if (1..=61).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("CDP Device ID prefix must contain 1 through 61 printable ASCII bytes".to_owned())
    }
}
