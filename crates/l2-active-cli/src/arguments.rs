//! Typed arguments shared by the standalone and main application commands

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    observer_arguments::{GlbpCommand, HsrpCommand, MplsCommand, ObserveArgs, VrrpCommand},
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
        /// Select the bounded receive-only operation
        #[command(subcommand)]
        command: MplsCommand,
    },
    /// Observe Cisco ISL encapsulation without transmitting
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
    /// Send one exact transaction-correlated `DHCPv6` server response
    ShieldV6Assess(Dhcpv6ShieldArgs),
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
    /// Send standard and extension-header Router Advertisements followed by withdrawal
    RaGuardAssess(RaGuardArgs),
    /// Send one directed Neighbor Advertisement override followed by restoration
    OverrideAssess(NeighborOverrideArgs),
}

/// `DHCPv6` server response used for a Shield assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Dhcpv6ShieldMessage {
    /// Offer the selected address for the correlated Solicit transaction
    Advertise,
    /// Reply to the correlated Request transaction
    Reply,
}

/// Bounded `DHCPv6` DUID decoded from a CLI hexadecimal value
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dhcpv6Duid(Vec<u8>);

impl Dhcpv6Duid {
    /// Return the decoded DUID bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// One exact transaction-correlated `DHCPv6` Shield assessment response
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct Dhcpv6ShieldArgs {
    /// Dedicated interface acting as the controlled `DHCPv6` server endpoint
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Standards-shaped response type
    #[arg(long, value_enum)]
    pub message: Dhcpv6ShieldMessage,

    /// Exact 24-bit client transaction identifier as six hexadecimal digits
    #[arg(long, value_name = "6_HEX_DIGITS", value_parser = hex_3)]
    pub transaction: [u8; 3],

    /// Exact correlated client DUID as 2 through 256 hexadecimal digits
    #[arg(long, value_name = "HEX", value_parser = duid)]
    pub client_duid: Dhcpv6Duid,

    /// Exact client identity-association identifier
    #[arg(long)]
    pub iaid: u32,

    /// Assigned link-local `DHCPv6` server address
    #[arg(long, value_name = "IPV6")]
    pub server_ip: Ipv6Addr,

    /// Controlled server DUID as 2 through 256 hexadecimal digits
    #[arg(long, value_name = "HEX", value_parser = duid)]
    pub server_duid: Dhcpv6Duid,

    /// Exact controlled client Ethernet identity
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub client_mac: MacAddress,

    /// Exact on-link client IPv6 address
    #[arg(long, value_name = "IPV6")]
    pub client_ip: Ipv6Addr,

    /// Global or ULA address offered to the controlled client
    #[arg(long, value_name = "IPV6")]
    pub offered_address: Ipv6Addr,

    /// Offered preferred lifetime in seconds
    #[arg(long, default_value_t = 60)]
    pub preferred_lifetime_seconds: u32,

    /// Offered valid lifetime in seconds
    #[arg(long, default_value_t = 120)]
    pub valid_lifetime_seconds: u32,

    /// Acknowledge that the response may affect a `DHCPv6` client transaction
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_dhcpv6_shield: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite operation budgets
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
    /// Trigger and collect structurally valid, unauthenticated `MACsec` MKA posture
    MkaPosture(Dot1xProbeArgs),
    /// Relay a bounded EAP exchange between two dedicated interfaces
    Relay(Dot1xRelayArgs),
    /// Relay a peer-pinned EAPOL-Key exchange and report unverified key posture
    KeyRelay(EapolKeyRelayArgs),
}

/// Supported bounded `PPPoE` operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum PppoeCommand {
    /// Send one PADI and collect Host-Uniq-correlated PADO replies
    Discover(PppoeDiscoverArgs),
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
    mac: MacAddress,
    ip: Ipv4Addr,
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

/// One exact `PPPoE` service request and optional Access Concentrator allowlist
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct PppoeDiscoverArgs {
    /// Explicit interface carrying the discovery request
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Requested Service-Name; omit for the RFC-defined any-service request
    #[arg(long, value_name = "UTF8", value_parser = pppoe_service_name)]
    pub service_name: Option<String>,

    /// Compare correlated PADO sources with this allowlist; repeat for multiple identities
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_access_concentrator: Vec<MacAddress>,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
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

/// Two dedicated links, pinned peer identities, and finite EAPOL-Key relay budgets
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct EapolKeyRelayArgs {
    /// Interface directly connected to the assessed authenticator
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub authenticator_interface: InterfaceSelector,

    /// Interface directly connected to the controlled supplicant
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub supplicant_interface: InterfaceSelector,

    /// Exact authenticator Ethernet identity accepted on the first link
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub authenticator_mac: MacAddress,

    /// Exact controlled supplicant Ethernet identity accepted on the second link
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub supplicant_mac: MacAddress,

    /// Maximum strictly ordered EAPOL-Key frames relayed before stopping
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(2..=16))]
    pub max_relay_frames: u8,

    /// Acknowledge that EAPOL-Key relay can affect port-authentication state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_eapol_key_relay: bool,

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
    /// Acquire one peer-pinned database, sending one request only when the Summary has no followers
    Acquire(VtpAcquireArgs),
    /// Add one VLAN using a digest-consistent Summary and complete Subset database
    AddVlan(VtpAddVlanArgs),
    /// Delete one VLAN using a digest-consistent complete database transaction
    DeleteVlan(VtpDeleteVlanArgs),
    /// Delete all supplied non-default VLANs using a complete database transaction
    DeleteAllVlans(VtpDeleteAllVlansArgs),
}

/// Pinned peer and consent for one bounded VTP database acquisition
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VtpAcquireArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Exact Ethernet identity of the VTP peer whose database is accepted
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub peer_mac: MacAddress,

    /// Printable VTP management domain, 1 through 32 bytes
    #[arg(long, value_name = "ASCII", value_parser = vtp_text)]
    pub domain: String,

    /// Acknowledge that a zero-follower Summary authorizes one database request
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_database_request: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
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
    /// Advertise a bounded sequence of distinct bridge identities
    LoadAssess(StpLoadArgs),
    /// Advertise a fixed RSTP alternate-role profile
    AlternateAssess(StpAlternateArgs),
    /// Advertise one complete MSTP CIST and region profile
    MstpAssess(MstpArgs),
    /// Advertise one PVST+ root profile per selected VLAN
    PvstAssess(PvstArgs),
}

/// STP load stimulus encoded for each deterministic identity
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum StpLoadMode {
    /// Configuration BPDUs carrying the topology-change flag
    Configuration,
    /// Classic topology-change notification BPDUs
    TopologyChange,
}

/// Dedicated-interface scope for a finite STP identity-load assessment
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct StpLoadArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Select the fixed BPDU class sent for every derived identity
    #[arg(long, value_enum, default_value = "configuration")]
    pub kind: StpLoadMode,

    /// Number of deterministic bridge identities, hard-capped at sixteen
    #[arg(long, value_parser = clap::value_parser!(u8).range(2..=16))]
    pub identity_count: u8,

    /// Acknowledge that multiple identities can consume switch control-plane resources
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_control_plane_load: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Dedicated-interface scope for an RSTP alternate-role advertisement
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct StpAlternateArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Distinct root identity carried by the RSTP advertisement
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub root_mac: MacAddress,

    /// Nonzero root path cost carried by the advertisement
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    pub root_path_cost: u32,

    /// Nonzero twelve-bit RSTP port number
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=4095))]
    pub port_number: u16,

    /// Acknowledge that the advertisement can affect spanning-tree role selection
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_role_advertisement: bool,

    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,

    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Complete typed MSTP CIST and region profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct MstpArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// CIST external root bridge MAC address
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub external_root: MacAddress,
    /// CIST regional root bridge MAC address
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub regional_root: MacAddress,
    /// MST configuration region name
    #[arg(long, value_name = "ASCII", value_parser = stp_region)]
    pub region_name: String,
    /// MST configuration revision level
    #[arg(long, default_value_t = 0)]
    pub revision: u16,
    /// 16-byte MST configuration digest as 32 hex digits
    #[arg(long, value_name = "32_HEX_DIGITS", value_parser = hex_16)]
    pub digest: [u8; 16],
    /// CIST external root path cost
    #[arg(long, default_value_t = 0)]
    pub external_root_cost: u32,
    /// CIST internal root path cost
    #[arg(long, default_value_t = 0)]
    pub internal_root_cost: u32,
    /// Local port number (`1..=4095`)
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=4095))]
    pub port_number: u16,
    /// Remaining MST hop count (`1..=255`)
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=255))]
    pub remaining_hops: u8,
    /// Finite number of MSTP BPDUs to transmit
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,
    /// Acknowledge that MSTP advertisements can influence spanning-tree state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_mstp_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Typed PVST+ root identity and finite VLAN matrix
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct PvstArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Advertised PVST+ root bridge MAC address
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub root_mac: MacAddress,
    /// VLAN IDs to advertise (`1..=4094`, repeatable)
    #[arg(long, required = true, value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan: Vec<u16>,
    /// Acknowledge that PVST+ advertisements can influence per-VLAN spanning-tree state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_pvst_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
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
    /// Refresh a complete typed CDP profile for a finite lifecycle window
    RefreshCdp(CdpRefreshArgs),
    /// Advertise and assess one typed LLDP-MED voice network policy
    AssessLldpMed(LldpMedArgs),
    /// Advertise and compare one complete IEEE DCBX posture
    AssessDcbx(DcbxArgs),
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

/// Complete bounded CDP lifecycle refresh profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct CdpRefreshArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Printable CDP Device ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub device: String,
    /// Printable CDP Port ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,
    /// CDP protocol version (`1` or `2`)
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub version: u8,
    /// CDP holdtime in seconds
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=255))]
    pub hold_seconds: u8,
    /// CDP capability bitmask
    #[arg(long, default_value_t = 1)]
    pub capabilities: u32,
    /// Optional advertised IPv4 management address
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub address: Option<Ipv4Addr>,
    /// Optional CDP software version string
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub software: Option<String>,
    /// Optional CDP platform string
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub platform: Option<String>,
    /// Finite number of periodic CDP advertisements
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(2..=8))]
    pub sends: u8,
    /// Acknowledge that CDP refresh advertisements populate neighbor state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_cdp_refresh: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Complete bounded LLDP-MED network-policy profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct LldpMedArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Printable LLDP Port ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,
    /// LLDP time-to-live in seconds
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub ttl_seconds: u16,
    /// LLDP-MED application type (`voice` or `voice-signaling`)
    #[arg(long, default_value = "voice", value_parser = lldp_med_application)]
    pub application: l2_active::discovery::LldpMedApplication,
    /// Mark the advertised LLDP-MED policy as untagged
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub untagged: bool,
    /// Advertised voice VLAN ID (`1..=4094`)
    #[arg(long, default_value_t = 37, value_parser = clap::value_parser!(u16).range(1..=4094))]
    pub vlan: u16,
    /// Layer 2 802.1p priority (`0..=7`)
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u8).range(0..=7))]
    pub priority: u8,
    /// Differentiated Services Code Point (`0..=63`)
    #[arg(long, default_value_t = 46, value_parser = clap::value_parser!(u8).range(0..=63))]
    pub dscp: u8,
    /// Finite number of LLDP-MED advertisements
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(2..=8))]
    pub sends: u8,
    /// Acknowledge that LLDP-MED advertisements can trigger voice-VLAN policy changes
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_lldp_med_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Complete bounded IEEE DCBX posture profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the independent DCBX posture and consent flags map directly to CLI options"
)]
pub struct DcbxArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Printable LLDP Port ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,
    /// LLDP time-to-live in seconds
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub ttl_seconds: u16,
    /// Advertise ETS willing flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub ets_willing: bool,
    /// Advertise credit-based shaper support
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub credit_based_shaper: bool,
    /// Maximum supported ETS traffic classes (`1..=8`)
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub max_traffic_classes: u8,
    /// Eight comma-separated priority-to-traffic-class assignments
    #[arg(long, default_value = "0,1,2,3,4,5,6,7", value_parser = dcbx_u8_array)]
    pub priority_to_class: [u8; 8],
    /// Eight comma-separated traffic-class bandwidth percentages
    #[arg(long, default_value = "25,25,25,25,0,0,0,0", value_parser = dcbx_u8_array)]
    pub class_bandwidth: [u8; 8],
    /// Eight comma-separated transmission selection algorithms
    #[arg(long, default_value = "strict,strict,strict,strict,strict,strict,strict,strict", value_parser = dcbx_algorithms)]
    pub algorithms: [l2_active::discovery::DcbxTsa; 8],
    /// Advertise PFC willing flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub pfc_willing: bool,
    /// Advertise `MACsec` bypass capability in PFC TLV
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub macsec_bypass_capable: bool,
    /// Maximum supported PFC traffic classes (`1..=8`)
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub pfc_traffic_classes: u8,
    /// Bitmask of PFC-enabled 802.1p priorities
    #[arg(long, default_value_t = 0)]
    pub enabled_priorities: u8,
    /// DCBX application priority entries (`PRIORITY:SELECTOR:PROTOCOL`, repeatable)
    #[arg(long, required = true, value_name = "PRIORITY:SELECTOR:PROTOCOL", value_parser = dcbx_application)]
    pub application: Vec<l2_active::discovery::DcbxApplication>,
    /// Finite number of DCBX advertisements
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(2..=8))]
    pub sends: u8,
    /// Acknowledge that DCBX advertisements can affect QoS/PFC negotiation
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_dcbx_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Bounded link aggregation and link-integrity operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum LinkControlCommand {
    /// Advertise a finite IEEE LACP actor/partner profile
    AssessLacp(LacpArgs),
    /// Advertise a finite Cisco `PAgP` information profile
    AssessPagp(PagpArgs),
    /// Advertise a finite Cisco UDLD probe or echo sequence
    AssessUdld(UdldArgs),
}

/// Complete typed IEEE LACP profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct LacpArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Optional LACP actor system MAC (defaults to interface MAC)
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub actor_system: Option<MacAddress>,
    /// LACP actor system priority
    #[arg(long, default_value_t = 0x8000)]
    pub actor_system_priority: u16,
    /// LACP actor administrative key
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub actor_key: u16,
    /// LACP actor port priority
    #[arg(long, default_value_t = 0x8000)]
    pub actor_port_priority: u16,
    /// LACP actor port number
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub actor_port: u16,
    /// LACP actor state bitmask
    #[arg(long, default_value_t = 7)]
    pub actor_state: u8,
    /// LACP partner system MAC address
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub partner_system: MacAddress,
    /// LACP partner system priority
    #[arg(long, default_value_t = 0x8000)]
    pub partner_system_priority: u16,
    /// LACP partner key
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub partner_key: u16,
    /// LACP partner port priority
    #[arg(long, default_value_t = 0x8000)]
    pub partner_port_priority: u16,
    /// LACP partner port number
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(1..=i64::from(u16::MAX)))]
    pub partner_port: u16,
    /// LACP partner state bitmask
    #[arg(long, default_value_t = 7)]
    pub partner_state: u8,
    /// LACP collector maximum delay in tens of microseconds
    #[arg(long, default_value_t = 0)]
    pub collector_max_delay: u16,
    /// Finite number of LACPDUs to transmit
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,
    /// Delay between LACPDUs in milliseconds
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(100..=1000))]
    pub interval_ms: u16,
    /// Acknowledge that LACP advertisements can affect link aggregation state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_lacp_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Complete typed Cisco `PAgP` profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the independent PAgP profile and consent flags map directly to CLI options"
)]
pub struct PagpArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// Optional local `PAgP` device MAC (defaults to interface MAC)
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub local_device: Option<MacAddress>,
    /// Local `PAgP` learning capability
    #[arg(long, default_value = "source", value_parser = pagp_learn)]
    pub local_learn: l2_active::pagp::PagpLearnCapability,
    /// Local `PAgP` port priority
    #[arg(long, default_value_t = 0x80, value_parser = clap::value_parser!(u8).range(1..=u8::MAX as i64))]
    pub local_port_priority: u8,
    /// Local `PAgP` port interface index
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub local_port_ifindex: u32,
    /// Local `PAgP` group capability identifier
    #[arg(long, default_value_t = 0)]
    pub local_group_capability: u32,
    /// Local `PAgP` group interface index
    #[arg(long, default_value_t = 101, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub local_group_ifindex: u32,
    /// Optional partner `PAgP` device MAC
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub partner_device: Option<MacAddress>,
    /// Partner `PAgP` learning capability
    #[arg(long, default_value = "source", value_parser = pagp_learn)]
    pub partner_learn: l2_active::pagp::PagpLearnCapability,
    /// Partner `PAgP` port priority
    #[arg(long, default_value_t = 0x80, value_parser = clap::value_parser!(u8).range(1..=u8::MAX as i64))]
    pub partner_port_priority: u8,
    /// Partner `PAgP` port interface index
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub partner_port_ifindex: u32,
    /// Partner `PAgP` group capability identifier
    #[arg(long, default_value_t = 0)]
    pub partner_group_capability: u32,
    /// Partner `PAgP` group interface index
    #[arg(long, default_value_t = 102, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub partner_group_ifindex: u32,
    /// Reported partner count
    #[arg(long, default_value_t = 1)]
    pub partner_count: u16,
    /// Set the `PAgP` slow-hello flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub slow_hello: bool,
    /// Set the `PAgP` auto-mode flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub auto_mode: bool,
    /// Set the `PAgP` consistent-state flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub consistent_state: bool,
    /// Finite number of `PAgP` frames to transmit
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,
    /// Delay between `PAgP` frames in milliseconds
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(100..=1000))]
    pub interval_ms: u16,
    /// Acknowledge that `PAgP` advertisements can affect port-channel negotiation
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_pagp_advertisement: bool,
    /// Assert that the selected interface is dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interface: bool,
    /// Shared helper selection and finite observation budgets
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Complete typed Cisco UDLD profile
#[derive(Clone, Debug, Eq, Args, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the independent UDLD profile and consent flags map directly to CLI options"
)]
pub struct UdldArgs {
    /// Dedicated physical interface connected to the assessed switch port
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,
    /// UDLD opcode (`probe` or `echo`)
    #[arg(long, default_value = "probe", value_parser = udld_opcode)]
    pub opcode: l2_active::udld::UdldOpcode,
    /// Local UDLD Device ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub device: String,
    /// Local UDLD Port ID
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub port: String,
    /// Local UDLD Device Name
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity)]
    pub device_name: String,
    /// Optional echoed peer Device ID (requires `--echo-port`)
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity, requires = "echo_port")]
    pub echo_device: Option<String>,
    /// Optional echoed peer Port ID (requires `--echo-device`)
    #[arg(long, value_name = "ASCII", value_parser = cdp_identity, requires = "echo_device")]
    pub echo_port: Option<String>,
    /// Set the UDLD recommended-timeout flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub recommended_timeout: bool,
    /// Set the UDLD resynchronize flag
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub resynchronize: bool,
    /// UDLD message interval in seconds (`1..=90`)
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u8).range(1..=90))]
    pub message_interval: u8,
    /// Optional UDLD timeout interval in seconds (`1..=90`)
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=90))]
    pub timeout_interval: Option<u8>,
    /// Initial UDLD sequence number
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=i64::from(u32::MAX)))]
    pub initial_sequence: u32,
    /// Finite number of UDLD frames to transmit
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    pub sends: u8,
    /// Delay between UDLD frames in milliseconds
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(100..=1000))]
    pub interval_ms: u16,
    /// Acknowledge that UDLD frames can influence switch unidirectional-link state
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_udld_advertisement: bool,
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

fn pppoe_service_name(value: &str) -> Result<String, String> {
    if value.len() <= l2_active::pppoe::MAX_SERVICE_NAME_LEN {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "PPPoE Service-Name exceeds {} bytes",
            l2_active::pppoe::MAX_SERVICE_NAME_LEN
        ))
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

fn vxlan_mobility_source(value: &str) -> Result<VxlanMobilitySource, String> {
    let (mac, ip) = value
        .split_once('@')
        .ok_or_else(|| "VXLAN mobility source must use MAC@IP".to_owned())?;
    if ip.contains('@') {
        return Err("VXLAN mobility source must contain exactly one @ separator".to_owned());
    }
    Ok(VxlanMobilitySource {
        mac: mac_address(mac)?,
        ip: ipv4_address(ip)?,
    })
}

fn dtp_domain(value: &str) -> Result<String, String> {
    if value.len() <= 32 && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("DTP domain must be at most 32 printable ASCII bytes".into())
    }
}

fn stp_region(value: &str) -> Result<String, String> {
    if (1..=32).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(value.to_owned())
    } else {
        Err("MST region must contain 1 through 32 printable ASCII bytes".into())
    }
}

fn hex_16(value: &str) -> Result<[u8; 16], String> {
    if value.len() != 32 {
        return Err("digest requires exactly 32 hexadecimal digits".into());
    }
    let mut bytes = [0_u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| "digest contains invalid hexadecimal digits")?;
    }
    Ok(bytes)
}

fn hex_3(value: &str) -> Result<[u8; 3], String> {
    let bytes = decode_hex(value, 3, 3, "transaction")?;
    bytes
        .try_into()
        .map_err(|_| "transaction requires exactly six hexadecimal digits".into())
}

fn duid(value: &str) -> Result<Dhcpv6Duid, String> {
    decode_hex(value, 1, 128, "DUID").map(Dhcpv6Duid)
}

fn decode_hex(value: &str, minimum: usize, maximum: usize, label: &str) -> Result<Vec<u8>, String> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) || !(minimum * 2..=maximum * 2).contains(&bytes.len()) {
        return Err(format!(
            "{label} requires {} through {} hexadecimal digits",
            minimum * 2,
            maximum * 2
        ));
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(bytes.len() / 2)
        .map_err(|_| format!("could not allocate {label}"))?;
    for &[high, low] in bytes.as_chunks::<2>().0 {
        let high = hex_nibble(high).ok_or_else(|| format!("{label} contains non-hex data"))?;
        let low = hex_nibble(low).ok_or_else(|| format!("{label} contains non-hex data"))?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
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

fn lldp_med_application(value: &str) -> Result<l2_active::discovery::LldpMedApplication, String> {
    match value {
        "voice" => Ok(l2_active::discovery::LldpMedApplication::Voice),
        "voice-signaling" => Ok(l2_active::discovery::LldpMedApplication::VoiceSignaling),
        _ => Err("LLDP-MED application must be voice or voice-signaling".into()),
    }
}

fn dcbx_u8_array(value: &str) -> Result<[u8; 8], String> {
    let values = value
        .split(',')
        .map(|item| item.parse::<u8>().map_err(|_| "invalid DCBX byte"))
        .collect::<Result<Vec<_>, _>>()?;
    values
        .try_into()
        .map_err(|_| "DCBX profile requires exactly eight comma-separated values".into())
}

fn dcbx_algorithms(value: &str) -> Result<[l2_active::discovery::DcbxTsa; 8], String> {
    let values = value
        .split(',')
        .map(|item| match item {
            "strict" => Ok(l2_active::discovery::DcbxTsa::Strict),
            "credit-based" => Ok(l2_active::discovery::DcbxTsa::CreditBasedShaper),
            "ets" => Ok(l2_active::discovery::DcbxTsa::EnhancedTransmissionSelection),
            "vendor" => Ok(l2_active::discovery::DcbxTsa::VendorSpecific),
            _ => Err("DCBX algorithm must be strict, credit-based, ets, or vendor"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    values
        .try_into()
        .map_err(|_| "DCBX profile requires exactly eight comma-separated algorithms".into())
}

fn dcbx_application(value: &str) -> Result<l2_active::discovery::DcbxApplication, String> {
    let mut fields = value.split(':');
    let priority = fields
        .next()
        .ok_or("missing DCBX priority")?
        .parse::<u8>()
        .map_err(|_| "invalid DCBX priority")?;
    let selector = match fields.next().ok_or("missing DCBX selector")? {
        "ethertype" => l2_active::discovery::DcbxApplicationSelector::EtherType,
        "tcp" => l2_active::discovery::DcbxApplicationSelector::TcpOrSctp,
        "udp" => l2_active::discovery::DcbxApplicationSelector::UdpOrDccp,
        "any" => l2_active::discovery::DcbxApplicationSelector::AnyTransportPort,
        _ => return Err("DCBX selector must be ethertype, tcp, udp, or any".into()),
    };
    let protocol = parse_u16_auto(fields.next().ok_or("missing DCBX protocol")?)?;
    if fields.next().is_some() {
        return Err("DCBX application has too many fields".into());
    }
    l2_active::discovery::DcbxApplication::new(priority, selector, protocol)
        .map_err(|error| error.to_string())
}

fn parse_u16_auto(value: &str) -> Result<u16, String> {
    value
        .strip_prefix("0x")
        .map_or_else(|| value.parse::<u16>(), |hex| u16::from_str_radix(hex, 16))
        .map_err(|_| "invalid 16-bit protocol value".into())
}

fn pagp_learn(value: &str) -> Result<l2_active::pagp::PagpLearnCapability, String> {
    match value {
        "source" => Ok(l2_active::pagp::PagpLearnCapability::SourceBased),
        "arbitrary" => Ok(l2_active::pagp::PagpLearnCapability::Arbitrary),
        _ => Err("PAgP learn capability must be source or arbitrary".into()),
    }
}

fn udld_opcode(value: &str) -> Result<l2_active::udld::UdldOpcode, String> {
    match value {
        "probe" => Ok(l2_active::udld::UdldOpcode::Probe),
        "echo" => Ok(l2_active::udld::UdldOpcode::Echo),
        _ => Err("UDLD opcode must be probe or echo".into()),
    }
}
