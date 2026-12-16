//! Link aggregation, link integrity, 802.1X/EAPOL, and `PPPoE` CLI arguments

use clap::{Args, Subcommand};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    parsers::{
        cdp_identity, interface_selector, mac_address, pagp_learn, pppoe_service_name, udld_opcode,
    },
    root::SessionArgs,
};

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

/// Supported bounded `PPPoE` operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum PppoeCommand {
    /// Send one PADI and collect Host-Uniq-correlated PADO replies
    Discover(PppoeDiscoverArgs),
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
