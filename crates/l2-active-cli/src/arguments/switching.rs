//! Switching control-plane CLI arguments for DTP, VTP, and STP/RSTP/MSTP/PVST+

use std::{net::Ipv4Addr, path::PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    parsers::{dtp_domain, hex_16, interface_selector, mac_address, stp_region, vtp_text},
    root::{ListenArgs, SessionArgs},
};
use crate::observer_arguments::ObserveArgs;

/// Supported DTP observation and active assessment operations
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum DtpCommand {
    /// Collect DTP advertisements without transmitting
    Observe(ObserveArgs),
    /// Send three Dynamic Desirable advertisements and classify switch responses
    Negotiate(DtpNegotiateArgs),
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
