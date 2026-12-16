//! Link discovery CLI arguments for CDP, LLDP-MED, and IEEE DCBX

use std::net::Ipv4Addr;

use clap::{Args, Subcommand};
use l2_active_linux::InterfaceSelector;

use super::{
    parsers::{
        cdp_device_prefix, cdp_identity, dcbx_algorithms, dcbx_application, dcbx_u8_array,
        interface_selector, ipv4_address, lldp_med_application,
    },
    root::{ListenArgs, SessionArgs},
};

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
