//! `DHCPv4` and `DHCPv6` discovery, server-assessment, release, and Shield CLI arguments

use std::net::{Ipv4Addr, Ipv6Addr};

use clap::{Args, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_onpath::MacAddress;

use super::{
    parsers::{duid, hex_3, interface_selector, ipv4_address, ipv4_literal, mac_address},
    root::SessionArgs,
};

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
pub struct Dhcpv6Duid(pub(super) Vec<u8>);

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
