//! Bounded wire decoders and status classification for saved Ethernet and cooked frames
//!
//! LLDP and STP use the dedicated crate-level decoders. Identity policy belongs
//! to the discovery adapter and is applied only after classification

mod arp;
pub(crate) mod bytes;
mod cdp;
pub(crate) mod dhcp;
mod dispatch;
pub mod dns;
mod eapol;
mod first_hop;
mod fragments;
pub(crate) mod igmp;
mod integrity;
mod ip;
mod ipv4;
mod ipv6;
pub mod link;
mod macsec;
pub(crate) mod mka;
mod model;
mod slow;
pub(crate) mod snap;
mod transport;
mod udp;

pub use arp::{ArpPacket, arp_packet};
pub use dhcp::{Dhcpv6Container, dhcp_message_type, walk_v6};
pub use dispatch::fingerprint;
pub use first_hop::{RedundancyVersion, redundancy_version};
pub use fragments::{
    FragmentPacket, IpFamily, fragment_packet, fragment_packet_from_payload, fragment_transport,
};
pub use integrity::payload_checksum;
pub use ip::{
    IpHeader, IpPacket, ip_header, ip_header_from_payload, ip_packet, ip_packet_from_payload,
    tcp_prefix_from_payload, truncated_tcp_tuple_from_payload,
};
pub use model::{Fingerprint, FingerprintStatus, NetworkAddress, Protocol};
pub use transport::{TransportHeader, TransportPacket};

/// Maximum number of IPv6 extension headers traversed for one packet
///
/// The parser stops before inspecting a ninth extension header. This keeps a
/// hostile extension chain from turning one captured frame into unbounded work.
pub const MAX_IPV6_EXTENSION_HEADERS: usize = 8;
