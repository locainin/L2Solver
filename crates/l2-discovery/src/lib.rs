//! Passive discovery applies identity policy to bounded wire observations

#![forbid(unsafe_code)]

mod identity;
mod model;

use l2_core::EthernetFrame;

pub use l2_codecs::passive::{
    ArpPacket, Fingerprint, FingerprintStatus, FragmentPacket, IpFamily, IpHeader, IpPacket,
    MAX_IPV6_EXTENSION_HEADERS, NetworkAddress, Protocol, TransportHeader, TransportPacket,
    arp_packet, dns, fingerprint, fragment_packet, fragment_packet_from_payload,
    fragment_transport, ip_header, ip_header_from_payload, ip_packet, ip_packet_from_payload, link,
    tcp_prefix_from_payload, truncated_tcp_tuple_from_payload,
};
pub use model::{Discovery, IdentityRole, ProtocolIdentity};

/// Discover a protocol fingerprint and identity facts valid for its status
#[must_use]
pub fn discover(frame: &EthernetFrame<'_>) -> Option<Discovery> {
    let fingerprint = fingerprint(frame)?;
    Some(Discovery {
        fingerprint,
        identity: identity::extract(frame, fingerprint),
    })
}
