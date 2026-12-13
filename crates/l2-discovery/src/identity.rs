//! Identity extraction runs only after structural fingerprint validation

use crate::{
    Fingerprint, FingerprintStatus, IdentityRole, NetworkAddress, Protocol, ProtocolIdentity,
    arp_packet, ip_packet,
};
use l2_core::EthernetFrame;

pub fn extract(frame: &EthernetFrame<'_>, fingerprint: Fingerprint) -> Option<ProtocolIdentity> {
    if fingerprint.status != FingerprintStatus::Observed {
        return None;
    }
    match fingerprint.protocol {
        Protocol::Arp => arp(frame),
        Protocol::Dhcp => ip(frame, IdentityRole::DhcpClient),
        // Version two contributes a diagnostic observation only, preserving identity policy
        Protocol::Hsrp if ip_packet(frame)?.transport?.payload.first() == Some(&1) => None,
        Protocol::Hsrp | Protocol::Vrrp => ip(frame, IdentityRole::FirstHopRouter),
        Protocol::Ipv6Ra => ip(frame, IdentityRole::Ipv6Router),
        Protocol::Ipv6Nd => ip(frame, IdentityRole::Ipv6Neighbor),
        Protocol::Mld | Protocol::Igmp | Protocol::Netbios | Protocol::Mdns | Protocol::Ssdp => {
            ip(frame, IdentityRole::MulticastParticipant)
        }
        Protocol::Dhcpv6 => ip(frame, IdentityRole::Dhcpv6Participant),
        Protocol::Eapol => Some(outer(frame, IdentityRole::AccessControlParticipant)),
        Protocol::Lacp | Protocol::Pagp => Some(outer(frame, IdentityRole::AggregationParticipant)),
        Protocol::Macsec | Protocol::Mka => {
            Some(outer(frame, IdentityRole::LinkSecurityParticipant))
        }
        Protocol::Cdp
        | Protocol::Dtp
        | Protocol::Vtp
        | Protocol::PvstPlus
        | Protocol::CiscoSnap
        | Protocol::Lldp
        | Protocol::Stp => Some(outer(frame, IdentityRole::ControlPlaneParticipant)),
    }
}

fn arp(frame: &EthernetFrame<'_>) -> Option<ProtocolIdentity> {
    let packet = arp_packet(frame)?;
    let address = packet
        .is_binding_claim()
        .then_some(NetworkAddress::Ipv4(packet.sender_ip));
    Some(ProtocolIdentity {
        // Probes ask about a target address and do not claim the all-zero sender address
        role: if packet.operation == 1 && packet.sender_ip == [0; 4] {
            IdentityRole::AddressProbe
        } else {
            IdentityRole::AddressClaim
        },
        source_mac: frame.source,
        claimed_mac: Some(packet.sender_mac),
        address,
    })
}

fn ip(frame: &EthernetFrame<'_>, default_role: IdentityRole) -> Option<ProtocolIdentity> {
    // Only observed packets reach this point, so the full IP envelope must be present
    let packet = ip_packet(frame)?;
    let role = match (default_role, packet.ports()) {
        (IdentityRole::DhcpClient, Some((67, _))) => IdentityRole::DhcpServer,
        _ => default_role,
    };
    // An unspecified source carries no address claim
    let address = match packet.source {
        NetworkAddress::Ipv4(bytes) if bytes == [0; 4] => None,
        NetworkAddress::Ipv6(bytes) if bytes == [0; 16] => None,
        source => Some(source),
    };
    Some(ProtocolIdentity {
        address,
        ..outer(frame, role)
    })
}

const fn outer(frame: &EthernetFrame<'_>, role: IdentityRole) -> ProtocolIdentity {
    ProtocolIdentity {
        role,
        source_mac: frame.source,
        claimed_mac: None,
        address: None,
    }
}
