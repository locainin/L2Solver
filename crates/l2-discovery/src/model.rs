use core::fmt;
use serde::{Deserialize, Serialize};

use crate::{Fingerprint, NetworkAddress};

/// Conservative role inferred directly from one validated protocol envelope
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRole {
    AccessControlParticipant,
    AddressClaim,
    AddressProbe,
    AggregationParticipant,
    ControlPlaneParticipant,
    DhcpClient,
    DhcpServer,
    Dhcpv6Participant,
    FirstHopRouter,
    Ipv6Neighbor,
    Ipv6Router,
    LinkSecurityParticipant,
    MulticastParticipant,
}

impl IdentityRole {
    /// Stable operator-facing role label
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessControlParticipant => "access-control participant",
            Self::AddressClaim => "address claim",
            Self::AddressProbe => "address probe",
            Self::AggregationParticipant => "aggregation participant",
            Self::ControlPlaneParticipant => "control-plane participant",
            Self::DhcpClient => "DHCP client",
            Self::DhcpServer => "DHCP server",
            Self::Dhcpv6Participant => "DHCPv6 participant",
            Self::FirstHopRouter => "first-hop router participant",
            Self::Ipv6Neighbor => "IPv6 neighbor-discovery participant",
            Self::Ipv6Router => "IPv6 router",
            Self::LinkSecurityParticipant => "link-security participant",
            Self::MulticastParticipant => "multicast participant",
        }
    }
}

impl fmt::Display for IdentityRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Bounded identity material associated with one observed protocol frame
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProtocolIdentity {
    pub role: IdentityRole,
    /// Ethernet source that actually carried the frame
    pub source_mac: [u8; 6],
    /// Protocol-claimed hardware address when distinct evidence exists
    pub claimed_mac: Option<[u8; 6]>,
    /// Protocol or IP envelope address claimed by the source
    pub address: Option<NetworkAddress>,
}

/// Fingerprint plus identity facts that are safe to retain from that status
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Discovery {
    pub fingerprint: Fingerprint,
    pub identity: Option<ProtocolIdentity>,
}
