//! Stable product identifiers for extended active-assessment capabilities

/// One extended capability that must remain reachable across the core, Linux, and CLI layers
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum CapabilityId {
    /// Router Advertisement Guard assessment
    RaGuard,
    /// `DHCPv6` Shield assessment
    Dhcpv6Shield,
    /// Neighbor Advertisement override assessment
    NeighborOverride,
    /// VLAN-tagged ARP claim and restoration assessment
    TaggedArp,
    /// Provider-bridge `QinQ` matrix assessment
    ProviderQinq,
    /// Authenticated VXLAN data-plane assessment
    Vxlan,
    /// Authenticated Cisco ISL canary assessment
    IslCanary,
    /// Spanning-tree identity-load assessment
    StpLoad,
    /// Spanning-tree alternate-role assessment
    StpAlternate,
    /// Multiple Spanning Tree Protocol assessment
    Mstp,
    /// Per-VLAN Spanning Tree Plus assessment
    Pvst,
    /// Cisco Discovery Protocol refresh assessment
    CdpRefresh,
    /// Link Layer Discovery Protocol Media Endpoint Discovery assessment
    LldpMed,
    /// Data Center Bridging Exchange assessment
    Dcbx,
    /// Hot Standby Router Protocol advertisement assessment
    HsrpAdvertisement,
    /// Virtual Router Redundancy Protocol version 3 assessment
    VrrpV3,
    /// Gateway Load Balancing Protocol observation and assessment
    Glbp,
    /// Link Aggregation Control Protocol assessment
    Lacp,
    /// Port Aggregation Protocol assessment
    Pagp,
    /// Unidirectional Link Detection assessment
    Udld,
    /// `MACsec` Key Agreement posture assessment
    MkaPosture,
    /// EAPOL-Key posture and relay assessment
    EapolKey,
    /// Point-to-Point Protocol over Ethernet discovery assessment
    PppoeDiscovery,
    /// VLAN Trunking Protocol database acquisition
    VtpDatabaseAcquisition,
}

/// Extended capabilities implemented by the protocol core
///
/// Linux integration and the packaged CLI maintain independent lists. Their tests compare all
/// three lists so adding a core-only engine cannot silently look like a shipped feature.
pub const EXTENDED_CAPABILITIES: &[CapabilityId] = &[
    CapabilityId::RaGuard,
    CapabilityId::Dhcpv6Shield,
    CapabilityId::NeighborOverride,
    CapabilityId::TaggedArp,
    CapabilityId::ProviderQinq,
    CapabilityId::Vxlan,
    CapabilityId::IslCanary,
    CapabilityId::StpLoad,
    CapabilityId::StpAlternate,
    CapabilityId::Mstp,
    CapabilityId::Pvst,
    CapabilityId::CdpRefresh,
    CapabilityId::LldpMed,
    CapabilityId::Dcbx,
    CapabilityId::HsrpAdvertisement,
    CapabilityId::VrrpV3,
    CapabilityId::Glbp,
    CapabilityId::Lacp,
    CapabilityId::Pagp,
    CapabilityId::Udld,
    CapabilityId::MkaPosture,
    CapabilityId::EapolKey,
    CapabilityId::PppoeDiscovery,
    CapabilityId::VtpDatabaseAcquisition,
];

const fn capability_index(id: CapabilityId) -> usize {
    match id {
        CapabilityId::RaGuard => 0,
        CapabilityId::Dhcpv6Shield => 1,
        CapabilityId::NeighborOverride => 2,
        CapabilityId::TaggedArp => 3,
        CapabilityId::ProviderQinq => 4,
        CapabilityId::Vxlan => 5,
        CapabilityId::IslCanary => 6,
        CapabilityId::StpLoad => 7,
        CapabilityId::StpAlternate => 8,
        CapabilityId::Mstp => 9,
        CapabilityId::Pvst => 10,
        CapabilityId::CdpRefresh => 11,
        CapabilityId::LldpMed => 12,
        CapabilityId::Dcbx => 13,
        CapabilityId::HsrpAdvertisement => 14,
        CapabilityId::VrrpV3 => 15,
        CapabilityId::Glbp => 16,
        CapabilityId::Lacp => 17,
        CapabilityId::Pagp => 18,
        CapabilityId::Udld => 19,
        CapabilityId::MkaPosture => 20,
        CapabilityId::EapolKey => 21,
        CapabilityId::PppoeDiscovery => 22,
        CapabilityId::VtpDatabaseAcquisition => 23,
    }
}

// Fail compilation if any CapabilityId variant is missing, duplicated, or out of order
const _: () = {
    let mut remaining = EXTENDED_CAPABILITIES;
    let mut index = 0;
    while let [first, rest @ ..] = remaining {
        assert!(capability_index(*first) == index);
        remaining = rest;
        index += 1;
    }
    assert!(index == 24);
};
