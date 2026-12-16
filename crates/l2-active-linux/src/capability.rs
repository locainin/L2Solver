//! Extended capabilities reachable through typed Linux intents

use l2_active::CapabilityId;

/// Capabilities with complete typed helper and direct-link integration
///
/// Keep this list independent of the core inventory. The cross-crate reachability test must stay
/// red until every entry has an admitted intent, reconstruction path, membership, and filter.
#[doc(hidden)]
pub const EXTENDED_LINUX_CAPABILITIES: &[CapabilityId] = &[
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

/// Return the closed helper wire tag(s) bound to an extended capability
#[cfg(target_os = "linux")]
#[doc(hidden)]
#[must_use]
pub const fn extended_linux_tags(id: CapabilityId) -> &'static [u8] {
    crate::intent::tags_for_capability(id)
}
