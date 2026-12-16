//! Packaged extended-capability inventory

use l2_active::CapabilityId;

/// Capabilities exposed by a complete packaged command and result renderer
///
/// This is intentionally independent of the core and Linux inventories. A command enters the
/// list only after its parser, dispatcher, helper path, output, and regression coverage exist.
#[doc(hidden)]
pub const EXTENDED_CLI_CAPABILITIES: &[CapabilityId] = &[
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

/// Return the packaged CLI subcommand path(s) exposing an extended capability
#[doc(hidden)]
#[must_use]
pub const fn cli_subcommand_paths(id: CapabilityId) -> &'static [&'static [&'static str]] {
    match id {
        CapabilityId::RaGuard => &[&["ndp", "ra-guard-assess"]],
        CapabilityId::Dhcpv6Shield => &[&["dhcp", "shield-v6-assess"]],
        CapabilityId::NeighborOverride => &[&["ndp", "override-assess"]],
        CapabilityId::TaggedArp => &[&["arp", "tagged-assess"]],
        CapabilityId::ProviderQinq => &[&["vlan", "provider-qinq"]],
        CapabilityId::Vxlan => &[&["vxlan", "assess"]],
        CapabilityId::IslCanary => &[&["isl", "assess"]],
        CapabilityId::StpLoad => &[&["stp", "load-assess"]],
        CapabilityId::StpAlternate => &[&["stp", "alternate-assess"]],
        CapabilityId::Mstp => &[&["stp", "mstp-assess"]],
        CapabilityId::Pvst => &[&["stp", "pvst-assess"]],
        CapabilityId::CdpRefresh => &[&["discovery", "refresh-cdp"]],
        CapabilityId::LldpMed => &[&["discovery", "assess-lldp-med"]],
        CapabilityId::Dcbx => &[&["discovery", "assess-dcbx"]],
        CapabilityId::HsrpAdvertisement => &[&["hsrp", "advertise"]],
        CapabilityId::VrrpV3 => &[&["vrrp", "advertise"]],
        CapabilityId::Glbp => &[&["glbp", "observe"], &["glbp", "advertise"]],
        CapabilityId::Lacp => &[&["link", "assess-lacp"]],
        CapabilityId::Pagp => &[&["link", "assess-pagp"]],
        CapabilityId::Udld => &[&["link", "assess-udld"]],
        CapabilityId::MkaPosture => &[&["dot1x", "mka-posture"]],
        CapabilityId::EapolKey => &[&["dot1x", "key-relay"]],
        CapabilityId::PppoeDiscovery => &[&["pppoe", "discover"]],
        CapabilityId::VtpDatabaseAcquisition => &[&["vtp", "acquire"]],
        _ => &[],
    }
}
