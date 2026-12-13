use std::collections::BTreeSet;

use l2_onpath::{
    ActivityClass, AddressFamily, CheckKind, MAX_CHECKS, ProtocolFamily, RiskClass, catalog,
    descriptor,
};

#[test]
fn catalog_covers_requested_checks_and_metadata() {
    let required = [
        CheckKind::ArpSpoofSusceptibility,
        CheckKind::GratuitousArp,
        CheckKind::GatewayConflict,
        CheckKind::HostConflict,
        CheckKind::Dai,
        CheckKind::SourceGuard,
        CheckKind::StaticArp,
        CheckKind::DuplicateAddressHandling,
        CheckKind::ArpMitmProof,
        CheckKind::NdpSpoofSusceptibility,
        CheckKind::UnsolicitedNa,
        CheckKind::RouterImpersonation,
        CheckKind::RaGuard,
        CheckKind::Dhcpv6Guard,
        CheckKind::NdpMitmProof,
        CheckKind::PortSecurity,
        CheckKind::StickyMacMove,
        CheckKind::UnknownUnicast,
        CheckKind::ClientPvlanIsolation,
        CheckKind::MacAging,
        CheckKind::BoundedMacPopulation,
        CheckKind::DisruptiveCamProtection,
    ];
    let ids: BTreeSet<_> = catalog().iter().map(|item| item.id()).collect();
    assert_eq!(
        (catalog().len(), MAX_CHECKS),
        (required.len(), required.len())
    );
    assert!(catalog().iter().map(|item| item.kind()).eq(required));
    for kind in required {
        let item = descriptor(kind);
        assert_eq!(item.kind(), kind);
        assert!(ids.contains(item.id()));
        assert!(
            item.budget().packets() > 0
                && item.budget().bytes() > 0
                && item.budget().duration_millis() > 0
        );
        assert!(item.physical_integration_gated());
    }

    assert_eq!(
        descriptor(CheckKind::NdpSpoofSusceptibility).family(),
        ProtocolFamily::NdpIpv6
    );
    assert_eq!(
        descriptor(CheckKind::PortSecurity).family(),
        ProtocolFamily::MacSwitch
    );
    assert_eq!(
        descriptor(CheckKind::DisruptiveCamProtection).activity(),
        ActivityClass::Disruptive
    );
    assert_eq!(
        descriptor(CheckKind::ArpMitmProof).risk(),
        RiskClass::Critical
    );
    assert_eq!(
        CheckKind::DisruptiveCamProtection.descriptor().id(),
        "MAC-CAM-PROTECTION-001"
    );
}

#[test]
fn catalog_entry_fields() {
    let item = descriptor(CheckKind::ArpSpoofSusceptibility);
    assert_eq!(
        (
            item.kind(),
            item.id(),
            item.title(),
            item.family(),
            item.activity(),
            item.risk()
        ),
        (
            CheckKind::ArpSpoofSusceptibility,
            "ARP-SPOOF-001",
            "ARP spoof susceptibility",
            ProtocolFamily::ArpIpv4,
            ActivityClass::Stateful,
            RiskClass::High
        )
    );
    assert_eq!(
        (
            item.packet_budget(),
            item.byte_budget(),
            item.duration_budget_millis(),
            item.required_endpoints()
        ),
        (256, 65_536, 30_000, 2)
    );
}

#[test]
fn classification_labels_and_address_families() {
    for (actual, expected) in [
        (ActivityClass::Passive.as_str(), "passive"),
        (ActivityClass::SafeActive.as_str(), "safe_active"),
        (ActivityClass::Stateful.as_str(), "stateful"),
        (ActivityClass::Disruptive.as_str(), "disruptive"),
        (RiskClass::Low.as_str(), "low"),
        (RiskClass::Moderate.as_str(), "moderate"),
        (RiskClass::High.as_str(), "high"),
        (RiskClass::Critical.as_str(), "critical"),
    ] {
        assert_eq!(actual, expected);
    }
    assert!(CheckKind::ArpSpoofSusceptibility.accepts_family(AddressFamily::Ipv4));
    assert!(!CheckKind::ArpSpoofSusceptibility.accepts_family(AddressFamily::Ipv6));
    assert!(CheckKind::PortSecurity.accepts_family(AddressFamily::Ipv4));
    assert!(CheckKind::PortSecurity.accepts_family(AddressFamily::Ipv6));
}
