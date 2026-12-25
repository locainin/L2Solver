//! Immutable check catalog assembled in stable operator-facing order

use super::MAX_PLAN_ENTRIES;
use super::types::{
    Capability, CheckCategory, CheckDescriptor, CleanupPolicy, PolicyRequirement, Requirement,
    RiskClass,
};
use l2_discovery::Protocol;
use std::time::Duration;

const fn passive(
    id: &'static str,
    title: &'static str,
    category: CheckCategory,
    prerequisites: &'static [Requirement],
) -> CheckDescriptor {
    CheckDescriptor {
        id,
        title,
        category,
        prerequisites,
        risk: RiskClass::Passive,
        required_agents: 0,
        packet_budget: 0,
        byte_budget: 0,
        duration_budget: Duration::ZERO,
        cleanup: CleanupPolicy::None,
    }
}

#[derive(Clone, Copy)]
struct ActiveBudget {
    risk: RiskClass,
    agents: usize,
    packets: u64,
    duration_secs: u64,
    cleanup: CleanupPolicy,
}

const SMALL_STATEFUL: ActiveBudget = ActiveBudget {
    risk: RiskClass::Stateful,
    agents: 1,
    packets: 128,
    duration_secs: 20,
    cleanup: CleanupPolicy::Verified,
};
const MEDIUM_STATEFUL: ActiveBudget = ActiveBudget {
    risk: RiskClass::Stateful,
    agents: 1,
    packets: 256,
    duration_secs: 30,
    cleanup: CleanupPolicy::Verified,
};
const LARGE_STATEFUL: ActiveBudget = ActiveBudget {
    risk: RiskClass::Stateful,
    agents: 1,
    packets: 512,
    duration_secs: 60,
    cleanup: CleanupPolicy::Verified,
};
const MEDIUM_SAFE_ACTIVE: ActiveBudget = ActiveBudget {
    risk: RiskClass::SafeActive,
    agents: 2,
    packets: 256,
    duration_secs: 30,
    cleanup: CleanupPolicy::Verified,
};
const LARGE_SAFE_ACTIVE: ActiveBudget = ActiveBudget {
    risk: RiskClass::SafeActive,
    agents: 2,
    packets: 512,
    duration_secs: 60,
    cleanup: CleanupPolicy::Verified,
};
const MEDIUM_DISRUPTIVE: ActiveBudget = ActiveBudget {
    risk: RiskClass::Disruptive,
    agents: 1,
    packets: 256,
    duration_secs: 30,
    cleanup: CleanupPolicy::Verified,
};

const fn active(
    id: &'static str,
    title: &'static str,
    category: CheckCategory,
    prerequisites: &'static [Requirement],
    budget: ActiveBudget,
) -> CheckDescriptor {
    CheckDescriptor {
        id,
        title,
        category,
        prerequisites,
        risk: budget.risk,
        required_agents: budget.agents,
        packet_budget: budget.packets,
        byte_budget: budget.packets * 256,
        duration_budget: Duration::from_secs(budget.duration_secs),
        cleanup: budget.cleanup,
    }
}

const fn req_policy(policy: PolicyRequirement) -> &'static [Requirement] {
    match policy {
        PolicyRequirement::AllowedVlans => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::AllowedVlans),
        ],
        PolicyRequirement::LldpVisibility => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::LldpVisibility),
        ],
        PolicyRequirement::PriorityTaggedFrames => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::PriorityTaggedFrames),
        ],
        PolicyRequirement::StpEndpointVisibility => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::StpEndpointVisibility),
        ],
        PolicyRequirement::UntaggedFrames => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::UntaggedFrames),
        ],
        PolicyRequirement::MaximumVlanDepth => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::MaximumVlanDepth),
        ],
        PolicyRequirement::ProtocolPolicy => &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::ProtocolPolicy),
        ],
        PolicyRequirement::Dot1xRequired
        | PolicyRequirement::ExpectedStpRoot
        | PolicyRequirement::SegmentationPaths => &[],
    }
}

const SEG_REQS: &[Requirement] = &[
    Requirement::Capture,
    Requirement::Policy(PolicyRequirement::SegmentationPaths),
    Requirement::Capability(Capability::ActiveTransmit),
    Requirement::AgentsAtLeast(2),
];

const DISRUPTIVE_CAPTURE_REQS: &[Requirement] = &[
    Requirement::Capture,
    Requirement::Capability(Capability::DisruptiveProbe),
    Requirement::AgentsAtLeast(1),
];

// Keep this table lexicographically ordered so JSON and terminal output are stable
pub(super) const CATALOG: &[CheckDescriptor] = &[
    active(
        "ARP-001",
        "ARP protection validation",
        CheckCategory::ArpProtection,
        &[
            Requirement::DiscoveryHint(Protocol::Arp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "ARP-CONFLICT-001",
        "Conflicting ARP claim observation",
        CheckCategory::ArpProtection,
        &[Requirement::Observed(Protocol::Arp)],
    ),
    passive(
        "ARP-INVENTORY-001",
        "ARP identity and conflict inventory",
        CheckCategory::ArpProtection,
        &[Requirement::Observed(Protocol::Arp)],
    ),
    passive(
        "CDP-OBS-001",
        "CDP control-plane fingerprint inventory",
        CheckCategory::NeighborDiscovery,
        &[Requirement::Observed(Protocol::Cdp)],
    ),
    passive(
        "CTRL-POLICY-001",
        "Control-protocol exposure policy comparison",
        CheckCategory::AccessControl,
        req_policy(PolicyRequirement::ProtocolPolicy),
    ),
    active(
        "DHCP-001",
        "DHCP snooping validation",
        CheckCategory::DhcpProtection,
        &[
            Requirement::DiscoveryHint(Protocol::Dhcp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "DHCP-INVENTORY-001",
        "DHCP participant inventory",
        CheckCategory::DhcpProtection,
        &[Requirement::Observed(Protocol::Dhcp)],
    ),
    passive(
        "DHCP-MULTIPLE-001",
        "Multiple DHCP server observation",
        CheckCategory::DhcpProtection,
        &[Requirement::Observed(Protocol::Dhcp)],
    ),
    active(
        "DHCPV6-GUARD-001",
        "DHCPv6 Guard validation",
        CheckCategory::Ipv6Protection,
        &[
            Requirement::DiscoveryHint(Protocol::Dhcpv6),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "DHCPV6-OBS-001",
        "DHCPv6 participant inventory",
        CheckCategory::Ipv6Protection,
        &[Requirement::Observed(Protocol::Dhcpv6)],
    ),
    active(
        "DOT1X-001",
        "802.1X enforcement validation",
        CheckCategory::AccessControl,
        &[
            Requirement::DiscoveryHint(Protocol::Eapol),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::Capability(Capability::AuthenticatedEndpoint),
            Requirement::AgentsAtLeast(1),
        ],
        LARGE_STATEFUL,
    ),
    passive(
        "DOT1X-OBS-001",
        "802.1X control-plane inventory",
        CheckCategory::AccessControl,
        &[Requirement::Observed(Protocol::Eapol)],
    ),
    active(
        "DOT1X-POLICY-001",
        "Required 802.1X enforcement validation",
        CheckCategory::AccessControl,
        &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::Dot1xRequired),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::Capability(Capability::AuthenticatedEndpoint),
            Requirement::AgentsAtLeast(1),
        ],
        LARGE_STATEFUL,
    ),
    active(
        "DTP-001",
        "Trunk negotiation validation",
        CheckCategory::Trunking,
        &[
            Requirement::DiscoveryHint(Protocol::Dtp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        SMALL_STATEFUL,
    ),
    passive(
        "DTP-OBS-001",
        "DTP exposure inventory",
        CheckCategory::Trunking,
        &[Requirement::Observed(Protocol::Dtp)],
    ),
    passive(
        "HSRP-OBS-001",
        "HSRP participant inventory",
        CheckCategory::FirstHopRedundancy,
        &[Requirement::Observed(Protocol::Hsrp)],
    ),
    passive(
        "IGMP-OBS-001",
        "IGMP control-plane inventory",
        CheckCategory::Multicast,
        &[Requirement::Observed(Protocol::Igmp)],
    ),
    active(
        "IGMP-SNOOP-001",
        "IGMP snooping validation",
        CheckCategory::Multicast,
        &[
            Requirement::DiscoveryHint(Protocol::Igmp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(2),
        ],
        MEDIUM_SAFE_ACTIVE,
    ),
    active(
        "IPV6-001",
        "IPv6 router-advertisement protection validation",
        CheckCategory::Ipv6Protection,
        &[
            Requirement::DiscoveryHint(Protocol::Ipv6Ra),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "IPV6-ND-001",
        "IPv6 neighbor-discovery inventory",
        CheckCategory::Ipv6Protection,
        &[Requirement::Observed(Protocol::Ipv6Nd)],
    ),
    passive(
        "IPV6-RA-MULTIPLE-001",
        "Multiple IPv6 router observation",
        CheckCategory::Ipv6Protection,
        &[Requirement::Observed(Protocol::Ipv6Ra)],
    ),
    passive(
        "IPV6-RA-OBS-001",
        "IPv6 router-advertisement inventory",
        CheckCategory::Ipv6Protection,
        &[Requirement::Observed(Protocol::Ipv6Ra)],
    ),
    active(
        "LACP-001",
        "Link aggregation validation",
        CheckCategory::Aggregation,
        &[
            Requirement::DiscoveryHint(Protocol::Lacp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        ActiveBudget {
            cleanup: CleanupPolicy::Required,
            ..SMALL_STATEFUL
        },
    ),
    passive(
        "LACP-OBS-001",
        "LACP control-plane fingerprint inventory",
        CheckCategory::Aggregation,
        &[Requirement::Observed(Protocol::Lacp)],
    ),
    passive(
        "LLDP-001",
        "LLDP neighbor inventory",
        CheckCategory::NeighborDiscovery,
        &[Requirement::Observed(Protocol::Lldp)],
    ),
    passive(
        "LLDP-002",
        "LLDP visibility policy comparison",
        CheckCategory::NeighborDiscovery,
        req_policy(PolicyRequirement::LldpVisibility),
    ),
    active(
        "LOOP-001",
        "Loop-protection behavior validation",
        CheckCategory::Resilience,
        &[
            Requirement::DiscoveryHint(Protocol::Stp),
            Requirement::Capability(Capability::DisruptiveProbe),
            Requirement::AgentsAtLeast(1),
        ],
        ActiveBudget {
            risk: RiskClass::Disruptive,
            ..SMALL_STATEFUL
        },
    ),
    active(
        "MACSEC-001",
        "MACsec policy validation",
        CheckCategory::LinkSecurity,
        &[
            Requirement::DiscoveryHint(Protocol::Macsec),
            Requirement::Capability(Capability::StatefulProbe),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "MACSEC-OBS-001",
        "MACsec data-plane inventory",
        CheckCategory::LinkSecurity,
        &[Requirement::Observed(Protocol::Macsec)],
    ),
    active(
        "MACTABLE-001",
        "Forwarding-table resource validation",
        CheckCategory::Resilience,
        DISRUPTIVE_CAPTURE_REQS,
        MEDIUM_DISRUPTIVE,
    ),
    passive(
        "MDNS-OBS-001",
        "mDNS broadcast-domain inventory",
        CheckCategory::BroadcastHygiene,
        &[Requirement::Observed(Protocol::Mdns)],
    ),
    passive(
        "MKA-OBS-001",
        "MACsec Key Agreement inventory",
        CheckCategory::LinkSecurity,
        &[Requirement::Observed(Protocol::Mka)],
    ),
    passive(
        "MLD-001",
        "MLD control-plane inventory",
        CheckCategory::Multicast,
        &[Requirement::Observed(Protocol::Mld)],
    ),
    active(
        "MLD-SNOOP-001",
        "MLD snooping validation",
        CheckCategory::Multicast,
        &[
            Requirement::DiscoveryHint(Protocol::Mld),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(2),
        ],
        MEDIUM_SAFE_ACTIVE,
    ),
    passive(
        "NETBIOS-OBS-001",
        "NetBIOS broadcast-domain inventory",
        CheckCategory::BroadcastHygiene,
        &[Requirement::Observed(Protocol::Netbios)],
    ),
    passive(
        "PAGP-OBS-001",
        "PAgP control-plane fingerprint inventory",
        CheckCategory::Aggregation,
        &[Requirement::Observed(Protocol::Pagp)],
    ),
    active(
        "PORTSEC-001",
        "Port-security threshold validation",
        CheckCategory::AccessControl,
        DISRUPTIVE_CAPTURE_REQS,
        MEDIUM_DISRUPTIVE,
    ),
    passive(
        "PVST-OBS-001",
        "PVST+ control-plane inventory",
        CheckCategory::SpanningTree,
        &[Requirement::Observed(Protocol::PvstPlus)],
    ),
    active(
        "SEG-001",
        "Segmentation and client-isolation validation",
        CheckCategory::Segmentation,
        SEG_REQS,
        LARGE_SAFE_ACTIVE,
    ),
    active(
        "SEG-BROADCAST-001",
        "Broadcast boundary validation",
        CheckCategory::Segmentation,
        SEG_REQS,
        LARGE_SAFE_ACTIVE,
    ),
    active(
        "SEG-CLIENT-001",
        "Client-isolation validation",
        CheckCategory::Segmentation,
        SEG_REQS,
        LARGE_SAFE_ACTIVE,
    ),
    active(
        "SEG-MULTICAST-001",
        "Multicast boundary validation",
        CheckCategory::Segmentation,
        SEG_REQS,
        LARGE_SAFE_ACTIVE,
    ),
    active(
        "SEG-UNKNOWN-UNICAST-001",
        "Unknown-unicast boundary validation",
        CheckCategory::Segmentation,
        SEG_REQS,
        LARGE_SAFE_ACTIVE,
    ),
    passive(
        "SSDP-OBS-001",
        "SSDP broadcast-domain inventory",
        CheckCategory::BroadcastHygiene,
        &[Requirement::Observed(Protocol::Ssdp)],
    ),
    active(
        "STORM-001",
        "Storm-control behavior validation",
        CheckCategory::Resilience,
        DISRUPTIVE_CAPTURE_REQS,
        MEDIUM_DISRUPTIVE,
    ),
    passive(
        "STP-001",
        "STP topology inventory",
        CheckCategory::SpanningTree,
        &[Requirement::Observed(Protocol::Stp)],
    ),
    passive(
        "STP-002",
        "Expected STP root comparison",
        CheckCategory::SpanningTree,
        &[
            Requirement::Observed(Protocol::Stp),
            Requirement::Policy(PolicyRequirement::ExpectedStpRoot),
            Requirement::StpRootAdvertisement,
        ],
    ),
    passive(
        "STP-003",
        "Endpoint STP visibility policy comparison",
        CheckCategory::SpanningTree,
        req_policy(PolicyRequirement::StpEndpointVisibility),
    ),
    passive(
        "STP-CHANGE-001",
        "STP root advertisement change observation",
        CheckCategory::SpanningTree,
        &[
            Requirement::Observed(Protocol::Stp),
            Requirement::StpRootAdvertisement,
        ],
    ),
    active(
        "STP-GUARD-001",
        "BPDU Guard and root protection validation",
        CheckCategory::SpanningTree,
        &[
            Requirement::DiscoveryHint(Protocol::Stp),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(1),
        ],
        MEDIUM_STATEFUL,
    ),
    passive(
        "VLAN-001",
        "Allowed VLAN policy comparison",
        CheckCategory::Vlan,
        req_policy(PolicyRequirement::AllowedVlans),
    ),
    passive(
        "VLAN-002",
        "Untagged-frame policy comparison",
        CheckCategory::Vlan,
        req_policy(PolicyRequirement::UntaggedFrames),
    ),
    passive(
        "VLAN-003",
        "VLAN tag-depth policy comparison",
        CheckCategory::Vlan,
        req_policy(PolicyRequirement::MaximumVlanDepth),
    ),
    passive(
        "VLAN-004",
        "Priority-tagged frame policy comparison",
        CheckCategory::Vlan,
        req_policy(PolicyRequirement::PriorityTaggedFrames),
    ),
    active(
        "VLAN-QINQ-001",
        "QinQ boundary validation",
        CheckCategory::Vlan,
        &[
            Requirement::Capture,
            Requirement::Policy(PolicyRequirement::SegmentationPaths),
            Requirement::Policy(PolicyRequirement::MaximumVlanDepth),
            Requirement::Capability(Capability::ActiveTransmit),
            Requirement::AgentsAtLeast(2),
        ],
        LARGE_SAFE_ACTIVE,
    ),
    passive(
        "VRRP-OBS-001",
        "VRRP participant inventory",
        CheckCategory::FirstHopRedundancy,
        &[Requirement::Observed(Protocol::Vrrp)],
    ),
    passive(
        "VTP-OBS-001",
        "VTP control-plane inventory",
        CheckCategory::Trunking,
        &[Requirement::Observed(Protocol::Vtp)],
    ),
];

const _: () = assert!(CATALOG.len() <= MAX_PLAN_ENTRIES);
