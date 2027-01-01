//! Passive surfaces and anomalies remain separate from asserted policy findings

use crate::{
    Exposure, FingerprintStatus, InterfaceObservation, MisconfigurationKind, NetworkModel,
    Protocol, ResourceLimit, ResourceLimitStatus, Severity, planner::MAX_EXPOSURES,
};
use l2_discovery::IdentityRole;
use std::collections::{BTreeMap, BTreeSet};

/// Case-folded mDNS names per `(section, interface)` mapped to `(display_name, first_packet)`
pub type MdnsNameMap = BTreeMap<(u32, u32), BTreeMap<Vec<u8>, (String, u64)>>;

struct ProtocolExposure {
    check_id: &'static str,
    title: &'static str,
    severity: Severity,
}

/// Build stable, bounded informational rows prioritized so anomalies outrank low-severity noise
pub fn build_exposures_with_mdns(
    interfaces: &[InterfaceObservation],
    network_model: &NetworkModel,
    mdns_names: Option<&MdnsNameMap>,
    limits: &mut ResourceLimitStatus,
) -> Vec<Exposure> {
    let mut ordered: Vec<_> = interfaces.iter().collect();
    // Capture-local ordering is normalized before bounded rows are emitted
    ordered.sort_by_key(|interface| (interface.section, interface.index));
    let mut result = Vec::new();
    // Emit higher-severity anomalies before Info surfaces so LLDP-001 cannot crowd them out
    for interface in &ordered {
        append_misconfigurations(&mut result, interface, limits);
    }
    for interface in &ordered {
        append_stp_changes(&mut result, interface, limits);
    }
    append_model_exposures(&mut result, network_model, limits);
    for interface in &ordered {
        append_protocols(&mut result, interface, mdns_names, limits);
    }
    for interface in &ordered {
        append_stp_visibility(&mut result, interface, limits);
    }
    for interface in &ordered {
        append_lldp(&mut result, interface, limits);
    }
    result
}

fn push_bounded(
    result: &mut Vec<Exposure>,
    limits: &mut ResourceLimitStatus,
    make: impl FnOnce() -> Exposure,
) -> bool {
    if result.len() == MAX_EXPOSURES {
        limits.mark(ResourceLimit::Exposures);
        return false;
    }
    result.push(make());
    true
}

fn append_lldp(
    result: &mut Vec<Exposure>,
    interface: &InterfaceObservation,
    limits: &mut ResourceLimitStatus,
) {
    let source = format!("{}:{}", interface.section, interface.index);
    for neighbor in &interface.neighbors {
        if !push_bounded(result, limits, || Exposure {
            check_id: "LLDP-001".into(),
            severity: Severity::Info,
            title: "LLDP neighbor metadata is visible".into(),
            observed: format!(
                "LLDP neighbor advertised chassis {:?}, port {:?}, and system name {:?}",
                neighbor.chassis_id, neighbor.port_id, neighbor.system_name
            ),
            evidence_packets: vec![neighbor.packet],
            source_interfaces: vec![source.clone()],
            limitations: vec![
                "LLDP identity fields are unauthenticated control-plane claims".into(),
            ],
        }) {
            return;
        }
    }
}

fn append_stp_visibility(
    result: &mut Vec<Exposure>,
    interface: &InterfaceObservation,
    limits: &mut ResourceLimitStatus,
) {
    let Some(packet) = interface.stp_packet else {
        return;
    };
    let source = format!("{}:{}", interface.section, interface.index);
    push_bounded(result, limits, || Exposure {
        check_id: "STP-001".into(),
        severity: Severity::Info,
        title: "STP control-plane traffic is visible".into(),
        observed: format!("{} STP frame(s) observed", interface.stp_frames),
        evidence_packets: vec![packet],
        source_interfaces: vec![source],
        limitations: vec!["Passive STP visibility does not establish root protection".into()],
    });
}

fn append_stp_changes(
    result: &mut Vec<Exposure>,
    interface: &InterfaceObservation,
    limits: &mut ResourceLimitStatus,
) {
    // Root change exposure needs two retained source-scoped advertisements
    if interface.stp.len() < 2 {
        return;
    }
    let source = format!("{}:{}", interface.section, interface.index);
    let first_packet = interface.stp.first().map(|state| state.packet);
    let last_packet = interface.stp.last().map(|state| state.packet);
    let evidence_packets = match (first_packet, last_packet) {
        (Some(first), Some(last)) if first != last => vec![first, last],
        (Some(packet), Some(_) | None) | (None, Some(packet)) => vec![packet],
        (None, None) => Vec::new(),
    };
    push_bounded(result, limits, || Exposure {
        check_id: "STP-CHANGE-001".into(),
        severity: Severity::Medium,
        title: "STP root advertisements changed during the sample".into(),
        observed: format!(
            "{} root advertisement states were observed",
            interface.stp.len()
        ),
        evidence_packets,
        source_interfaces: vec![source],
        limitations: vec![
            "Root changes can be planned maintenance; compare timestamps and topology policy"
                .into(),
        ],
    });
}

fn append_protocols(
    result: &mut Vec<Exposure>,
    interface: &InterfaceObservation,
    mdns_names: Option<&MdnsNameMap>,
    limits: &mut ResourceLimitStatus,
) {
    let source = format!("{}:{}", interface.section, interface.index);
    for observation in &interface.protocols {
        // Malformed and unsupported traffic remains a quality diagnostic
        if observation.status != FingerprintStatus::Observed {
            continue;
        }
        let Some(descriptor) = protocol_exposure(observation.protocol) else {
            continue;
        };
        let mut observed = format!(
            "{} valid {} frame(s) were observed",
            observation.frames, observation.protocol
        );
        let mut evidence_packets = BTreeSet::from([observation.packet]);
        if observation.protocol == Protocol::Mdns
            && let Some(entries) =
                mdns_names.and_then(|map| map.get(&(interface.section, interface.index)))
            && !entries.is_empty()
        {
            let mut display_names: Vec<&str> = entries
                .values()
                .map(|(name, packet)| {
                    evidence_packets.insert(*packet);
                    name.as_str()
                })
                .collect();
            display_names.sort_unstable();
            observed.push_str("; names: ");
            observed.push_str(&display_names.join(", "));
        }
        if !push_bounded(result, limits, || Exposure {
            check_id: descriptor.check_id.into(),
            severity: descriptor.severity,
            title: descriptor.title.into(),
            observed,
            evidence_packets: evidence_packets.into_iter().collect(),
            source_interfaces: vec![source.clone()],
            limitations: vec![
                "Protocol visibility alone does not establish that an active protection is absent"
                    .into(),
            ],
        }) {
            return;
        }
    }
}

const PROTOCOL_EXPOSURES: &[(Protocol, &str, &str, Severity)] = &[
    (
        Protocol::Eapol,
        "DOT1X-OBS-001",
        "802.1X access-control traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Lacp,
        "LACP-OBS-001",
        "LACP aggregation traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Macsec,
        "MACSEC-OBS-001",
        "MACsec data-plane traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Mka,
        "MKA-OBS-001",
        "MACsec Key Agreement traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Hsrp,
        "HSRP-OBS-001",
        "HSRP first-hop redundancy traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Vrrp,
        "VRRP-OBS-001",
        "VRRP first-hop redundancy traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Ipv6Ra,
        "IPV6-RA-OBS-001",
        "IPv6 router advertisements are visible",
        Severity::Info,
    ),
    (
        Protocol::Dhcpv6,
        "DHCPV6-OBS-001",
        "DHCPv6 control traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Igmp,
        "IGMP-OBS-001",
        "IGMP multicast control traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Mdns,
        "MDNS-OBS-001",
        "mDNS service-discovery traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Ssdp,
        "SSDP-OBS-001",
        "SSDP service-discovery traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::Netbios,
        "NETBIOS-OBS-001",
        "NetBIOS broadcast traffic is visible",
        Severity::Low,
    ),
    (
        Protocol::Cdp,
        "CDP-OBS-001",
        "Cisco Discovery Protocol metadata is visible",
        Severity::Info,
    ),
    (
        Protocol::Dtp,
        "DTP-OBS-001",
        "Dynamic trunk negotiation traffic is visible",
        Severity::Low,
    ),
    (
        Protocol::Vtp,
        "VTP-OBS-001",
        "VLAN Trunking Protocol traffic is visible",
        Severity::Low,
    ),
    (
        Protocol::Pagp,
        "PAGP-OBS-001",
        "PAgP aggregation traffic is visible",
        Severity::Info,
    ),
    (
        Protocol::PvstPlus,
        "PVST-OBS-001",
        "PVST+ control-plane traffic is visible",
        Severity::Info,
    ),
];

fn protocol_exposure(protocol: Protocol) -> Option<ProtocolExposure> {
    PROTOCOL_EXPOSURES
        .iter()
        .find(|(candidate, ..)| *candidate == protocol)
        .map(|&(_, check_id, title, severity)| ProtocolExposure {
            check_id,
            title,
            severity,
        })
}

fn append_misconfigurations(
    result: &mut Vec<Exposure>,
    interface: &InterfaceObservation,
    limits: &mut ResourceLimitStatus,
) {
    let source = format!("{}:{}", interface.section, interface.index);
    for item in &interface.misconfigurations {
        let (check_id, severity, title, limitation) = misconfiguration_descriptor(item.kind);
        if !push_bounded(result, limits, || Exposure {
            check_id: check_id.into(),
            severity,
            title: title.into(),
            observed: item.detail.clone(),
            evidence_packets: vec![item.packet],
            source_interfaces: vec![source.clone()],
            limitations: vec![limitation.into()],
        }) {
            return;
        }
    }
}

const fn misconfiguration_descriptor(
    kind: MisconfigurationKind,
) -> (&'static str, Severity, &'static str, &'static str) {
    match kind {
        MisconfigurationKind::HsrpWeakAuth => (
            "HSRP-AUTH-001",
            Severity::High,
            "HSRP lacks authentication or uses default 'cisco' credentials",
            "Restrict HSRP to trusted router interfaces and enable keyed MD5 only where the platform and policy permit it",
        ),
        MisconfigurationKind::HsrpPlaintextAuth => (
            "HSRP-AUTH-002",
            Severity::Medium,
            "HSRP uses plaintext authentication",
            "Remove plaintext authentication and restrict HSRP to trusted router interfaces. Use keyed MD5 only where the platform and policy permit it",
        ),
        MisconfigurationKind::VrrpNoAuth => (
            "VRRP-AUTH-001",
            Severity::Medium,
            "VRRP operates without built-in authentication",
            "Restrict VRRP to isolated router links or protect first-hop traffic with switch ACLs",
        ),
        MisconfigurationKind::VrrpPlaintextAuth => (
            "VRRP-AUTH-002",
            Severity::Medium,
            "VRRPv2 uses deprecated plaintext authentication",
            "Replace VRRPv2 simple-text auth with IPsec/AH or restrict router control plane access",
        ),
        MisconfigurationKind::DtpNegotiableTrunk => (
            "DTP-NEGOTIABLE-001",
            Severity::High,
            "DTP advertises a negotiable trunk mode on the link",
            "Configure explicit switchport mode access and switchport nonegotiate on edge ports",
        ),
        MisconfigurationKind::VtpLegacyVersion => (
            "VTP-LEGACY-001",
            Severity::Medium,
            "Legacy VTP v1/v2 control traffic is exposed on the segment",
            "Disable VTP (transparent/off) or migrate to authenticated VTPv3 restricted to trunks",
        ),
        MisconfigurationKind::DoubleTaggedVlan => (
            "VLAN-DOUBLE-TAG-001",
            Severity::High,
            "Double-tagged 802.1Q/802.1ad Ethernet framing was observed",
            "Verify whether QinQ is intentional; disable native VLAN tagging overlap on access ports",
        ),
        MisconfigurationKind::StpRootPriorityZero => (
            "STP-ROOT-PRIO-001",
            Severity::High,
            "STP BPDU advertises root bridge priority 0",
            "Confirm bridge priority policy and verify BPDU Guard and Root Guard on access ports",
        ),
        MisconfigurationKind::CdpMetadataDisclosure => (
            "CDP-DISCLOSURE-001",
            Severity::Low,
            "CDP discloses software version or management address metadata",
            "Disable CDP on untrusted user-facing access ports",
        ),
    }
}

fn append_model_exposures(
    result: &mut Vec<Exposure>,
    model: &NetworkModel,
    limits: &mut ResourceLimitStatus,
) {
    for conflict in &model.address_conflicts {
        if !push_bounded(result, limits, || {
            Exposure {
            check_id: "ARP-CONFLICT-001".into(),
            severity: Severity::Medium,
            title: "Conflicting ARP address claims were observed".into(),
            observed: format!(
                "{} was claimed by {} within VLAN context {:?}",
                conflict.address,
                conflict.claimed_macs.join(", "),
                conflict.vlan_tags
            ),
            evidence_packets: conflict.evidence_packets.clone(),
            source_interfaces: vec![format!("{}:{}", conflict.section, conflict.interface)],
            limitations: vec![
                "Passive claims may reflect legitimate redundancy or address movement and require investigation"
                    .into(),
            ],
        }
        }) {
            return;
        }
    }
    // Multiple infrastructure identities remain potential exposures until policy confirms risk
    for group in &model.infrastructure {
        let descriptor = match group.role {
            IdentityRole::DhcpServer if group.source_macs.len() > 1 => Some((
                "DHCP-MULTIPLE-001",
                "Multiple DHCP server identities were observed",
                "DHCP server",
                Severity::Low,
            )),
            IdentityRole::Ipv6Router if group.source_macs.len() > 1 => Some((
                "IPV6-RA-MULTIPLE-001",
                "Multiple IPv6 router identities were observed",
                "IPv6 router",
                Severity::Low,
            )),
            _ => None,
        };
        let Some((check_id, title, identity_name, severity)) = descriptor else {
            continue;
        };
        if !push_bounded(result, limits, || Exposure {
            check_id: check_id.into(),
            severity,
            title: title.into(),
            observed: format!(
                "{} {} source MACs were observed within VLAN context {:?}",
                group.source_macs.len(),
                identity_name,
                group.vlan_tags
            ),
            evidence_packets: group.evidence_packets.clone(),
            source_interfaces: vec![format!("{}:{}", group.section, group.interface)],
            limitations: vec![format!(
                "Multiple {identity_name} identities can be intentional; compare them with network policy"
            )],
        }) {
            return;
        }
    }
}
