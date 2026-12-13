use super::support::interface;
use l2_audit::{
    BridgeIdentity, Capability, CheckCategory, FingerprintStatus, InterfaceObservation,
    MAX_AGENT_COUNT, Neighbor, PlannerError, PlannerInput, Policy, Protocol, ProtocolObservation,
    StpObservation, plan_passive,
};
use l2_capture::InterfaceId;

fn protocol_facts_interface() -> InterfaceObservation {
    let mut obs = interface(2);
    obs.section = 1;
    obs.frames = 3;
    obs.untagged_packet = None;
    obs.neighbors.push(Neighbor {
        chassis_id: vec![1],
        port_id: vec![2],
        system_name: vec![3],
        packet: 10,
    });
    obs.protocols = [
        (Protocol::Arp, FingerprintStatus::Observed, 11),
        (Protocol::Cdp, FingerprintStatus::Unsupported, 12),
        (Protocol::Vrrp, FingerprintStatus::Malformed, 13),
    ]
    .into_iter()
    .map(|(protocol, status, packet)| ProtocolObservation {
        protocol,
        status,
        frames: 1,
        packet,
    })
    .collect();
    obs.stp_frames = 1;
    obs.stp_packet = Some(14);
    obs
}

#[test]
fn planner_input_usable_protocol_statuses() {
    let input = PlannerInput::from_interfaces(&[protocol_facts_interface()]);
    for present in [Protocol::Arp, Protocol::Lldp, Protocol::Stp] {
        assert!(input.protocols().contains(&present));
    }
    for absent in [Protocol::Cdp, Protocol::Vrrp] {
        assert!(!input.protocols().contains(&absent));
    }
    assert!(input.capabilities().contains(&Capability::PassiveCapture));
    assert_eq!(input.agent_count(), 0);
    assert!(input.capture_available() && !input.stp_root_advertisement());

    let mut no_stp = protocol_facts_interface();
    no_stp.neighbors.clear();
    no_stp.stp_frames = 0;
    assert!(
        !PlannerInput::from_interfaces(std::slice::from_ref(&no_stp))
            .protocols()
            .contains(&Protocol::Stp)
    );

    no_stp.stp.push(StpObservation {
        root: BridgeIdentity {
            priority: 0,
            system_id_extension: 0,
            mac: "00:11:22:33:44:55".into(),
        },
        version: "Stp".into(),
        packet: 15,
        frames: 1,
    });
    let history = PlannerInput::from_interfaces(&[no_stp]);
    assert!(history.protocols().contains(&Protocol::Stp) && history.stp_root_advertisement());
    assert!(history.has_stp_root_advertisement(InterfaceId {
        section: 1,
        index: 2
    }));
    assert!(!history.has_stp_root_advertisement(InterfaceId {
        section: 1,
        index: 3
    }));
}

#[test]
fn planner_input_preserves_state() -> Result<(), PlannerError> {
    let input = PlannerInput::new()
        .with_protocol(Protocol::Arp)
        .with_capability(Capability::ActiveTransmit)
        .with_capture_available(false)
        .with_agent_count(MAX_AGENT_COUNT)?;
    assert!(input.protocols().contains(&Protocol::Arp));
    assert!(input.capabilities().contains(&Capability::ActiveTransmit));
    assert_eq!(input.agent_count(), MAX_AGENT_COUNT);
    assert!(!input.capture_available());

    let root = PlannerInput::new().with_stp_root_advertisement();
    assert!(root.protocols().contains(&Protocol::Stp) && root.stp_root_advertisement());

    let over = PlannerInput::new().with_agent_count(MAX_AGENT_COUNT + 1);
    assert!(matches!(
        over,
        Err(PlannerError::AgentCountExceeded { count, maximum })
            if count == MAX_AGENT_COUNT + 1 && maximum == MAX_AGENT_COUNT
    ));
    assert_eq!(
        over.err().map(|e| e.to_string()).as_deref(),
        Some("agent count 65 exceeds planner maximum 64")
    );
    Ok(())
}

#[test]
fn check_names_plan_lookup_stable() {
    for (category, name) in [
        (CheckCategory::AccessControl, "Access control"),
        (CheckCategory::Aggregation, "Link aggregation"),
        (CheckCategory::ArpProtection, "ARP protections"),
        (CheckCategory::BroadcastHygiene, "Broadcast hygiene"),
        (CheckCategory::DhcpProtection, "DHCP protections"),
        (CheckCategory::FirstHopRedundancy, "First-hop redundancy"),
        (CheckCategory::Ipv6Protection, "IPv6 protections"),
        (CheckCategory::LinkSecurity, "Link security"),
        (CheckCategory::Multicast, "Multicast controls"),
        (CheckCategory::NeighborDiscovery, "Neighbor discovery"),
        (CheckCategory::Resilience, "Resource controls"),
        (CheckCategory::Segmentation, "Segmentation"),
        (CheckCategory::SpanningTree, "Spanning tree"),
        (CheckCategory::Trunking, "Trunking"),
        (CheckCategory::Vlan, "VLAN policy"),
    ] {
        assert_eq!(category.as_str(), name);
        assert_eq!(category.to_string(), name);
    }

    let plan = plan_passive(&PlannerInput::new(), &Policy::default());
    assert_eq!(
        plan.entries
            .first()
            .and_then(|first| plan.entry(&first.check_id)),
        plan.entries.first()
    );
    assert!(plan.entry("missing-check").is_none());
}
