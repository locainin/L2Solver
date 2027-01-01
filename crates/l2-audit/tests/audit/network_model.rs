use l2_audit::{
    FingerprintStatus, ForensicScope, InterfaceObservation, IpCommunication, Policy,
    ProtocolIdentityObservation, ProtocolObservation, Quality, Severity, Survey, assess,
    build_network_model, build_network_model_with_forensics, catalog,
};
use l2_capture::{CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId};
use l2_discovery::{IdentityRole, NetworkAddress, Protocol};

fn interface(section: u32, index: u32) -> InterfaceObservation {
    InterfaceObservation {
        frames: 10,
        ..crate::blank_interface(section, index)
    }
}

fn identity(
    protocol: Protocol,
    role: IdentityRole,
    source_mac: &str,
    claimed_mac: Option<&str>,
    address: Option<NetworkAddress>,
    vlan_tags: Vec<(u16, u16)>,
    packet: u64,
) -> ProtocolIdentityObservation {
    ProtocolIdentityObservation {
        protocol,
        role,
        source_mac: source_mac.into(),
        claimed_mac: claimed_mac.map(str::to_owned),
        address,
        vlan_tags,
        vlan_aux: None,
        frames: 1,
        packet,
    }
}

#[test]
fn network_nodes_merge_within_interface() {
    let mut first = interface(0, 1);
    first.identities.extend([
        identity(
            Protocol::Eapol,
            IdentityRole::AccessControlParticipant,
            "02:00:00:00:00:01",
            None,
            None,
            Vec::new(),
            2,
        ),
        identity(
            Protocol::Dhcp,
            IdentityRole::DhcpClient,
            "02:00:00:00:00:01",
            None,
            Some(NetworkAddress::Ipv4([0, 0, 0, 0])),
            Vec::new(),
            3,
        ),
    ]);
    let mut second = interface(0, 2);
    second.identities.push(identity(
        Protocol::Eapol,
        IdentityRole::AccessControlParticipant,
        "02:00:00:00:00:01",
        None,
        None,
        Vec::new(),
        4,
    ));

    let model = build_network_model(&[second, first]);

    assert_eq!(model.nodes.len(), 2);
    let first_node = model.nodes.first().ok_or("missing first node");
    assert!(first_node.is_ok());
    if let Ok(first_node) = first_node {
        assert_eq!((first_node.section, first_node.interface), (0, 1));
        assert_eq!(first_node.protocols, vec![Protocol::Eapol, Protocol::Dhcp]);
        assert_eq!(first_node.evidence_packets, vec![2, 3]);
    }
}

#[test]
fn arp_conflicts_require_matching_context() {
    let address = NetworkAddress::Ipv4([192, 0, 2, 1]);
    let mut observed = interface(3, 7);
    observed.identities.extend([
        identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            "02:00:00:00:00:01",
            Some("00:11:22:33:44:55"),
            Some(address),
            vec![(0x8100, 20)],
            10,
        ),
        identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            "02:00:00:00:00:02",
            Some("00:11:22:33:44:66"),
            Some(address),
            vec![(0x8100, 20)],
            11,
        ),
        identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            "02:00:00:00:00:03",
            Some("00:11:22:33:44:77"),
            Some(address),
            vec![(0x8100, 30)],
            12,
        ),
    ]);

    let model = build_network_model(&[observed]);

    assert_eq!(model.address_conflicts.len(), 1);
    let conflict = model.address_conflicts.first().ok_or("missing conflict");
    assert!(conflict.is_ok());
    if let Ok(conflict) = conflict {
        assert_eq!(conflict.address, address);
        assert_eq!(conflict.vlan_tags, vec![(0x8100, 20)]);
        assert_eq!(
            conflict.claimed_macs,
            vec!["00:11:22:33:44:55", "00:11:22:33:44:66"]
        );
        assert_eq!(conflict.evidence_packets, vec![10, 11]);
    }
}

#[test]
fn arp_conflicts_per_vid() {
    let mut observed = interface(0, 0);
    for (mac, tags, packet) in [
        ("02:00:00:00:00:01", vec![(0x8100, 20)], 1),
        ("02:00:00:00:00:02", vec![(0x8100, 0xb014)], 2),
    ] {
        observed.identities.push(identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            mac,
            Some(mac),
            Some(NetworkAddress::Ipv4([192, 0, 2, 1])),
            tags,
            packet,
        ));
    }
    let model = build_network_model(&[observed]);
    assert_eq!(model.address_conflicts.len(), 1);
    assert_eq!(
        model
            .address_conflicts
            .first()
            .map(|conflict| conflict.evidence_packets.as_slice()),
        Some([1, 2].as_slice())
    );
}

#[test]
fn reports_arp_and_dhcp_exposures() -> Result<(), Box<dyn std::error::Error>> {
    let mut observed = interface(0, 0);
    let address = NetworkAddress::Ipv4([192, 0, 2, 1]);
    observed.identities.extend([
        identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            "02:00:00:00:00:01",
            Some("00:11:22:33:44:55"),
            Some(address),
            Vec::new(),
            1,
        ),
        identity(
            Protocol::Arp,
            IdentityRole::AddressClaim,
            "02:00:00:00:00:02",
            Some("00:11:22:33:44:66"),
            Some(address),
            Vec::new(),
            2,
        ),
        identity(
            Protocol::Dhcp,
            IdentityRole::DhcpServer,
            "02:00:00:00:00:03",
            None,
            Some(NetworkAddress::Ipv4([192, 0, 2, 2])),
            Vec::new(),
            3,
        ),
        identity(
            Protocol::Dhcp,
            IdentityRole::DhcpServer,
            "02:00:00:00:00:04",
            None,
            Some(NetworkAddress::Ipv4([192, 0, 2, 3])),
            Vec::new(),
            4,
        ),
    ]);
    observed.protocols.extend([
        ProtocolObservation {
            protocol: Protocol::Arp,
            status: FingerprintStatus::Observed,
            frames: 2,
            packet: 1,
        },
        ProtocolObservation {
            protocol: Protocol::Dhcp,
            status: FingerprintStatus::Observed,
            frames: 2,
            packet: 3,
        },
    ]);

    let assessment = assess(&[observed], &Policy::default(), &Quality::default())?;

    assert!(assessment.findings.is_empty());
    assert!(assessment.exposures.iter().any(|exposure| {
        exposure.check_id == "ARP-CONFLICT-001"
            && exposure.severity == Severity::Medium
            && exposure.evidence_packets == [1, 2]
    }));
    assert!(assessment.exposures.iter().any(|exposure| {
        exposure.check_id == "DHCP-MULTIPLE-001"
            && exposure.severity == Severity::Low
            && exposure.evidence_packets == [3, 4]
    }));
    for exposure in assessment.exposures {
        assert!(
            catalog()
                .iter()
                .any(|descriptor| descriptor.id == exposure.check_id),
            "unregistered exposure identifier {}",
            exposure.check_id
        );
    }
    Ok(())
}

fn tcp_comm(
    source: [u8; 4],
    source_mac: &str,
    ports: (u16, u16),
    frames: u64,
    packet: u64,
) -> IpCommunication {
    IpCommunication {
        scope: ForensicScope {
            section: 0,
            interface: 0,
            vlan_ids: Vec::new(),
            vlan_aux: None,
            cooked_ifindex: None,
        },
        source: NetworkAddress::Ipv4(source),
        destination: NetworkAddress::Ipv4([192, 168, 1, 171]),
        source_mac: source_mac.into(),
        destination_mac: "18:1d:ea:c8:cc:38".into(),
        protocol: 6,
        ports: Some(ports),
        fragmented: false,
        frames,
        packet,
    }
}

#[test]
fn forensic_communications_surface_local_hosts_without_polluting_routers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut observed = interface(0, 0);
    observed.identities.push(identity(
        Protocol::Ipv6Ra,
        IdentityRole::Ipv6Router,
        "a0:8a:06:7a:8f:cd",
        None,
        Some(NetworkAddress::Ipv4([192, 168, 1, 1])),
        Vec::new(),
        1,
    ));
    let communications = vec![
        // Active local peer only observed in TCP traffic (not in discovery/control protocols)
        tcp_comm(
            [192, 168, 1, 164],
            "16:29:d3:32:ab:e6",
            (56926, 3773),
            58,
            20,
        ),
        // Forwarded internet traffic arriving from the gateway router MAC
        tcp_comm(
            [54, 173, 203, 250],
            "a0:8a:06:7a:8f:cd",
            (443, 46522),
            13,
            25,
        ),
        // Unlabeled L3 forwarder carrying multiple distinct remote IPv4 /24 prefixes
        tcp_comm([198, 51, 100, 10], "02:00:00:00:00:aa", (443, 50000), 1, 30),
        tcp_comm([203, 0, 113, 20], "02:00:00:00:00:aa", (443, 50001), 1, 31),
    ];

    let model = build_network_model_with_forensics(&[observed], &communications);
    let peer = model
        .nodes
        .iter()
        .find(|node| node.source_mac == "16:29:d3:32:ab:e6")
        .ok_or("active unicast host should appear in network_model.nodes")?;
    assert_eq!(
        peer.addresses,
        vec![NetworkAddress::Ipv4([192, 168, 1, 164])]
    );
    assert_eq!(peer.evidence_packets, vec![20]);

    let router = model
        .nodes
        .iter()
        .find(|node| node.source_mac == "a0:8a:06:7a:8f:cd")
        .ok_or("router node should remain present")?;
    assert_eq!(
        router.addresses,
        vec![NetworkAddress::Ipv4([192, 168, 1, 1])]
    );

    let forwarder = model
        .nodes
        .iter()
        .find(|node| node.source_mac == "02:00:00:00:00:aa")
        .ok_or("forwarder MAC should be listed as a node")?;
    assert!(
        forwarder.addresses.is_empty(),
        "multi-prefix forwarder must not absorb remote IPs"
    );
    Ok(())
}

#[test]
fn mdns_response_names_are_decoded_and_surfaced_on_exposure()
-> Result<(), Box<dyn std::error::Error>> {
    // Build a minimal Ethernet + IPv4 + UDP:5353 mDNS response with cache-flush PTR + A records
    let mut mdns = Vec::new();
    // DNS header: id=0, flags=0x8400 (response, authoritative), qd=0, an=2, ns=0, ar=0
    mdns.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 2, 0, 0, 0, 0]);
    // Answer 1: _ipp._tcp.local PTR HPPrinter._ipp._tcp.local (class 0x8001 cache-flush)
    let svc = b"\x04_ipp\x04_tcp\x05local\x00";
    let instance = b"\x09HPPrinter\x04_ipp\x04_tcp\x05local\x00";
    mdns.extend_from_slice(svc);
    mdns.extend_from_slice(&12_u16.to_be_bytes());
    mdns.extend_from_slice(&0x8001_u16.to_be_bytes());
    mdns.extend_from_slice(&120_u32.to_be_bytes());
    mdns.extend_from_slice(&u16::try_from(instance.len())?.to_be_bytes());
    mdns.extend_from_slice(instance);
    // Answer 2: HPPrinter.local A 192.168.1.186 (class 0x8001 cache-flush)
    let host = b"\x09HPPrinter\x05local\x00";
    mdns.extend_from_slice(host);
    mdns.extend_from_slice(&1_u16.to_be_bytes());
    mdns.extend_from_slice(&0x8001_u16.to_be_bytes());
    mdns.extend_from_slice(&120_u32.to_be_bytes());
    mdns.extend_from_slice(&4_u16.to_be_bytes());
    mdns.extend_from_slice(&[192, 168, 1, 186]);

    let udp_len = u16::try_from(8 + mdns.len())?;
    let ip_len = u16::try_from(20 + usize::from(udp_len))?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    frame.extend_from_slice(&[0x24, 0x6a, 0x0e, 0x33, 0x29, 0x81]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 255, 17, 0, 0]);
    frame.extend_from_slice(&[192, 168, 1, 186]);
    frame.extend_from_slice(&[224, 0, 0, 251]);
    frame.extend_from_slice(&5353_u16.to_be_bytes());
    frame.extend_from_slice(&5353_u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(&mdns);

    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 0,
        },
        u32::try_from(frame.len())?,
        None,
        None,
        Direction::Unknown,
        None,
        FcsStatus::Unknown,
    );
    let mut survey = Survey::new();
    survey.observe(&CapturedFrame::new(frame, metadata)?)?;
    let report = survey.finish(&Policy::default())?;

    // Unicast DNS forensics stay strictly port-53 while mDNS names are surfaced on MDNS-OBS-001
    assert!(report.forensics.dns_observations.is_empty());
    let exposure = report
        .exposures
        .iter()
        .find(|entry| entry.check_id == "MDNS-OBS-001")
        .ok_or("expected MDNS-OBS-001 exposure")?;
    assert!(
        exposure.observed.contains("HPPrinter._ipp._tcp.local."),
        "observed={}",
        exposure.observed
    );
    assert!(
        exposure.observed.contains("HPPrinter.local."),
        "observed={}",
        exposure.observed
    );
    Ok(())
}

fn ipv6_comm(source: [u8; 16], source_mac: &str, packet: u64) -> IpCommunication {
    IpCommunication {
        scope: ForensicScope {
            section: 0,
            interface: 0,
            vlan_ids: Vec::new(),
            vlan_aux: None,
            cooked_ifindex: None,
        },
        source: NetworkAddress::Ipv6(source),
        destination: NetworkAddress::Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        source_mac: source_mac.into(),
        destination_mac: "18:1d:ea:c8:cc:38".into(),
        protocol: 6,
        ports: Some((443, 51000)),
        fragmented: false,
        frames: 1,
        packet,
    }
}

#[test]
fn ula_forwarder_is_excluded_while_dual_prefix_host_keeps_both()
-> Result<(), Box<dyn std::error::Error>> {
    let observed = interface(0, 0);
    let ula_a = [0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ula_b = [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let host_global = [
        0x26, 0x03, 0x80, 0x81, 0x6a, 0, 0x0e, 0x17, 0, 0, 0, 0, 0, 0, 0, 9,
    ];
    let host_ula = [
        0xfd, 0x00, 0xa0, 0x8a, 0x06, 0x7a, 0x8f, 0xcd, 0, 0, 0, 0, 0, 0, 0, 9,
    ];
    let communications = vec![
        ipv6_comm(ula_a, "02:00:00:00:00:bb", 1),
        ipv6_comm(ula_b, "02:00:00:00:00:bb", 2),
        ipv6_comm(host_global, "02:00:00:00:00:cc", 3),
        ipv6_comm(host_ula, "02:00:00:00:00:cc", 4),
    ];

    let model = build_network_model_with_forensics(&[observed], &communications);
    let ula_router = model
        .nodes
        .iter()
        .find(|node| node.source_mac == "02:00:00:00:00:bb")
        .ok_or("ULA forwarder MAC should appear as a node")?;
    assert_eq!(ula_router.addresses, Vec::new());

    let dual_host = model
        .nodes
        .iter()
        .find(|node| node.source_mac == "02:00:00:00:00:cc")
        .ok_or("dual-prefix host should appear as a node")?;
    assert_eq!(
        dual_host.addresses,
        vec![
            NetworkAddress::Ipv6(host_global),
            NetworkAddress::Ipv6(host_ula),
        ]
    );
    Ok(())
}

fn mdns_frame(mdns: &[u8]) -> Result<CapturedFrame, Box<dyn std::error::Error>> {
    let udp_len = u16::try_from(8 + mdns.len())?;
    let ip_len = u16::try_from(20 + usize::from(udp_len))?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    frame.extend_from_slice(&[0x24, 0x6a, 0x0e, 0x33, 0x29, 0x81]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 255, 17, 0, 0]);
    frame.extend_from_slice(&[192, 168, 1, 186]);
    frame.extend_from_slice(&[224, 0, 0, 251]);
    frame.extend_from_slice(&5353_u16.to_be_bytes());
    frame.extend_from_slice(&5353_u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(mdns);
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 0,
        },
        u32::try_from(frame.len())?,
        None,
        None,
        Direction::Unknown,
        None,
        FcsStatus::Unknown,
    );
    Ok(CapturedFrame::new(frame, metadata)?)
}

#[test]
fn mdns_srv_compression_case_dedup_and_evidence_packets() -> Result<(), Box<dyn std::error::Error>>
{
    // Packet 1: PTR + SRV + A where A's owner compresses into the SRV target (RFC 6762 §18.14)
    let mut pkt1 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0];
    let svc = b"\x04_ipp\x04_tcp\x05local\x00";
    let inst = b"\x07Printer\x04_ipp\x04_tcp\x05local\x00";
    pkt1.extend_from_slice(svc);
    pkt1.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
    pkt1.extend_from_slice(&u16::try_from(inst.len())?.to_be_bytes());
    pkt1.extend_from_slice(inst);
    // SRV record: priority=0, weight=0, port=631, target=box.local.
    let target = b"\x03box\x05local\x00";
    pkt1.extend_from_slice(inst);
    pkt1.extend_from_slice(&[0, 33, 0x80, 1, 0, 0, 0, 120]);
    pkt1.extend_from_slice(&u16::try_from(6 + target.len())?.to_be_bytes());
    pkt1.extend_from_slice(&[0, 0, 0, 0, 0x02, 0x77]);
    let target_offset = u16::try_from(pkt1.len())?;
    pkt1.extend_from_slice(target);
    // A record whose owner points via compression pointer into the SRV target above
    pkt1.extend_from_slice(&(0xc000 | target_offset).to_be_bytes());
    pkt1.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 186]);

    // Packets 2..=9: 8 capitalization variants of "box.local." must not exhaust the 8-name budget
    let mut survey = Survey::new();
    survey.observe(&mdns_frame(&pkt1)?)?;
    for variant in [
        b"\x03Box\x05local\x00",
        b"\x03BOX\x05local\x00",
        b"\x03bOx\x05local\x00",
        b"\x03boX\x05local\x00",
        b"\x03BoX\x05local\x00",
        b"\x03bOX\x05local\x00",
        b"\x03BOx\x05local\x00",
        b"\x03box\x05LOCAL\x00",
    ] {
        let mut msg = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        msg.extend_from_slice(variant);
        msg.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 186]);
        survey.observe(&mdns_frame(&msg)?)?;
    }
    // Packet 10: second distinct host must still fit and contribute packet 10 to evidence_packets
    let mut pkt10 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt10.extend_from_slice(b"\x05other\x05local\x00");
    pkt10.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 200]);
    survey.observe(&mdns_frame(&pkt10)?)?;

    let report = survey.finish(&Policy::default())?;
    let exposure = report
        .exposures
        .iter()
        .find(|entry| entry.check_id == "MDNS-OBS-001")
        .ok_or("expected MDNS-OBS-001 exposure")?;
    assert!(exposure.observed.contains("Printer._ipp._tcp.local."));
    assert!(exposure.observed.contains("box.local."));
    assert!(exposure.observed.contains("other.local."));
    assert_eq!(exposure.evidence_packets, vec![1, 10]);
    Ok(())
}
