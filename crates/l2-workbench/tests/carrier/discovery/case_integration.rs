use super::helpers::{
    add_capture_source, add_node, default_scope, hyp_edge, obs_edge, plan, session_plan,
    tcp_byte_run_case, tcp_frame_with_ports,
};
use crate::carrier::{TestResult, at, byte_mapping};
use l2_workbench::{
    carrier::discovery::{
        DiscoveryError, DiscoveryView, discover_case, discover_case_with_view,
        mapped_node_with_supporting_mappings,
    },
    evidence::{Case, SourceRange},
};
use serde_json::{Value as JsonValue, json};

#[test]
fn case_discovery_udp_and_tcp_duplicate_edges() -> TestResult {
    // Native UDP payload case retains exact multi-mapping receipts and direction identity
    let mut udp_case = Case::new();
    let src = add_capture_source(&mut udp_case, "capture.pcap", b"abcd")?;
    let payloads = [
        (
            [0x80_u8, 0x41],
            vec![
                byte_mapping(&src, 0, 1, 0, 1),
                byte_mapping(&src, 1, 2, 3, 1),
            ],
            2_u64,
        ),
        ([0x01_u8, 0x42], vec![byte_mapping(&src, 0, 3, 1, 2)], 3),
    ];
    let mut udp_ids = Vec::new();
    for (bytes, maps, record) in payloads {
        let attrs = json!({
            "scope": default_scope(),
            "source": {"address": {"family": "ipv4", "octets": [192, 0, 2, 10]}, "port": 40000},
            "destination": {"address": {"family": "ipv4", "octets": [192, 0, 2, 20]}, "port": 443},
            "available_at_record": record,
            "from_fragments": false,
            "identity_ambiguous": false,
        });
        udp_ids.push(udp_case.add_mapped_bytes_node("udp_payload", &bytes, &maps, attrs)?);
    }
    let udp_report = discover_case(&udp_case, &udp_ids, &plan())?;
    assert_eq!(udp_report.sample_receipts.len(), 2);
    assert_eq!(
        udp_report.identity.direction,
        "udp 192.0.2.10:40000 -> udp 192.0.2.20:443"
    );
    let first = at(&udp_report.sample_receipts, 0)?;
    assert_eq!(
        (first.local_identity.as_str(), first.mappings.len()),
        ("udp 192.0.2.10:40000", 2)
    );
    assert_eq!(at(&first.mappings, 0)?.offset, 0);

    // Duplicate edges to same context parent or mapping receipt and unrelated supports are accepted
    let (mut case, run, episode, direction) = tcp_byte_run_case()?;
    obs_edge(&mut case, direction, run, "contains")?;
    let receipt_id = case
        .edges()?
        .iter()
        .find(|e| e.from == run && e.relation == "mapped_by")
        .map(|e| e.to)
        .ok_or("missing mapping receipt edge")?;
    obs_edge(&mut case, run, receipt_id, "mapped_by")?;
    let tcp_report = discover_case(&case, &[run], &plan())?;
    assert_eq!(tcp_report.sample_receipts.len(), 1);
    let receipt = at(&tcp_report.sample_receipts, 0)?;
    assert_eq!((receipt.session_id, receipt.sequence), (episode, 0));
    assert_eq!(
        receipt.direction,
        "tcp 192.0.2.10:40000 -> tcp 192.0.2.20:443"
    );

    for _ in 0..128 {
        let unrelated = add_node(&mut case, "tcp_episode", json!({}))?;
        obs_edge(&mut case, run, unrelated, "supports")?;
    }
    let mapped = mapped_node_with_supporting_mappings(&case, run)?;
    assert_eq!((mapped.bytes, mapped.mappings.len()), (b"AB".as_slice(), 2));
    Ok(())
}

#[test]
fn case_discovery_rejects_ambiguous_tcp_graph_edges() -> TestResult {
    // Distinct mapping receipt node with duplicate bytes must be rejected
    let (mut case, run, _, _) = tcp_byte_run_case()?;
    let receipt_id = case
        .edges()?
        .iter()
        .find(|e| e.from == run && e.relation == "mapped_by")
        .map(|e| e.to)
        .ok_or("missing mapping receipt edge")?;
    let blob_id = case
        .nodes()
        .iter()
        .find(|n| n.id == receipt_id)
        .and_then(|n| n.blob.as_deref())
        .ok_or("mapping receipt has no blob")?;
    let receipt_bytes = case
        .blobs()
        .iter()
        .find(|b| b.id == blob_id)
        .map(|b| b.bytes.clone())
        .ok_or("mapping receipt blob is missing")?;
    let dup_blob = case.add_blob(&receipt_bytes)?;
    let other = case.add_node(
        "byte_mapping_receipt",
        Some(&dup_blob),
        Vec::new(),
        json!({}),
    )?;
    obs_edge(&mut case, run, other, "mapped_by")?;
    assert!(matches!(
        discover_case(&case, &[run], &plan()),
        Err(DiscoveryError::InvalidCaseMapping { node_id }) if node_id == run
    ));

    // Multiple direction parents and multiple episode parents must fail context resolution
    let (mut dir_case, dir_run, _, _) = tcp_byte_run_case()?;
    let other_dir = add_node(
        &mut dir_case,
        "tcp_direction",
        json!({
            "source": "192.0.2.11:40000",
            "destination": "192.0.2.20:443",
            "sequence_ambiguous": false,
        }),
    )?;
    obs_edge(&mut dir_case, other_dir, dir_run, "contains")?;
    assert!(matches!(
        discover_case(&dir_case, &[dir_run], &plan()),
        Err(DiscoveryError::UnresolvedCaseContext { node_id }) if node_id == dir_run
    ));

    let (mut ep_case, ep_run, _, direction) = tcp_byte_run_case()?;
    let other_ep = add_node(
        &mut ep_case,
        "tcp_episode",
        json!({"scope": default_scope()}),
    )?;
    obs_edge(&mut ep_case, other_ep, direction, "contains")?;
    assert!(matches!(
        discover_case(&ep_case, &[ep_run], &plan()),
        Err(DiscoveryError::UnresolvedCaseContext { node_id }) if node_id == ep_run
    ));
    Ok(())
}

#[test]
fn packet_payload_ranges_episode_membership() -> TestResult {
    let frames = (0..4_u8)
        .map(|i| tcp_frame_with_ports(&[0x80 | i; 8], 40_000, 443))
        .collect::<TestResult<Vec<_>>>()?;
    let mut case = Case::new();
    let source_bytes: Vec<_> = frames.iter().flatten().copied().collect();
    let source = add_capture_source(&mut case, "payload-view.pcap", &source_bytes)?;
    let episode = add_node(&mut case, "tcp_episode", json!({"scope": default_scope()}))?;
    let mut packet_ids = Vec::new();
    let mut source_offset = 0_u64;
    for (index, frame) in frames.iter().enumerate() {
        let record = u64::try_from(index + 1)?;
        let len = u64::try_from(frame.len())?;
        let blob = case.add_blob(frame)?;
        let range = SourceRange {
            source: source.clone(),
            packet: Some(record),
            offset: source_offset,
            length: len,
        };
        let attrs = json!({
            "record": record,
            "link_type": 1,
            "scope": default_scope(),
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "truncated": false,
            "fragmented": false,
        });
        let node = case.add_node("packet", Some(&blob), vec![range], attrs)?;
        hyp_edge(&mut case, node, episode, "supports")?;
        packet_ids.push(node);
        source_offset = source_offset.checked_add(len).ok_or("offset overflow")?;
    }

    let payload_plan = session_plan(1, 32, 1024, 4096);
    let report =
        discover_case_with_view(&case, &packet_ids, DiscoveryView::Payload, &payload_plan)?;
    assert_eq!(report.sample_receipts.len(), 4);
    assert_eq!(at(&report.sample_receipts, 0)?.session_id, episode);
    assert_eq!(at(&report.sample_receipts, 1)?.session_id, episode);
    let first_map = at(&at(&report.sample_receipts, 0)?.mappings, 0)?;
    assert_eq!((first_map.range.offset, first_map.range.length), (54, 8));
    let cand = at(&report.candidates, 0)?;
    assert_eq!(cand.discovery.as_ref().map(|s| s.unit_count), Some(1));
    assert_eq!(cand.control.as_ref().map(|s| s.unit_count), Some(1));
    Ok(())
}

fn add_cohort_packet(
    case: &mut Case,
    source: &str,
    scope: &JsonValue,
    cohort: u64,
    frame: &[u8],
    index: usize,
    source_offset: u64,
) -> TestResult<u64> {
    let pkt_num = u64::try_from(index + 1)?;
    let len = u64::try_from(frame.len())?;
    let pkt_attrs = json!({
        "record": pkt_num,
        "link_type": 1,
        "scope": scope,
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "protocol": 6,
        "truncated": false,
        "fragmented": false,
    });
    let map = [byte_mapping(source, 0, pkt_num, source_offset, len)];
    let packet = case.add_mapped_bytes_node("packet", frame, &map, pkt_attrs)?;
    let episode = add_node(case, "tcp_episode", json!({"scope": scope}))?;
    hyp_edge(case, packet, episode, "supports")?;
    let series_attrs = json!({
        "scope": scope,
        "source": {"family": "ipv4", "octets": [192, 0, 2, 10]},
        "destination": {"family": "ipv4", "octets": [192, 0, 2, 20]},
        "ports": [40_001 + u16::try_from(index / 2)?, 443],
        "protocol": 6,
    });
    let series = add_node(case, "carrier_series", series_attrs)?;
    obs_edge(case, packet, series, "supports")?;
    hyp_edge(case, cohort, series, "includes_connection")?;
    Ok(packet)
}

#[test]
fn explicit_service_ports_original_tuple() -> TestResult {
    let frames = [
        tcp_frame_with_ports(&[], 40_001, 443)?,
        tcp_frame_with_ports(&[0x80; 8], 40_001, 443)?,
        tcp_frame_with_ports(&[], 40_002, 443)?,
        tcp_frame_with_ports(&[0x81; 8], 40_002, 443)?,
    ];
    let mut case = Case::new();
    let source_bytes: Vec<_> = frames.iter().flatten().copied().collect();
    let source = add_capture_source(&mut case, "cohort.pcap", &source_bytes)?;
    let scope = json!({"section": 0, "interface": 0, "vlan_ids": [], "vlan_aux": null});
    let cohort = add_node(
        &mut case,
        "carrier_endpoint_cohort",
        json!({
            "scope": scope,
            "endpoint": "192.0.2.20",
            "port": 443,
            "protocol": 6,
            "direction": "to_endpoint",
            "local_address": "192.0.2.10",
        }),
    )?;
    let (mut empty_ids, mut source_offset) = (Vec::new(), 0_u64);
    for (index, frame) in frames.iter().enumerate() {
        let packet = add_cohort_packet(
            &mut case,
            &source,
            &scope,
            cohort,
            frame,
            index,
            source_offset,
        )?;
        if index.is_multiple_of(2) {
            empty_ids.push(packet);
        }
        source_offset = source_offset
            .checked_add(u64::try_from(frame.len())?)
            .ok_or("source offset overflow")?;
    }

    let cohort_plan = session_plan(1, 16, 1024, 16_384);
    let report = discover_case_with_view(&case, &[cohort], DiscoveryView::Payload, &cohort_plan)?;
    assert_eq!(
        (
            report.sample_receipts.len(),
            report.omitted_empty_sample_ids
        ),
        (2, empty_ids)
    );
    assert_eq!(report.identity.direction, "tcp to_endpoint 192.0.2.20:443");
    assert_eq!(report.identity.local_identity, "tcp 192.0.2.10");
    for port in [40_001_u16, 40_002] {
        assert!(report.sample_receipts.iter().any(|r| {
            r.direction == format!("tcp 192.0.2.10:{port} -> tcp 192.0.2.20:443")
                && r.local_identity == format!("tcp 192.0.2.10:{port}")
        }));
    }
    assert_ne!(
        at(&report.sample_receipts, 0)?.session_id,
        at(&report.sample_receipts, 1)?.session_id
    );
    Ok(())
}
