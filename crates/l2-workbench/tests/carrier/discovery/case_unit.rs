use super::*;
use crate::{
    carrier::discovery::{ResetMode, SampleOrder},
    derivation::BitRemainder,
    evidence::{Edge, EvidenceStatus, SourceRange},
};
use serde_json::json;
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn add_edge(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Observed,
        reason: "test".to_owned(),
    })?;
    Ok(())
}

fn ipv4_udp_frame(payload: &[u8]) -> TestResult<Vec<u8>> {
    let udp_len = u16::try_from(8 + payload.len())?;
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + usize::from(ip_len));
    // Ethernet header: dst, src, EtherType IPv4 (0x0800)
    frame.extend_from_slice(&[0x00; 12]);
    frame.extend_from_slice(&[0x08, 0x00]);
    // IPv4 header: version 4, IHL 5, protocol UDP (17), 10.0.0.1 -> 10.0.0.2
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00]);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);
    // UDP header: src port 12345 -> dst port 5353
    frame.extend_from_slice(&12345_u16.to_be_bytes());
    frame.extend_from_slice(&5353_u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn add_packet_node(
    case: &mut Case,
    source_hash: &str,
    record: u64,
    payload: &[u8],
    link_type: u64,
    truncated: bool,
    fragmented: bool,
) -> TestResult<u64> {
    let frame = ipv4_udp_frame(payload)?;
    let blob = case.add_blob(&frame)?;
    let id = case.add_node(
        "packet",
        Some(&blob),
        vec![SourceRange {
            source: source_hash.to_owned(),
            packet: Some(record),
            offset: 0,
            length: u64::try_from(frame.len())?,
        }],
        json!({
            "scope": "cap1",
            "record": record,
            "link_type": link_type,
            "truncated": truncated,
            "fragmented": fragmented,
        }),
    )?;
    Ok(id)
}

fn build_cohort_case(
    include_empty: bool,
    empty_truncated: bool,
    empty_fragmented: bool,
    empty_link_type: u64,
) -> TestResult<(Case, u64, Option<u64>)> {
    let mut case = Case::new();
    let source_hash = case.add_source("capture", "pcap", 4096, &crate::sha256(b"capture"), None)?;
    let pkt_payload = add_packet_node(&mut case, &source_hash, 1, b"HELLO_WORLD", 1, false, false)?;
    let series = case.add_node(
        "carrier_series",
        None,
        Vec::new(),
        json!({
            "scope": "cap1",
            "protocol": 17,
            "source": {"family": "ipv4", "octets": [10, 0, 0, 1]},
            "destination": {"family": "ipv4", "octets": [10, 0, 0, 2]},
            "ports": [12345, 5353],
        }),
    )?;
    let cohort = case.add_node(
        "carrier_endpoint_cohort",
        None,
        Vec::new(),
        json!({
            "scope": "cap1",
            "protocol": 17,
            "endpoint": "10.0.0.2",
            "local_address": "10.0.0.1",
            "direction": "to_endpoint",
            "port": 5353,
        }),
    )?;
    add_edge(&mut case, cohort, series, "includes_connection")?;
    add_edge(&mut case, pkt_payload, series, "supports")?;

    let empty_id = if include_empty {
        let pkt_empty = add_packet_node(
            &mut case,
            &source_hash,
            2,
            b"",
            empty_link_type,
            empty_truncated,
            empty_fragmented,
        )?;
        add_edge(&mut case, pkt_empty, series, "supports")?;
        Some(pkt_empty)
    } else {
        None
    };
    Ok((case, cohort, empty_id))
}

fn small_plan() -> DiscoveryPlan {
    DiscoveryPlan {
        widths: vec![1],
        phases: vec![0],
        start_offsets: vec![0],
        reset_modes: vec![ResetMode::PerSample],
        sample_orders: vec![SampleOrder::InputOrder],
        remainder: BitRemainder::Drop,
        constraints: Vec::new(),
        max_input_bytes: 4096,
        max_work_bytes: 1024 * 1024,
        max_candidates: 4,
        minimum_printable_run_bytes: 4,
        max_report_bytes: 64 * 1024,
    }
}

#[test]
fn cohort_payload_rejects_truncated_fragmented_or_non_ethernet_empty_packets() -> TestResult {
    let plan = small_plan();
    for (truncated, fragmented, link_type) in
        [(true, false, 1), (false, true, 1), (false, false, 101)]
    {
        let (case, cohort, empty_id) = build_cohort_case(true, truncated, fragmented, link_type)?;
        let node_id = empty_id.ok_or("missing empty packet id")?;
        let result = discover_case_with_view(&case, &[cohort], DiscoveryView::Payload, &plan);
        assert_eq!(
            result,
            Err(DiscoveryError::InvalidPacketPayload { node_id })
        );
    }
    Ok(())
}

#[test]
fn replay_case_candidate_rejects_changed_omitted_empty_sample_ids() -> TestResult {
    let plan = small_plan();
    let (case_with_empty, cohort_a, empty_id) = build_cohort_case(true, false, false, 1)?;
    let expected_empty = empty_id.ok_or("missing empty packet id")?;
    let dir = tempfile::tempdir()?;
    let opts = StoreOptions {
        max_output_bytes: 1024 * 1024,
        max_disk_bytes: 2 * 1024 * 1024,
    };
    let summary = discover_case_to_store(
        &case_with_empty,
        &[cohort_a],
        DiscoveryView::Payload,
        &plan,
        dir.path(),
        opts,
    )?;
    assert_eq!(summary.omitted_empty_sample_ids, vec![expected_empty]);
    let store = DiscoveryResultStore::open(dir.path(), opts.max_disk_bytes)?;
    // Matching case passes replay
    replay_case_candidate(
        &case_with_empty,
        &[cohort_a],
        DiscoveryView::Payload,
        &plan,
        &store,
        0,
    )?;
    // Removing the empty-payload packet must fail replay
    let (case_without_empty, cohort_b, _) = build_cohort_case(false, false, false, 1)?;
    let Err(err) = replay_case_candidate(
        &case_without_empty,
        &[cohort_b],
        DiscoveryView::Payload,
        &plan,
        &store,
        0,
    ) else {
        return Err("expected omitted empty sample mismatch to fail replay".into());
    };
    assert!(err.to_string().contains("omitted empty"));
    Ok(())
}
