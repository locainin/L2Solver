use super::support::{PacketSpec, case_with_packets, tcp_frame, udp_frame};
use l2_workbench::{
    behavior::{BehaviorConfig, BehaviorFinding, BehaviorKind, BehaviorReport, analyze_case},
    evidence::{Case, Edge, EvidenceStatus},
    query::IpCidr,
};
use serde_json::json;
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SRC: [u8; 4] = [192, 0, 2, 10];
const DST: [u8; 4] = [198, 51, 100, 20];

fn syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> PacketSpec {
    PacketSpec::new(tcp_frame(src, dst, sport, dport, 0x02))
}

fn default_syn(ticks: u64) -> PacketSpec {
    syn(SRC, DST, 40_000, 8443).with_ticks(ticks)
}

fn internal_config() -> TestResult<BehaviorConfig> {
    let mut cfg = BehaviorConfig::default();
    cfg.internal_networks.push(IpCidr::parse("192.0.2.0/24")?);
    Ok(cfg)
}

fn find_kind(report: &BehaviorReport, kind: BehaviorKind) -> TestResult<&BehaviorFinding> {
    report
        .findings
        .iter()
        .find(|f| f.kind == kind)
        .ok_or_else(|| format!("missing finding {kind:?}").into())
}

#[test]
fn directional_syn_sequences_and_scope_separation() -> TestResult {
    let cfg = internal_config()?;
    let packets = (0..4)
        .map(|i| default_syn(100 + i * 10).with_scope(0, vec![37]))
        .collect();
    let rep = analyze_case(&case_with_packets(packets)?, &cfg)?;
    let seq = find_kind(&rep, BehaviorKind::OutboundPacketSequence)?;
    assert_eq!(seq.packet_numbers, vec![1, 2, 3, 4]);
    assert_eq!(seq.status, EvidenceStatus::Observed);
    assert_eq!(seq.details.get("direction"), Some(&json!("outbound")));

    let split = case_with_packets(vec![
        syn(SRC, DST, 40_000, 443).with_scope(1, vec![37]),
        syn(SRC, DST, 40_001, 443).with_scope(2, vec![37]),
    ])?;
    assert!(
        analyze_case(&split, &cfg)?
            .findings
            .iter()
            .all(|f| f.kind != BehaviorKind::OutboundPacketSequence)
    );
    Ok(())
}

#[test]
fn syn_fanout_and_sweeps_cover_external_unconfigured_lateral_and_reject_invalid_flags_or_udp()
-> TestResult {
    let cfg = internal_config()?;

    // 1. External + internal lateral targets both trigger fanout & sweep
    for (targets, sweep_dst, check_limitation) in [
        (
            [[198, 51, 100, 20], [198, 51, 100, 21], [198, 51, 100, 22]],
            [198, 51, 100, 30],
            true,
        ),
        (
            [[192, 0, 2, 20], [192, 0, 2, 21], [192, 0, 2, 22]],
            [192, 0, 2, 30],
            false,
        ),
    ] {
        let mut pkts: Vec<_> = targets
            .into_iter()
            .map(|d| syn(SRC, d, 40_000, 443))
            .collect();
        pkts.extend(
            [80, 443, 8443]
                .into_iter()
                .map(|p| syn([192, 0, 2, 11], sweep_dst, 40_001, p)),
        );
        let rep = analyze_case(&case_with_packets(pkts)?, &cfg)?;
        let fanout = find_kind(&rep, BehaviorKind::TcpSynFanOut)?;
        assert_eq!(
            (fanout.packet_numbers.as_slice(), fanout.status),
            (&[1, 2, 3][..], EvidenceStatus::Hypothesis)
        );
        assert_eq!(
            find_kind(&rep, BehaviorKind::TcpSynServiceSweep)?.packet_numbers,
            [4, 5, 6]
        );
        if check_limitation {
            assert!(rep.limitations.iter().any(|t| t.contains("malicious")));
        }
    }

    // 2. Unconfigured network still detects fanout
    let uncfg_pkts = [[198, 51, 100, 20], [198, 51, 100, 21], [198, 51, 100, 22]]
        .into_iter()
        .map(|d| syn(SRC, d, 40_000, 443))
        .collect();
    assert_eq!(
        find_kind(
            &analyze_case(&case_with_packets(uncfg_pkts)?, &BehaviorConfig::default())?,
            BehaviorKind::TcpSynFanOut
        )?
        .packet_numbers,
        [1, 2, 3]
    );

    // 3. Contradictory TCP flags and UDP packets do not qualify as TCP SYN fanout/sweep
    let bad_flags = [
        ([198, 51, 100, 20], 0x03),
        ([198, 51, 100, 21], 0x06),
        ([198, 51, 100, 22], 0x12),
    ]
    .into_iter()
    .map(|(d, fl)| PacketSpec::new(tcp_frame(SRC, d, 40_000, 443, fl)))
    .collect();
    let udp_pkts = [80, 443, 8443]
        .into_iter()
        .map(|p| PacketSpec::new(udp_frame(SRC, [198, 51, 100, 30], 40_000, p)))
        .collect();
    for pkts in [bad_flags, udp_pkts] {
        let rep = analyze_case(&case_with_packets(pkts)?, &cfg)?;
        assert!(rep.findings.iter().all(|f| !matches!(
            f.kind,
            BehaviorKind::TcpSynFanOut | BehaviorKind::TcpSynServiceSweep
        )));
    }
    Ok(())
}

#[test]
fn regular_intervals_timestamp_locators_and_clock_anomalies() -> TestResult {
    // 1. Exact deltas and counterexamples
    let rep1 = analyze_case(
        &case_with_packets([100, 110, 120, 145].into_iter().map(default_syn).collect())?,
        &internal_config()?,
    )?;
    let int1 = find_kind(&rep1, BehaviorKind::RegularConnectionIntervals)?;
    assert_eq!(int1.status, EvidenceStatus::ConstraintFailed);
    assert_eq!(int1.details.get("baseline_delta_ticks"), Some(&json!(10)));
    assert_eq!(
        int1.details.pointer("/counterexamples/0/from_packet"),
        Some(&json!(3))
    );
    assert_eq!(
        int1.details.pointer("/counterexamples/0/to_packet"),
        Some(&json!(4))
    );
    assert_eq!(
        int1.details.pointer("/counterexamples/0/delta_ticks"),
        Some(&json!(25))
    );
    Ok(())
}

#[test]
fn timestamp_locators_located_unlocated_and_invalid() -> TestResult {
    let located: Vec<_> = [100, 110, 120]
        .into_iter()
        .zip([24_u64, 64, 104])
        .map(|(t, off)| {
            let mut p = default_syn(t);
            p.timestamp_source_offset = Some(off);
            p
        })
        .collect();
    let rep_loc = analyze_case(&case_with_packets(located)?, &BehaviorConfig::default())?;
    let int_loc = find_kind(&rep_loc, BehaviorKind::RegularConnectionIntervals)?;
    assert_eq!(
        (
            int_loc.details.pointer("/timestamp_locator/kind"),
            int_loc
                .details
                .pointer("/timestamp_locator/is_byte_mapping_receipt"),
            int_loc
                .details
                .pointer("/timestamp_locator/unlocated_packet_numbers"),
            int_loc
                .details
                .pointer("/intervals/0/from_timestamp_source_ranges/0/offset"),
            int_loc
                .details
                .pointer("/intervals/0/to_timestamp_source_ranges/0/offset"),
            int_loc.source_ranges.first().map(|r| r.offset),
        ),
        (
            Some(&json!("parser_reported_capture_record_metadata")),
            Some(&json!(false)),
            Some(&json!([])),
            Some(&json!(24)),
            Some(&json!(64)),
            Some(0),
        )
    );

    let rep_unloc = analyze_case(
        &case_with_packets(vec![default_syn(100), default_syn(110)])?,
        &BehaviorConfig::default(),
    )?;
    let unloc = find_kind(&rep_unloc, BehaviorKind::RegularConnectionIntervals)?;
    assert_eq!(
        unloc
            .details
            .pointer("/timestamp_locator/unlocated_packet_numbers"),
        Some(&json!([1, 2]))
    );

    let mut bad_off = default_syn(100);
    bad_off.timestamp_source_offset = Some(u64::MAX - 2);
    let mut ok_off = default_syn(110);
    ok_off.timestamp_source_offset = Some(100);
    let rep_inv = analyze_case(
        &case_with_packets(vec![bad_off, ok_off])?,
        &BehaviorConfig::default(),
    )?;
    let inv = find_kind(&rep_inv, BehaviorKind::RegularConnectionIntervals)?;
    assert_eq!(
        inv.details
            .pointer("/timestamp_locator/invalid_locator_packet_numbers"),
        Some(&json!([1]))
    );
    assert_eq!(
        inv.details
            .pointer("/timestamp_locator/unlocated_packet_numbers"),
        Some(&json!([1]))
    );
    assert_eq!(
        inv.details
            .pointer("/timestamp_locator/source_ranges/0/packet"),
        Some(&json!(2))
    );
    assert!(
        inv.details
            .pointer("/timestamp_locator/source_ranges/1")
            .is_none()
    );
    Ok(())
}

#[test]
fn mismatched_clocks_tick_anomalies_and_reused_tcp_episodes() -> TestResult {
    // 1. Mismatched clocks produce unresolved mismatch & interval status
    let mut mid = default_syn(110);
    mid.timestamp_source = "independent_capture_clock";
    let rep_clk = analyze_case(
        &case_with_packets(vec![default_syn(100), mid, default_syn(120)])?,
        &BehaviorConfig::default(),
    )?;
    let mm = find_kind(&rep_clk, BehaviorKind::TimestampClockMismatch)?;
    assert_eq!(
        (mm.status, mm.details.get("delta_ticks")),
        (EvidenceStatus::Unresolved, Some(&json!(null)))
    );
    let int_clk = find_kind(&rep_clk, BehaviorKind::RegularConnectionIntervals)?;
    assert_eq!(
        (
            int_clk.status,
            int_clk.details.pointer("/intervals/0/status")
        ),
        (EvidenceStatus::Unresolved, Some(&json!("clock_mismatch")))
    );

    // 2. Capture clock anomalies preserve endpoint timestamp limitation
    let anom_cfg = BehaviorConfig {
        large_forward_gap_ticks: Some(50),
        ..BehaviorConfig::default()
    };
    let rep_anom = analyze_case(
        &case_with_packets([100, 100, 90, 250].into_iter().map(default_syn).collect())?,
        &anom_cfg,
    )?;
    assert_eq!(
        rep_anom
            .findings
            .iter()
            .filter(|f| f.kind == BehaviorKind::CaptureClockAnomaly)
            .count(),
        3
    );
    assert!(
        rep_anom
            .limitations
            .iter()
            .any(|t| t.contains("endpoint timestamp"))
    );

    // 3. Reused tuple separated by TCP episode nodes
    let mut ep_case =
        case_with_packets([100, 110, 500, 510].into_iter().map(default_syn).collect())?;
    for pkts in [[1, 2], [3, 4]] {
        let ep = ep_case.add_node(
            "tcp_episode",
            None,
            Vec::new(),
            json!({"generation_ambiguous": false}),
        )?;
        for from in pkts {
            ep_case.add_edge(Edge {
                from,
                to: ep,
                relation: "supports".to_owned(),
                status: EvidenceStatus::Hypothesis,
                reason: "packet belongs to a bounded TCP episode".to_owned(),
            })?;
        }
    }
    let rep_ep = analyze_case(&ep_case, &BehaviorConfig::default())?;
    let groups: Vec<_> = rep_ep
        .findings
        .iter()
        .filter(|f| f.kind == BehaviorKind::RegularConnectionIntervals)
        .map(|f| f.packet_numbers.clone())
        .collect();
    assert_eq!(groups, [vec![1, 2], vec![3, 4]]);
    Ok(())
}

#[test]
fn arp_dns_canonical_findings_and_finding_budget_omissions() -> TestResult {
    let mut case = case_with_packets(Vec::new())?;
    case.add_node(
        "arp_claim_sequence",
        None,
        Vec::new(),
        json!({
            "address": "192.0.2.30",
            "previous_mac": "02:00:00:00:00:01",
            "claimed_mac": "02:00:00:00:00:02",
            "previous_packet": 2,
            "packet": 4,
            "followup_packet": 5,
        }),
    )?;
    case.add_node(
        "dns_address_sequence",
        None,
        Vec::new(),
        json!({
            "query_packet": 8,
            "response_packet": 9,
            "packet": 12,
            "answer_record": 0,
            "address": "198.51.100.40",
            "client_matches_requester": true,
        }),
    )?;
    let rep = analyze_case(&case, &BehaviorConfig::default())?;
    assert_eq!(
        find_kind(&rep, BehaviorKind::ArpClaimChange)?.packet_numbers,
        [2, 4, 5]
    );
    assert_eq!(
        find_kind(&rep, BehaviorKind::DnsAnswerDestinationChain)?.packet_numbers,
        [8, 9, 12]
    );

    let mut big = Case::new();
    for _ in 0..=4096 {
        big.add_node("arp_claim_sequence", None, Vec::new(), json!({}))?;
    }
    let b_rep = analyze_case(&big, &BehaviorConfig::default())?;
    assert_eq!(
        (b_rep.findings.len(), b_rep.omitted_findings, b_rep.complete),
        (4096, 1, false)
    );
    assert!(b_rep.limitations.iter().any(|l| l.contains("omitted")));
    Ok(())
}
