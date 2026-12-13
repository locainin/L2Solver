use super::{TestResult, at, byte_mapping};
use l2_workbench::{
    carrier::{
        Ambiguity,
        discovery::{
            DiscoveryError, DiscoveryLimit, DiscoveryMapping, DiscoveryPlan, DiscoveryReport,
            DiscoverySample, DiscoveryView, PartitionSummary, ResetMode, SampleOrder, discover,
            discover_case, discover_case_with_view, mapped_node_with_supporting_mappings,
        },
    },
    derivation::{BitRemainder, Constraint},
    evidence::{Case, Edge, EvidenceStatus, SourceRange},
};
use serde_json::{Value as JsonValue, json};

#[path = "discovery/results.rs"]
mod durable_results;

fn sample(
    id: u64,
    session_id: u64,
    sequence: u64,
    bytes: &[u8],
    mappings: Vec<DiscoveryMapping>,
) -> DiscoverySample<'_> {
    DiscoverySample {
        id,
        session_id,
        sequence,
        source_scope: "capture/interface-0/vlan-none".to_owned(),
        direction: "192.0.2.10:40000 -> 192.0.2.20:443".to_owned(),
        local_identity: "192.0.2.10:40000".to_owned(),
        bytes,
        mappings,
        ambiguity: Ambiguity::None,
    }
}

fn mapping(offset: usize, source_offset: u64, length: u64) -> DiscoveryMapping {
    DiscoveryMapping {
        offset,
        range: SourceRange {
            source: format!("sha256:{}", "0".repeat(64)),
            packet: Some(1),
            offset: source_offset,
            length,
        },
    }
}

fn single_plan(width: u8, phase: u8) -> DiscoveryPlan {
    DiscoveryPlan {
        widths: vec![width],
        phases: vec![phase],
        start_offsets: vec![0],
        reset_modes: vec![ResetMode::PerSample],
        sample_orders: vec![SampleOrder::InputOrder],
        remainder: BitRemainder::Reject,
        max_input_bytes: 1024,
        max_work_bytes: 4096,
        max_candidates: 1,
        minimum_printable_run_bytes: 4,
        max_report_bytes: 4096,
        constraints: Vec::new(),
    }
}

fn budgeted_plan(
    width: u8,
    phase: u8,
    max_input: usize,
    max_work: usize,
    max_report: usize,
) -> DiscoveryPlan {
    let mut p = single_plan(width, phase);
    p.max_input_bytes = max_input;
    p.max_work_bytes = max_work;
    p.max_report_bytes = max_report;
    p
}

fn session_plan(width: u8, max_input: usize, max_work: usize, max_report: usize) -> DiscoveryPlan {
    let mut p = budgeted_plan(width, 0, max_input, max_work, max_report);
    p.reset_modes = vec![ResetMode::PerSession];
    p.sample_orders = vec![SampleOrder::SequenceAscending];
    p
}

fn plan() -> DiscoveryPlan {
    DiscoveryPlan {
        widths: vec![1, 2],
        phases: vec![0, 1],
        start_offsets: vec![0],
        reset_modes: vec![
            ResetMode::PerSample,
            ResetMode::PerSession,
            ResetMode::Continuous,
        ],
        sample_orders: vec![SampleOrder::InputOrder, SampleOrder::SequenceAscending],
        remainder: BitRemainder::ZeroFill,
        max_input_bytes: 1024 * 1024,
        max_work_bytes: 16 * 1024 * 1024,
        max_candidates: 128,
        minimum_printable_run_bytes: 4,
        max_report_bytes: 1024 * 1024,
        constraints: vec![Constraint::Length { bytes: 1 }, Constraint::Utf8 {}],
    }
}

fn discover_one(
    item: &DiscoverySample<'_>,
    plan: &DiscoveryPlan,
) -> Result<DiscoveryReport, DiscoveryError> {
    discover(std::slice::from_ref(item), plan)
}

fn first_discovery(report: &DiscoveryReport) -> TestResult<&PartitionSummary> {
    at(&report.candidates, 0)?
        .discovery
        .as_ref()
        .ok_or_else(|| "missing discovery summary".into())
}

fn encode_7bit_msb(text: &[u8]) -> Vec<u8> {
    text.iter()
        .flat_map(|byte| (0..7).rev().map(move |shift| (byte >> shift) & 1))
        .collect()
}

fn default_scope() -> JsonValue {
    json!({"section": 0, "interface": 0, "vlans": []})
}

fn add_capture_source(case: &mut Case, name: &str, bytes: &[u8]) -> TestResult<String> {
    let len = u64::try_from(bytes.len())?;
    Ok(case.add_source(name, "capture", len, &l2_workbench::sha256(bytes), None)?)
}

fn add_node(case: &mut Case, kind: &str, attrs: JsonValue) -> TestResult<u64> {
    Ok(case.add_node(kind, None, Vec::new(), attrs)?)
}

fn obs_edge(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Observed,
        reason: "observed fixture edge".to_owned(),
    })?;
    Ok(())
}

fn hyp_edge(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Hypothesis,
        reason: "hypothesis fixture edge".to_owned(),
    })?;
    Ok(())
}

fn tcp_frame_with_ports(payload: &[u8], src_port: u16, dst_port: u16) -> TestResult<Vec<u8>> {
    let ip_len = 40_usize
        .checked_add(payload.len())
        .ok_or("IP length overflow")?;
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    frame.extend_from_slice(&u16::try_from(ip_len)?.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 10, 192, 0, 2, 20]);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1_u32.to_be_bytes());
    frame.extend_from_slice(&0_u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn tcp_byte_run_case() -> TestResult<(Case, u64, u64, u64)> {
    let mut case = Case::new();
    let bytes = b"AB";
    let source = add_capture_source(&mut case, "tcp-byte-run.pcap", bytes)?;
    let maps = [
        byte_mapping(&source, 0, 1, 0, 1),
        byte_mapping(&source, 1, 1, 1, 1),
    ];
    let attrs = json!({"offset": 0, "start_known": true, "generation_ambiguous": false});
    let run = case.add_mapped_bytes_node("tcp_byte_run", bytes, &maps, attrs)?;
    let episode = add_node(&mut case, "tcp_episode", json!({"scope": default_scope()}))?;
    let dir_attrs = json!({
        "source": "192.0.2.10:40000",
        "destination": "192.0.2.20:443",
        "sequence_ambiguous": false,
    });
    let direction = add_node(&mut case, "tcp_direction", dir_attrs)?;
    obs_edge(&mut case, episode, direction, "contains")?;
    obs_edge(&mut case, direction, run, "contains")?;
    Ok((case, run, episode, direction))
}

#[test]
fn discovery_enumerates_parameters_separate_controls() -> TestResult {
    let [first, second, third] = [[0x80, 0x41], [0x01, 0x42], [0x03, 0x43]];
    let samples = [
        sample(1, 20, 2, &first, vec![mapping(0, 0, 2)]),
        sample(2, 20, 1, &second, vec![mapping(0, 2, 2)]),
        sample(3, 21, 3, &third, vec![mapping(0, 4, 2)]),
    ];
    let report = discover(&samples, &plan())?;
    let work_sum: usize = report.candidates.iter().map(|c| c.work_bytes).sum();
    assert_eq!(
        (
            report.parameter_space_size,
            report.attempted_parameters,
            report.candidates.len()
        ),
        (24, 24, 24)
    );
    assert_eq!(report.work_bytes, work_sum);
    assert!(report.work_bytes <= report.work_budget_bytes);
    assert!(report.candidates.iter().all(|c| {
        c.discovery.as_ref().is_some_and(|s| s.unit_count > 0)
            && c.control.as_ref().is_some_and(|s| s.unit_count > 0)
    }));
    assert!(report.candidates.iter().any(|c| c.competitor_count > 1));
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("do not establish"))
    );
    assert_eq!(report.sample_receipts.len(), 3);
    assert!(report.sample_receipts.iter().all(|r| r.mappings.len() == 1));
    Ok(())
}

#[test]
fn discovery_validation_and_budget_errors() {
    let input = [0x80, 0x41, 0x01, 0x42];
    let mut item = sample(1, 1, 1, &input, vec![mapping(0, 0, 2), mapping(3, 2, 1)]);
    assert!(matches!(
        discover_one(&item, &plan()),
        Err(DiscoveryError::InvalidMapping { sample_id: 1 })
    ));

    item.mappings = vec![mapping(0, 0, 4)];
    item.ambiguity = Ambiguity::MultipleCandidates;
    assert!(matches!(
        discover_one(&item, &plan()),
        Err(DiscoveryError::AmbiguousSample { sample_id: 1 })
    ));

    item.ambiguity = Ambiguity::None;
    let mut other = item.clone();
    other.id = 2;
    other.session_id = 2;
    other.direction = "192.0.2.30:40000 -> 192.0.2.20:443".to_owned();
    assert!(matches!(
        discover(&[item, other], &plan()),
        Err(DiscoveryError::MixedIdentity)
    ));

    let bytes = [0x10_u8; 8];
    let ok_sample = sample(1, 1, 1, &bytes, vec![mapping(0, 0, 8)]);
    for widths in [vec![0], vec![1, 1]] {
        let mut invalid = plan();
        invalid.widths = widths;
        assert!(matches!(
            discover_one(&ok_sample, &invalid),
            Err(DiscoveryError::InvalidPlan(_))
        ));
    }

    let mut small_input = plan();
    small_input.max_input_bytes = 7;
    assert!(matches!(
        discover_one(&ok_sample, &small_input),
        Err(DiscoveryError::InputBudgetExceeded {
            observed: 8,
            limit: 7
        })
    ));

    let one_byte = [0x41];
    let tiny_sample = sample(1, 1, 1, &one_byte, vec![mapping(0, 0, 1)]);
    let mut tiny_report = plan();
    tiny_report.max_candidates = 1;
    tiny_report.max_report_bytes = 1;
    assert!(matches!(
        discover_one(&tiny_sample, &tiny_report),
        Err(DiscoveryError::ReportBudgetExceeded { limit: 1 })
    ));
}

#[test]
fn discovery_explicit_input_sample_and_mapping_budgets() -> TestResult {
    let (first, second) = (vec![0x10; 40_000], vec![0x20; 40_000]);
    let samples = [
        sample(1, 1, 1, &first, vec![mapping(0, 0, 40_000)]),
        sample(2, 2, 2, &second, vec![mapping(0, 40_000, 40_000)]),
    ];
    let report = discover(&samples, &budgeted_plan(1, 0, 80_000, 1_000_000, 1024))?;
    assert_eq!(
        (
            report.input_bytes,
            report.input_budget_bytes,
            report.attempted_parameters
        ),
        (80_000, 80_000, 1)
    );
    assert_eq!(
        (report.work_budget_bytes, report.enumeration_complete),
        (1_000_000, true)
    );

    // High sample count governed by explicit budgets
    let byte = [0x41];
    let many: Vec<_> = (1..=4097)
        .map(|id| sample(id, 1, id, &byte, vec![mapping(0, id - 1, 1)]))
        .collect();
    let many_report = discover(&many, &budgeted_plan(8, 0, 4097, 20_000, 2 * 1024 * 1024))?;
    assert_eq!(
        (
            many_report.input_bytes,
            many_report.sample_receipts.len(),
            many_report.attempted_transforms
        ),
        (4097, 4097, 4097)
    );

    // High per-sample mapping count governed by input and report budgets
    let len = 131_080_usize;
    let bytes = vec![0x41; len];
    let maps = (0..len)
        .map(|off| u64::try_from(off).map(|src| mapping(off, src, 1)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut map_plan = budgeted_plan(8, 0, len, len * 3, 64 * 1024 * 1024);
    map_plan.minimum_printable_run_bytes = usize::MAX;
    let map_report = discover_one(&sample(1, 1, 1, &bytes, maps), &map_plan)?;
    assert_eq!(
        (
            map_report.input_bytes,
            at(&map_report.sample_receipts, 0)?.mappings.len()
        ),
        (len, len)
    );
    assert_eq!(first_discovery(&map_report)?.output_length, len / 8);
    Ok(())
}

#[test]
fn discovery_printable_receipts_and_exact_budget() -> TestResult {
    let mut prefixed = vec![0x80, 0xff];
    prefixed.extend(encode_7bit_msb(b"Q5x!"));
    let mut offset_plan = single_plan(7, 7);
    offset_plan.start_offsets = vec![2];
    let prefixed_map = vec![mapping(0, 100, u64::try_from(prefixed.len())?)];
    let report = discover_one(&sample(1, 1, 1, &prefixed, prefixed_map), &offset_plan)?;
    let candidate = at(&report.candidates, 0)?;
    let run = at(&first_discovery(&report)?.printable_runs, 0)?;
    assert_eq!(
        (run.text.as_str(), run.candidate_id, run.output_offset),
        ("Q5x!", 0, 0)
    );
    assert_eq!(run.source_bit_mappings.len(), 1);
    let bit_map = at(&run.source_bit_mappings, 0)?;
    assert_eq!(
        (
            bit_map.source.offset,
            bit_map.source.length,
            bit_map.source_bit_offset,
            bit_map.output_bit_start,
            bit_map.bit_count,
            candidate.bit_mapping.start_bit,
        ),
        (102, 28, 7, 0, 28, 16)
    );

    // Escaped JSON text and u64::MAX identifiers account for exact report byte budgets
    let text = b"A\"\\BC";
    let escaped = encode_7bit_msb(text);
    let escaped_len = u64::try_from(escaped.len())?;
    let max_map = DiscoveryMapping {
        offset: 0,
        range: SourceRange {
            source: format!("sha256:{}", "f".repeat(64)),
            packet: Some(u64::MAX),
            offset: u64::MAX - escaped_len,
            length: escaped_len,
        },
    };
    let max_sample = sample(u64::MAX, u64::MAX, u64::MAX, &escaped, vec![max_map]);
    let mut budget_plan = budgeted_plan(7, 7, 1024, 4096, 16_384);
    budget_plan.minimum_printable_run_bytes = text.len();
    let complete = discover_one(&max_sample, &budget_plan)?;
    let run = at(&first_discovery(&complete)?.printable_runs, 0)?;
    assert_eq!(run.text, "A\"\\BC");
    let exact_budget = serde_json::to_vec(&complete.sample_receipts)?.len()
        + serde_json::to_vec(&complete.omitted_empty_sample_ids)?.len()
        + serde_json::to_vec(run)?.len();
    assert_eq!(complete.report_bytes, exact_budget);

    budget_plan.max_report_bytes = exact_budget - 1;
    let limited = discover_one(&max_sample, &budget_plan)?;
    let summary = first_discovery(&limited)?;
    assert_eq!(
        (summary.printable_runs.len(), summary.printable_runs_omitted),
        (0, 1)
    );
    assert!(!limited.printable_runs_complete);
    Ok(())
}

#[test]
fn discovery_candidate_printable_limits_and_streaming() -> TestResult {
    let bytes = encode_7bit_msb(b"ABCD");
    let one = sample(1, 1, 1, &bytes, vec![mapping(0, 0, 28)]);
    let mut cand_plan = single_plan(1, 0);
    cand_plan.widths = vec![1, 2];
    let cand_report = discover_one(&one, &cand_plan)?;
    assert_eq!(
        (
            cand_report.parameter_space_size,
            cand_report.attempted_parameters,
            cand_report.enumeration_complete
        ),
        (2, 1, false)
    );
    assert!(cand_report.limits.contains(&DiscoveryLimit::CandidateCount));

    let mut run_plan = budgeted_plan(7, 7, 1024, 4096, 700);
    run_plan.minimum_printable_run_bytes = 1;
    let run_report = discover_one(&one, &run_plan)?;
    assert_eq!(
        (
            run_report.attempted_printable_runs,
            run_report.printable_runs_complete
        ),
        (1, false)
    );
    assert!(
        run_report
            .limits
            .contains(&DiscoveryLimit::PrintableRunReportBytes)
    );
    let summary = first_discovery(&run_report)?;
    assert_eq!(
        (summary.printable_runs.len(), summary.printable_runs_omitted),
        (0, 1)
    );

    // Multi-sample PerSession streaming stays within explicit work budget
    let part = vec![0xff; 600_000];
    let stream_samples = [
        sample(1, 1, 1, &part, vec![mapping(0, 0, 600_000)]),
        sample(2, 1, 2, &part, vec![mapping(0, 600_000, 600_000)]),
        sample(3, 1, 3, &part, vec![mapping(0, 1_200_000, 600_000)]),
        sample(4, 1, 4, &part, vec![mapping(0, 1_800_000, 600_000)]),
    ];
    let mut stream_plan = session_plan(7, 2_400_000, 4_000_000, 4096);
    stream_plan.remainder = BitRemainder::ZeroFill;
    let stream_report = discover(&stream_samples, &stream_plan)?;
    assert_eq!(stream_report.input_bytes, 2_400_000);
    let discovery = first_discovery(&stream_report)?;
    let control = at(&stream_report.candidates, 0)?
        .control
        .as_ref()
        .ok_or("missing control summary")?;
    assert_eq!(
        (
            discovery.unit_count,
            discovery.failed_units,
            discovery.lengths.output_minimum
        ),
        (1, 0, Some(171_429))
    );
    assert_eq!((control.unit_count, control.failed_units), (1, 0));
    Ok(())
}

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
        .edges()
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
        .edges()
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
