use crate::carrier::{TestResult, at, byte_mapping};
use l2_workbench::{
    carrier::{
        Ambiguity,
        discovery::{
            DiscoveryError, DiscoveryMapping, DiscoveryPlan, DiscoveryReport, DiscoverySample,
            PartitionSummary, ResetMode, SampleOrder, discover,
        },
    },
    derivation::{BitRemainder, Constraint},
    evidence::{Case, Edge, EvidenceStatus, SourceRange},
};
use serde_json::{Value as JsonValue, json};

pub(super) fn sample(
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

pub(super) fn mapping(offset: usize, source_offset: u64, length: u64) -> DiscoveryMapping {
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

pub(super) fn single_plan(width: u8, phase: u8) -> DiscoveryPlan {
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

pub(super) fn budgeted_plan(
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

pub(super) fn session_plan(
    width: u8,
    max_input: usize,
    max_work: usize,
    max_report: usize,
) -> DiscoveryPlan {
    let mut p = budgeted_plan(width, 0, max_input, max_work, max_report);
    p.reset_modes = vec![ResetMode::PerSession];
    p.sample_orders = vec![SampleOrder::SequenceAscending];
    p
}

pub(super) fn plan() -> DiscoveryPlan {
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

pub(super) fn discover_one(
    item: &DiscoverySample<'_>,
    plan: &DiscoveryPlan,
) -> Result<DiscoveryReport, DiscoveryError> {
    discover(std::slice::from_ref(item), plan)
}

pub(super) fn first_discovery(report: &DiscoveryReport) -> TestResult<&PartitionSummary> {
    at(&report.candidates, 0)?
        .discovery
        .as_ref()
        .ok_or_else(|| "missing discovery summary".into())
}

pub(super) fn encode_7bit_msb(text: &[u8]) -> Vec<u8> {
    text.iter()
        .flat_map(|byte| (0..7).rev().map(move |shift| (byte >> shift) & 1))
        .collect()
}

pub(super) fn default_scope() -> JsonValue {
    json!({"section": 0, "interface": 0, "vlans": []})
}

pub(super) fn add_capture_source(case: &mut Case, name: &str, bytes: &[u8]) -> TestResult<String> {
    let len = u64::try_from(bytes.len())?;
    Ok(case.add_source(name, "capture", len, &l2_workbench::sha256(bytes), None)?)
}

pub(super) fn add_node(case: &mut Case, kind: &str, attrs: JsonValue) -> TestResult<u64> {
    Ok(case.add_node(kind, None, Vec::new(), attrs)?)
}

pub(super) fn obs_edge(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Observed,
        reason: "observed fixture edge".to_owned(),
    })?;
    Ok(())
}

pub(super) fn hyp_edge(case: &mut Case, from: u64, to: u64, relation: &str) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status: EvidenceStatus::Hypothesis,
        reason: "hypothesis fixture edge".to_owned(),
    })?;
    Ok(())
}

pub(super) fn tcp_frame_with_ports(
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
) -> TestResult<Vec<u8>> {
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

pub(super) fn tcp_byte_run_case() -> TestResult<(Case, u64, u64, u64)> {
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
