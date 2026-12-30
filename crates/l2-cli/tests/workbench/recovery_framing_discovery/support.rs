use super::*;

pub(super) const IRRELEVANT_EDGE_RELATION: &str = "unrelated_graph_edge";
pub(super) const IRRELEVANT_EDGE_REASON: &str = "Synthetic edge outside the TCP ancestry";

macro_rules! field {
    ($value:expr, $key:literal) => {
        $value
            .get($key)
            .ok_or_else(|| format!("report is missing field {}", $key))?
    };
}

macro_rules! item {
    ($value:expr, $index:expr) => {
        $value
            .as_array()
            .and_then(|items| items.get($index))
            .ok_or("report is missing an array item")?
    };
}

pub(super) fn byte_mapping(
    offset: usize,
    source: &str,
    packet: u64,
    src_offset: u64,
    length: u64,
) -> ByteMapping {
    ByteMapping {
        offset,
        range: SourceRange {
            source: source.to_owned(),
            packet: Some(packet),
            offset: src_offset,
            length,
        },
    }
}

pub(super) fn add_unresolved_tcp_runs(case: &mut Case, source: &str) -> TestResult<(u64, u64)> {
    let orphan = case.add_mapped_bytes_node(
        "tcp_byte_run",
        b"orphan|run|",
        &[byte_mapping(0, source, 40, 400_000, 11)],
        json!({"offset":0,"length":11,"generation_ambiguous":false}),
    )?;
    let mixed_source = capture(case, "mixed")?;
    let mixed = case.add_mapped_bytes_node(
        "tcp_byte_run",
        b"mixed|run|",
        &[
            byte_mapping(0, source, 50, 500_000, 5),
            byte_mapping(5, &mixed_source, 50, 500_005, 5),
        ],
        json!({"offset":0,"length":10,"generation_ambiguous":false}),
    )?;
    Ok((orphan, mixed))
}

pub(super) fn framing_case_with_irrelevant_edges(edge_count: usize) -> TestResult<(Case, u64)> {
    let mut case = Case::new();
    let source = capture(&mut case, "edge-work")?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, b"one|two|")?;
    let unrelated = case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    let reason = format!(
        "{IRRELEVANT_EDGE_REASON}{}",
        "x".repeat(MAX_REASON_BYTES - IRRELEVANT_EDGE_REASON.len())
    );
    for _ in 0..edge_count {
        add_edge(
            &mut case,
            unrelated,
            unrelated,
            IRRELEVANT_EDGE_RELATION,
            EvidenceStatus::Observed,
            &reason,
        )?;
    }
    Ok((case, run))
}

pub(super) const fn disable_root_expansion(policy: &mut RecoveryExecutionPolicy) {
    policy.resources.max_depth = 0;
    policy.expansion_limits.depth = 0;
}

#[derive(Clone, Copy)]
pub(super) enum TcpRunState {
    Complete,
    IncompleteBoundaries,
    SequenceAmbiguous,
    GenerationAmbiguous,
}

impl TcpRunState {
    pub(super) const fn details(self) -> ((bool, bool), bool, bool) {
        match self {
            Self::Complete => ((true, true), false, false),
            Self::IncompleteBoundaries => ((false, false), false, false),
            Self::SequenceAmbiguous => ((true, true), true, false),
            Self::GenerationAmbiguous => ((true, true), false, true),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct TcpRunOpts {
    pub(super) start_known: bool,
    pub(super) end_observed: bool,
    pub(super) generation_ambiguous: bool,
    pub(super) edge_status: EvidenceStatus,
}

impl TcpRunOpts {
    pub(super) const COMPLETE: Self = Self {
        start_known: true,
        end_observed: true,
        generation_ambiguous: false,
        edge_status: EvidenceStatus::Observed,
    };

    pub(super) const fn with_bounds(start_known: bool, end_observed: bool) -> Self {
        Self {
            start_known,
            end_observed,
            ..Self::COMPLETE
        }
    }

    pub(super) const fn with_edge(edge_status: EvidenceStatus) -> Self {
        Self {
            edge_status,
            ..Self::COMPLETE
        }
    }
}

pub(super) fn add_tcp_direction(
    case: &mut Case,
    scope_name: &str,
    first_packet: u32,
    direction_index: usize,
    coverage: &Value,
    state: TcpRunState,
    parent_status: EvidenceStatus,
) -> TestResult<u64> {
    let ((start_known, end_observed), sequence_ambiguous, generation_ambiguous) = state.details();
    let e0 = json!({"address":"endpoint-a","port":1000});
    let e1 = json!({"address":"endpoint-b","port":2000});
    let episode = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope":{"interface":scope_name,"link_type":1},
            "endpoints":[e0, e1],
            "first_packet":first_packet,
            "generation_ambiguous":generation_ambiguous
        }),
    )?;
    let (src, dst) = if direction_index == 0 {
        (e0, e1)
    } else {
        (e1, e0)
    };
    let direction = case.add_node(
        "tcp_direction",
        None,
        Vec::new(),
        json!({
            "source":src,"destination":dst,"start_sequence":0,
            "start_known":start_known,"end_observed":end_observed,
            "sequence_ambiguous":sequence_ambiguous,"outside_segments":0,"coverage":coverage
        }),
    )?;
    add_edge(
        case,
        episode,
        direction,
        "contains",
        parent_status,
        "Synthetic direction belongs to this episode",
    )?;
    Ok(direction)
}

pub(super) fn add_tcp_run_to_direction(
    case: &mut Case,
    source: &str,
    first_packet: u32,
    direction: u64,
    stream_offset: usize,
    bytes: &[u8],
    opts: TcpRunOpts,
) -> TestResult<u64> {
    let src_offset = u64::from(first_packet) * 10_000 + u64::try_from(stream_offset)?;
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        bytes,
        &[byte_mapping(
            0,
            source,
            u64::from(first_packet),
            src_offset,
            u64::try_from(bytes.len())?,
        )],
        json!({
            "offset":stream_offset,"length":bytes.len(),
            "start_known":opts.start_known,"end_observed":opts.end_observed,
            "generation_ambiguous":opts.generation_ambiguous
        }),
    )?;
    add_edge(
        case,
        direction,
        run,
        "contains",
        opts.edge_status,
        "Synthetic run belongs to this direction",
    )?;
    Ok(run)
}

pub(super) fn add_tcp_run_state(
    case: &mut Case,
    source: &str,
    first_packet: u32,
    bytes: &[u8],
    state: TcpRunState,
) -> TestResult<u64> {
    let ((start_known, end_observed), _, generation_ambiguous) = state.details();
    let dir = add_tcp_direction(
        case,
        "scope-a",
        first_packet,
        0,
        &tcp_coverage(bytes.len()),
        state,
        EvidenceStatus::Observed,
    )?;
    add_tcp_run_to_direction(
        case,
        source,
        first_packet,
        dir,
        0,
        bytes,
        TcpRunOpts {
            start_known,
            end_observed,
            generation_ambiguous,
            edge_status: EvidenceStatus::Observed,
        },
    )
}

pub(super) fn add_tcp_run(
    case: &mut Case,
    source: &str,
    scope_name: &str,
    first_packet: u32,
    direction_index: usize,
    stream_offset: usize,
    bytes: &[u8],
) -> TestResult<u64> {
    let dir = add_tcp_direction(
        case,
        scope_name,
        first_packet,
        direction_index,
        &tcp_coverage(bytes.len()),
        TcpRunState::Complete,
        EvidenceStatus::Observed,
    )?;
    add_tcp_run_to_direction(
        case,
        source,
        first_packet,
        dir,
        stream_offset,
        bytes,
        TcpRunOpts::COMPLETE,
    )
}

pub(super) fn candidate_origins(cand: &RecoveryCandidate) -> Vec<u64> {
    cand.inputs()
        .iter()
        .flat_map(RecoveryInput::origin_node_ids)
        .copied()
        .collect()
}

pub(super) fn discovery_candidate<'a>(
    outcome: &'a RecoveryExecutionOutcome,
    input_ids: &[u64],
) -> TestResult<&'a RecoveryCandidate> {
    outcome
        .candidates
        .iter()
        .find(|c| c.task() == &RecoveryTask::FramingDiscovery && candidate_origins(c) == input_ids)
        .ok_or_else(|| "Case-wide framing discovery candidate is missing".into())
}

pub(super) fn discovery_report_node(
    outcome: &RecoveryExecutionOutcome,
    input_ids: &[u64],
) -> TestResult<u64> {
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Hypothesis { node_id },
        ..
    } = discovery_candidate(outcome, input_ids)?.state()
    else {
        return Err("framing discovery did not retain a hypothesis report".into());
    };
    Ok(*node_id)
}

pub(super) fn discovery_report_for(
    outcome: &RecoveryExecutionOutcome,
    case: &Case,
    input_ids: &[u64],
) -> TestResult<Value> {
    decode_json_node(case, discovery_report_node(outcome, input_ids)?)
}

pub(super) fn framing_policy(case: &Case) -> TestResult<RecoveryExecutionPolicy> {
    Ok(super::super::policy::normal_policy(case)?)
}

pub(super) fn framing_plan() -> RecoveryPlan {
    RecoveryPlan {
        discover_framing: true,
        ..RecoveryPlan::default()
    }
}

pub(super) fn run_framing(case: &mut Case) -> TestResult<RecoveryExecutionOutcome> {
    let pol = framing_policy(case)?;
    Ok(execute(case, &framing_plan(), &pol)?)
}

pub(super) fn observed_parent(case: &Case, child: u64) -> TestResult<u64> {
    case.edges()?
        .iter()
        .find(|e| e.to == child && e.relation == "contains" && e.status == EvidenceStatus::Observed)
        .map(|e| e.from)
        .ok_or_else(|| "missing observed contains parent".into())
}

pub(super) fn episode_for_run(case: &Case, run: u64) -> TestResult<u64> {
    observed_parent(case, observed_parent(case, run)?)
}

pub(super) fn assert_bootstrap_split(
    report: &Value,
    basis: &str,
    discovery: &[u64],
    holdout: &[u64],
) -> TestResult {
    let bs = field!(report, "bootstrap");
    assert_eq!(field!(bs, "validation_basis"), basis);
    assert_eq!(field!(bs, "discovery_samples"), &json!(discovery));
    assert_eq!(field!(bs, "holdout_samples"), &json!(holdout));
    Ok(())
}

pub(super) fn assert_input_sessions(report: &Value, expected: &[u64]) -> TestResult {
    let ir = field!(report, "input_runs");
    for (idx, &ep) in expected.iter().enumerate() {
        assert_eq!(field!(field!(item!(ir, idx), "context"), "session"), ep);
    }
    Ok(())
}

pub(super) fn assert_input_omission(
    omissions: &[RecoveryOmission],
    source: Option<&str>,
    omitted: usize,
    reasons: &[(&str, usize)],
) {
    assert!(omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::FramingDiscoveryInputs { source_id, omitted_runs, reason_counts }
            if source_id.as_deref() == source
                && *omitted_runs == omitted
                && reasons.iter().all(|&(k, v)| reason_counts.get(k) == Some(&v))
    )));
}

pub(super) fn assert_only_report_details_omitted(omissions: &[RecoveryOmission]) {
    assert!(super::super::discovery_input_coverage_complete(omissions));
    assert!(super::super::search_exhaustive_within_plan(omissions));
    assert!(!super::super::report_details_complete(omissions));
}

pub(super) fn assert_materialized_framing_receipt(
    case: &Case,
    plan: &RecoveryPlan,
    report_node: u64,
    cand: &RecoveryCandidate,
) -> TestResult {
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived {
            evidence_node_id: rid,
        },
        ..
    } = cand.state()
    else {
        return Err("missing framing receipt".into());
    };
    let receipt = case
        .nodes()
        .iter()
        .find(|n| n.id == *rid)
        .ok_or("receipt node")?;
    let RecoveryTask::MaterializeFraming(rule) = cand.task() else {
        return Err("unexpected task".into());
    };
    let basis = if plan.framings.contains(rule) {
        "caller_and_discovered"
    } else {
        "discovered"
    };
    assert_eq!(
        field!(&receipt.details, "framing_rule"),
        &serde_json::to_value(rule)?
    );
    assert_eq!(
        field!(&receipt.details, "selection_basis"),
        &json!({"kind":basis,"report_node":report_node})
    );
    assert!(case.edges()?.iter().any(|e| {
        e.from == report_node && e.to == *rid && e.relation == "framing_rule_selected_from"
    }));
    assert!(!candidate_origins(cand).contains(&report_node));
    Ok(())
}

pub(super) use field;
pub(super) use item;
