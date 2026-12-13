use super::{
    RecoveryExecutionError, RecoveryExecutionOutcome, RecoveryExecutionPolicy, RecoveryOmission,
    RecoveryPlan, execute,
    test_support::{
        TestResult, add_edge, capture, capture_with_size, decode_json_node,
        fill_case_edges_to_quota, fill_case_nodes_to_quota, tcp_coverage,
    },
};
use l2_workbench::{
    evidence::{
        ByteMapping, Case, EvidenceStatus, MAX_EDGES, MAX_NODES, MAX_REASON_BYTES, SourceRange,
    },
    protocol::{
        ByteRunSample, Direction, FramingKind, MessageContext, ProtocolLimits,
        bootstrap_framing_with_execution_plan, bootstrap_framing_with_limits,
    },
    recovery::{
        RecoveryCandidate, RecoveryCandidateState, RecoveryInput, RecoveryResource, RecoveryResult,
        RecoveryTask,
    },
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const IRRELEVANT_EDGE_RELATION: &str = "unrelated_graph_edge";
const IRRELEVANT_EDGE_REASON: &str = "Synthetic edge outside the TCP ancestry";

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

fn byte_mapping(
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

fn add_unresolved_tcp_runs(case: &mut Case, source: &str) -> TestResult<(u64, u64)> {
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

fn framing_case_with_irrelevant_edges(edge_count: usize) -> TestResult<(Case, u64)> {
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

const fn disable_root_expansion(policy: &mut RecoveryExecutionPolicy) {
    policy.resources.max_depth = 0;
    policy.expansion_limits.depth = 0;
}

#[derive(Clone, Copy)]
enum TcpRunState {
    Complete,
    IncompleteBoundaries,
    SequenceAmbiguous,
    GenerationAmbiguous,
}

impl TcpRunState {
    const fn details(self) -> ((bool, bool), bool, bool) {
        match self {
            Self::Complete => ((true, true), false, false),
            Self::IncompleteBoundaries => ((false, false), false, false),
            Self::SequenceAmbiguous => ((true, true), true, false),
            Self::GenerationAmbiguous => ((true, true), false, true),
        }
    }
}

#[derive(Clone, Copy)]
struct TcpRunOpts {
    start_known: bool,
    end_observed: bool,
    generation_ambiguous: bool,
    edge_status: EvidenceStatus,
}

impl TcpRunOpts {
    const COMPLETE: Self = Self {
        start_known: true,
        end_observed: true,
        generation_ambiguous: false,
        edge_status: EvidenceStatus::Observed,
    };

    const fn with_bounds(start_known: bool, end_observed: bool) -> Self {
        Self {
            start_known,
            end_observed,
            ..Self::COMPLETE
        }
    }

    const fn with_edge(edge_status: EvidenceStatus) -> Self {
        Self {
            edge_status,
            ..Self::COMPLETE
        }
    }
}

fn add_tcp_direction(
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

fn add_tcp_run_to_direction(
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

fn add_tcp_run_state(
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

fn add_tcp_run(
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

fn candidate_origins(cand: &RecoveryCandidate) -> Vec<u64> {
    cand.inputs()
        .iter()
        .flat_map(RecoveryInput::origin_node_ids)
        .copied()
        .collect()
}

fn discovery_candidate<'a>(
    outcome: &'a RecoveryExecutionOutcome,
    input_ids: &[u64],
) -> TestResult<&'a RecoveryCandidate> {
    outcome
        .candidates
        .iter()
        .find(|c| c.task() == &RecoveryTask::FramingDiscovery && candidate_origins(c) == input_ids)
        .ok_or_else(|| "Case-wide framing discovery candidate is missing".into())
}

fn discovery_report_node(outcome: &RecoveryExecutionOutcome, input_ids: &[u64]) -> TestResult<u64> {
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Hypothesis { node_id },
        ..
    } = discovery_candidate(outcome, input_ids)?.state()
    else {
        return Err("framing discovery did not retain a hypothesis report".into());
    };
    Ok(*node_id)
}

fn discovery_report_for(
    outcome: &RecoveryExecutionOutcome,
    case: &Case,
    input_ids: &[u64],
) -> TestResult<Value> {
    decode_json_node(case, discovery_report_node(outcome, input_ids)?)
}

fn framing_policy(case: &Case) -> TestResult<RecoveryExecutionPolicy> {
    Ok(super::policy::normal_policy(case)?)
}

fn framing_plan() -> RecoveryPlan {
    RecoveryPlan {
        discover_framing: true,
        ..RecoveryPlan::default()
    }
}

fn run_framing(case: &mut Case) -> TestResult<RecoveryExecutionOutcome> {
    let pol = framing_policy(case)?;
    Ok(execute(case, &framing_plan(), &pol)?)
}

fn observed_parent(case: &Case, child: u64) -> TestResult<u64> {
    case.edges()
        .iter()
        .find(|e| e.to == child && e.relation == "contains" && e.status == EvidenceStatus::Observed)
        .map(|e| e.from)
        .ok_or_else(|| "missing observed contains parent".into())
}

fn episode_for_run(case: &Case, run: u64) -> TestResult<u64> {
    observed_parent(case, observed_parent(case, run)?)
}

fn assert_bootstrap_split(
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

fn assert_input_sessions(report: &Value, expected: &[u64]) -> TestResult {
    let ir = field!(report, "input_runs");
    for (idx, &ep) in expected.iter().enumerate() {
        assert_eq!(field!(field!(item!(ir, idx), "context"), "session"), ep);
    }
    Ok(())
}

fn assert_input_omission(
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

fn assert_only_report_details_omitted(omissions: &[RecoveryOmission]) {
    assert!(super::discovery_input_coverage_complete(omissions));
    assert!(super::search_exhaustive_within_plan(omissions));
    assert!(!super::report_details_complete(omissions));
}

fn assert_materialized_framing_receipt(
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
    assert!(case.edges().iter().any(|e| {
        e.from == report_node && e.to == *rid && e.relation == "framing_rule_selected_from"
    }));
    assert!(!candidate_origins(cand).contains(&report_node));
    Ok(())
}

#[test]
fn one_run_framing_discovery_schedules_each_surviving_rule_with_combined_basis() -> TestResult {
    let mut case = Case::new();
    let source = capture(&mut case, "single")?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, b"one|two|")?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::Delimiter { byte: b'|' }],
        ..framing_plan()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;

    let report_node = discovery_report_node(&outcome, &[run])?;
    let report = decode_json_node(&case, report_node)?;
    assert_eq!(field!(&report, "case_scope"), "current_case");
    assert_bootstrap_split(&report, "discovery_only", &[run], &[])?;
    assert!(
        report.get("case_collection_complete").is_none()
            && report.get("reconstruction_complete").is_none()
    );
    assert!(
        field!(field!(&report, "bootstrap"), "hypotheses")
            .as_array()
            .is_some_and(|h| h.contains(&json!({"kind":"delimiter","byte":124})))
    );

    let execution = bootstrap_framing_with_execution_plan(
        &[ByteRunSample {
            sample: run,
            context: Some(MessageContext {
                source,
                scope: serde_json::to_string(&json!({"interface":"scope-a","link_type":1}))?,
                session: episode_for_run(&case, run)?,
                direction: Direction::FirstToSecond,
            }),
            bytes: b"one|two|",
        }],
        ProtocolLimits::default(),
    )?;

    let mats: Vec<_> = outcome
        .candidates
        .iter()
        .filter(|c| {
            matches!(c.task(), RecoveryTask::MaterializeFraming(_))
                && c.inputs().iter().any(|i| i.origin_node_ids() == [run])
        })
        .collect();
    let actual: BTreeSet<_> = mats
        .iter()
        .filter_map(|c| match c.task() {
            RecoveryTask::MaterializeFraming(r) => Some(serde_json::to_string(r)),
            _ => None,
        })
        .collect::<Result<_, _>>()?;
    let expected: BTreeSet<_> = execution
        .execution_plan
        .surviving_hypotheses
        .iter()
        .chain(&plan.framings)
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()?;
    assert_eq!(actual, expected);
    for cand in mats {
        assert_materialized_framing_receipt(&case, &plan, report_node, cand)?;
    }
    Ok(())
}

#[test]
fn multi_session_holdout_and_duplicate_packet_labels() -> TestResult {
    // Multiple sessions held out as complete groups in both directions
    let mut case = Case::new();
    let src = capture(&mut case, "sessions")?;
    let s2_0 = add_tcp_run(&mut case, &src, "scope-a", 20, 0, 0, b"red|blue|")?;
    let s2_1 = add_tcp_run(&mut case, &src, "scope-a", 20, 1, 0, b"sun|day|")?;
    let s1_0 = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let s1_1 = add_tcp_run(&mut case, &src, "scope-a", 10, 1, 0, b"up|down|")?;
    let eps_first = [episode_for_run(&case, s1_0)?, episode_for_run(&case, s2_0)?];
    let pol = framing_policy(&case)?;
    assert!(
        pol.resources.max_total_input_bytes_per_candidate >= b"one|two|".len() + b"red|blue|".len()
    );
    let outcome = execute(&mut case, &framing_plan(), &pol)?;
    for ([r1, r2], dir_name, eps) in [
        ([s1_0, s2_0], "first_to_second", Some(eps_first)),
        ([s1_1, s2_1], "second_to_first", None),
    ] {
        let rep = discovery_report_for(&outcome, &case, &[r1, r2])?;
        assert_eq!(field!(field!(&rep, "cohort"), "direction"), dir_name);
        assert_bootstrap_split(&rep, "held_out_runs", &[r1], &[r2])?;
        if let Some(expected_eps) = eps {
            assert_input_sessions(&rep, &expected_eps)?;
        }
    }

    // Duplicate packet labels keep distinct episodes separate
    let mut case = Case::new();
    let src = capture(&mut case, "dup-pkt")?;
    let f = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let s = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 100, b"red|blue|")?;
    let (ef, es) = (episode_for_run(&case, f)?, episode_for_run(&case, s)?);
    assert_ne!(ef, es);
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[f, s])?;
    assert_bootstrap_split(&rep, "held_out_runs", &[f], &[s])?;
    assert_input_sessions(&rep, &[ef, es])
}

#[test]
fn separate_sources_and_asymmetric_directions_get_separate_cohorts() -> TestResult {
    let mut case = Case::new();
    let (s1, s2) = (capture(&mut case, "first")?, capture(&mut case, "second")?);
    let r1 = add_tcp_run(&mut case, &s1, "scope-a", 1, 0, 0, b"one|two|")?;
    let r2 = add_tcp_run(&mut case, &s2, "scope-a", 1, 0, 0, b"red|blue|")?;
    let out = run_framing(&mut case)?;
    assert_eq!(
        out.candidates
            .iter()
            .filter(|c| c.task() == &RecoveryTask::FramingDiscovery)
            .count(),
        2
    );
    for r in [r1, r2] {
        assert_eq!(
            field!(&discovery_report_for(&out, &case, &[r])?, "input_runs")
                .as_array()
                .map(Vec::len),
            Some(1)
        );
    }

    let mut case = Case::new();
    let src = capture(&mut case, "asymmetric")?;
    let c_run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"a|b|c|d|")?;
    let srv_bytes = vec![b'r'; 41 * 1024];
    let s_run = add_tcp_run(&mut case, &src, "scope-a", 1, 1, 0, &srv_bytes)?;
    let out = run_framing(&mut case)?;
    for (run, dir, len) in [
        (c_run, "first_to_second", 8),
        (s_run, "second_to_first", srv_bytes.len()),
    ] {
        let rep = discovery_report_for(&out, &case, &[run])?;
        assert_eq!(
            field!(item!(field!(&rep, "input_runs"), 0), "byte_length"),
            len
        );
        assert_eq!(field!(field!(&rep, "cohort"), "direction"), dir);
        assert_eq!(
            field!(field!(&rep, "bootstrap"), "validation_basis"),
            "discovery_only"
        );
    }
    Ok(())
}

#[test]
fn framing_discovery_preserves_hypothesis_episode_ancestry_node_ids() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "hyp-anc")?;
    let dir = add_tcp_direction(
        &mut case,
        "scope-a",
        1,
        0,
        &tcp_coverage(8),
        TcpRunState::Complete,
        EvidenceStatus::Hypothesis,
    )?;
    let ep = case
        .nodes()
        .iter()
        .find(|n| n.kind == "tcp_episode")
        .map(|n| n.id)
        .ok_or("episode")?;
    let run = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        dir,
        0,
        b"one|two|",
        TcpRunOpts::COMPLETE,
    )?;
    let mut pol = framing_policy(&case)?;
    disable_root_expansion(&mut pol);
    let out = execute(&mut case, &framing_plan(), &pol)?;
    let hyp_rep = discovery_report_for(&out, &case, &[run])?;
    let anc = field!(item!(field!(&hyp_rep, "input_runs"), 0), "ancestry");
    assert_eq!(
        (
            field!(anc, "direction_node_id"),
            field!(anc, "direction_contains_status"),
            field!(anc, "episode_node_id"),
            field!(anc, "episode_contains_status")
        ),
        (
            &json!(dir),
            &json!("observed"),
            &json!(ep),
            &json!("hypothesis")
        )
    );
    Ok(())
}

#[test]
fn framing_discovery_report_stability_and_generation_invalidation() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "gen")?;
    let r1 = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"one|two|")?;
    let cached_pol = framing_policy(&case)?;
    let rep1 = discovery_report_for(
        &execute(&mut case, &framing_plan(), &cached_pol)?,
        &case,
        &[r1],
    )?;
    case.add_bytes_node(
        "unrelated_evidence",
        b"other protocol bytes",
        Vec::new(),
        json!({}),
    )?;
    let out2 = run_framing(&mut case)?;
    assert_eq!(rep1, discovery_report_for(&out2, &case, &[r1])?);

    let r2 = add_tcp_run(&mut case, &src, "scope-a", 2, 0, 0, b"red|blue|")?;
    assert!(matches!(
        execute(&mut case, &framing_plan(), &cached_pol),
        Err(RecoveryExecutionError::InvalidPolicy(_))
    ));
    let out3 = run_framing(&mut case)?;
    let rep2 = discovery_report_for(&out3, &case, &[r1, r2])?;
    assert_ne!(rep1, rep2);
    assert_eq!(
        field!(&rep2, "input_runs").as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        field!(field!(&rep2, "bootstrap"), "validation_basis"),
        "held_out_runs"
    );
    Ok(())
}

#[test]
fn partial_and_gapped_direction_runs_preserve_boundaries_and_provenance() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "partial-b")?;
    let prun = add_tcp_run_state(
        &mut case,
        &src,
        1,
        b"one|two|",
        TcpRunState::IncompleteBoundaries,
    )?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[prun])?;
    let inp = item!(field!(&rep, "input_runs"), 0);
    assert_eq!(
        (field!(inp, "start_known"), field!(inp, "end_observed")),
        (&json!(false), &json!(false))
    );

    let mut case = Case::new();
    let src = capture(&mut case, "gapped")?;
    let cov = json!({"length":8,"observed":6,"missing":2,"conflicting":0,"omitted":0,"omitted_observations":0});
    let gdir = add_tcp_direction(
        &mut case,
        "scope-a",
        1,
        0,
        &cov,
        TcpRunState::Complete,
        EvidenceStatus::Observed,
    )?;
    let f1 = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        gdir,
        0,
        b"one",
        TcpRunOpts::with_bounds(true, false),
    )?;
    let f2 = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        gdir,
        5,
        b"two",
        TcpRunOpts::with_bounds(false, true),
    )?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[f1, f2])?;
    let ins = field!(&rep, "input_runs");
    for (idx, off, start, end) in [(0, 0, true, false), (1, 5, false, true)] {
        let entry = item!(ins, idx);
        assert_eq!(
            (
                field!(entry, "stream_offset"),
                field!(entry, "start_known"),
                field!(entry, "end_observed")
            ),
            (&json!(off), &json!(start), &json!(end))
        );
    }
    assert_gapped_frames_match_runs(&case, &src, &[f1, f2])
}

fn assert_gapped_frames_match_runs(case: &Case, src: &str, runs: &[u64]) -> TestResult {
    let frames: Vec<_> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "custom_protocol_frame")
        .collect();
    assert_ne!(frames.len(), 0);
    for fr in frames {
        let in_node = field!(&fr.details, "input_node").as_u64().ok_or("in")?;
        assert!(runs.contains(&in_node));
        let parents: Vec<_> = case
            .edges()
            .iter()
            .filter(|e| e.to == fr.id && e.relation == "candidate_framed_as")
            .map(|e| e.from)
            .collect();
        assert_eq!(parents, vec![in_node]);
        for m in &fr.ranges {
            assert_eq!(m.source, src);
            assert!(m.offset + m.length <= 10_003 || m.offset >= 10_005);
        }
    }
    Ok(())
}

#[test]
fn case_scan_work_charging_and_edge_heavy_exhaustion() -> TestResult {
    let mut scan_case = Case::new();
    let s = capture(&mut scan_case, "unresolved-scan")?;
    add_unresolved_tcp_runs(&mut scan_case, &s)?;
    let mut base_case = scan_case.try_clone()?;
    let scan = run_framing(&mut scan_case)?;
    let base_pol = framing_policy(&base_case)?;
    let base = execute(&mut base_case, &RecoveryPlan::default(), &base_pol)?;
    assert!(
        !scan.complete && scan.resources.work_charged_bytes > base.resources.work_charged_bytes
    );
    assert!(
        scan.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert_eq!(
        scan.omissions
            .iter()
            .filter(|o| matches!(o, RecoveryOmission::FramingDiscoveryInputs { .. }))
            .count(),
        2
    );

    let work_for_padding = |len: usize| -> TestResult<usize> {
        let mut c = Case::new();
        let src = capture(&mut c, "detail-work")?;
        add_tcp_run(&mut c, &src, "scope-a", 1, 0, 0, b"one|two|")?;
        c.add_node(
            "unrelated_evidence",
            None,
            Vec::new(),
            json!({"padding":"x".repeat(len)}),
        )?;
        Ok(run_framing(&mut c)?.resources.work_charged_bytes)
    };
    assert!(work_for_padding(2_048)? > work_for_padding(8)?);

    let (mut c0, r0) = framing_case_with_irrelevant_edges(0)?;
    let o0 = run_framing(&mut c0)?;
    let rep0 = discovery_report_for(&o0, &c0, &[r0])?;
    let (mut c128, r128) = framing_case_with_irrelevant_edges(128)?;
    let o128 = run_framing(&mut c128)?;
    assert_eq!(rep0, discovery_report_for(&o128, &c128, &[r128])?);
    assert!(o128.resources.work_charged_bytes > o0.resources.work_charged_bytes);

    let work_limit = o0.resources.work_charged_bytes / 2;
    let edge_work = IRRELEVANT_EDGE_RELATION.len() + MAX_REASON_BYTES + 3 * size_of::<u64>();
    let (mut bounded, _) = framing_case_with_irrelevant_edges(work_limit / edge_work + 1)?;
    assert!(bounded.edges().len() <= MAX_EDGES);
    let mut bpol = framing_policy(&bounded)?;
    bpol.resources.max_work_bytes = work_limit;
    let bout = execute(&mut bounded, &framing_plan(), &bpol)?;
    assert!(!bout.complete);
    assert!(
        bout.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert!(
        bounded
            .nodes()
            .iter()
            .all(|n| n.kind != "recovery_framing_discovery_report")
    );
    assert!(bout.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::FramingDiscovery,
            resource: RecoveryResource::WorkBytes,
            limit, used: 0, requested, ..
        } if *limit == work_limit && *requested > work_limit
    )));
    Ok(())
}

#[test]
fn report_quota_exhaustion_rolls_back_and_omits_only_report_details() -> TestResult {
    for fill_nodes in [true, false] {
        let mut case = Case::new();
        let src = capture(&mut case, "quota")?;
        let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"one|two|")?;
        let (expected_res, expected_lim) = if fill_nodes {
            fill_case_nodes_to_quota(&mut case)?;
            (RecoveryResource::EvidenceNodes, MAX_NODES)
        } else {
            fill_case_edges_to_quota(&mut case, IRRELEVANT_EDGE_RELATION, IRRELEVANT_EDGE_REASON)?;
            (RecoveryResource::EvidenceEdges, MAX_EDGES)
        };
        let before = case.try_clone()?;
        let mut pol = framing_policy(&case)?;
        disable_root_expansion(&mut pol);
        let out = execute(&mut case, &framing_plan(), &pol)?;
        assert_eq!(
            &case, &before,
            "failed report retention must roll back atomically"
        );
        assert!(matches!(
            discovery_candidate(&out, &[run])?.state(),
            RecoveryCandidateState::Finished {
                result: RecoveryResult::ResourceExhausted { resource, limit, used, requested: 1 }, ..
            } if *resource == expected_res && *limit == expected_lim && *used == expected_lim
        ));
        assert!(out.omissions.iter().any(|o| matches!(
            o,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::FramingDiscovery,
                resource, limit, used, requested: 1, ..
            } if *resource == expected_res && *limit == expected_lim && *used == expected_lim
        )));
        assert_only_report_details_omitted(&out.omissions);
        assert!(case.collection_complete() && !out.complete);
    }

    let run_bytes = b"one|two|";
    let mut case = Case::with_blob_limit(run_bytes.len())?;
    let src = capture(&mut case, "blob-quota")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, run_bytes)?;
    let before_blobs = case.blobs().len();
    let mut pol = framing_policy(&case)?;
    disable_root_expansion(&mut pol);
    let out = execute(&mut case, &framing_plan(), &pol)?;
    assert!(matches!(
        discovery_candidate(&out, &[run])?.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::EvidenceBlobBytes, limit, used, requested
            }, ..
        } if *limit == run_bytes.len() && *used == run_bytes.len() && *requested > run_bytes.len()
    ));
    assert!(
        case.nodes()
            .iter()
            .all(|n| n.kind != "recovery_framing_discovery_report")
    );
    assert_eq!(case.blobs().len(), before_blobs);
    assert_only_report_details_omitted(&out.omissions);
    Ok(())
}

#[test]
fn framing_discovery_excludes_ambiguous_and_preview_limited_runs() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "ambig")?;
    let seq_r = add_tcp_run_state(
        &mut case,
        &src,
        1,
        b"sequence|",
        TcpRunState::SequenceAmbiguous,
    )?;
    let gen_r = add_tcp_run_state(
        &mut case,
        &src,
        2,
        b"generation|",
        TcpRunState::GenerationAmbiguous,
    )?;
    let out = run_framing(&mut case)?;
    assert!(out.candidates.iter().all(|c| {
        !(c.task() == &RecoveryTask::FramingDiscovery
            || matches!(c.task(), RecoveryTask::MaterializeFraming(_)))
            || candidate_origins(c)
                .iter()
                .all(|&o| o != seq_r && o != gen_r)
    }));
    assert_input_omission(
        &out.omissions,
        Some(&src),
        2,
        &[("invalid_context", 1), ("generation_ambiguous", 1)],
    );

    let mut case = Case::new();
    let src = capture(&mut case, "partial")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, &vec![b'x'; 8_192])?;
    let out = run_framing(&mut case)?;
    assert!(!out.complete);
    assert!(out.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::FramingDiscoveryAnalysis {
            source_id, search_exhaustive_within_plan: true,
            report_details_complete: false, detail_incomplete_runs: 1, ..
        } if source_id == &src
    )));
    let rep = discovery_report_for(&out, &case, &[run])?;
    let bs = field!(&rep, "bootstrap");
    assert_eq!(
        (
            field!(bs, "search_exhaustive_within_plan"),
            field!(bs, "report_details_complete")
        ),
        (&json!(true), &json!(false))
    );
    Ok(())
}

#[test]
fn framing_discovery_deterministic_ordering_unresolved_and_conflicting_episodes() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "ordered")?;
    let later = add_tcp_run(&mut case, &src, "scope-a", 30, 0, 0, b"late|run|")?;
    let earlier = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"early|run|")?;
    add_unresolved_tcp_runs(&mut case, &src)?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[earlier, later])?;
    assert_eq!(
        (
            item!(field!(&rep, "input_runs"), 0).get("node_id"),
            item!(field!(&rep, "input_runs"), 1).get("node_id")
        ),
        (Some(&json!(earlier)), Some(&json!(later)))
    );
    assert_input_omission(&out.omissions, Some(&src), 1, &[("missing_context", 1)]);
    assert_input_omission(&out.omissions, None, 1, &[("mixed_source", 1)]);
    assert_eq!(
        out.omissions
            .iter()
            .filter(|o| matches!(o, RecoveryOmission::FramingDiscoveryInputs { .. }))
            .count(),
        2
    );

    let mut case = Case::new();
    let src = capture(&mut case, "ambig-ep")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let dir = observed_parent(&case, run)?;
    let ep2 = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope":{"interface":"scope-b","link_type":1},
            "endpoints":[{"address":"endpoint-a","port":1000},{"address":"endpoint-b","port":2000}],
            "first_packet":20,"generation_ambiguous":false
        }),
    )?;
    add_edge(
        &mut case,
        ep2,
        dir,
        "contains",
        EvidenceStatus::Observed,
        "Conflicting episode",
    )?;
    let out = run_framing(&mut case)?;
    assert_input_omission(&out.omissions, Some(&src), 1, &[("ambiguous_context", 1)]);
    Ok(())
}

#[test]
fn framing_discovery_only_accepts_hypothesis_episode_to_observed_direction() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "unobs")?;
    let mut runs = Vec::new();
    for (pkt, ep_st, dir_st) in [
        (1, EvidenceStatus::Hypothesis, EvidenceStatus::Observed),
        (2, EvidenceStatus::Unresolved, EvidenceStatus::Observed),
        (3, EvidenceStatus::Observed, EvidenceStatus::Hypothesis),
        (4, EvidenceStatus::Observed, EvidenceStatus::Unresolved),
    ] {
        let dir = add_tcp_direction(
            &mut case,
            "scope-a",
            pkt,
            0,
            &tcp_coverage(4),
            TcpRunState::Complete,
            ep_st,
        )?;
        runs.push(add_tcp_run_to_direction(
            &mut case,
            &src,
            pkt,
            dir,
            0,
            b"run|",
            TcpRunOpts::with_edge(dir_st),
        )?);
    }
    let accepted = *runs.first().ok_or("runs")?;
    let out = run_framing(&mut case)?;
    let origins: Vec<u64> = out
        .candidates
        .iter()
        .filter(|c| {
            c.task() == &RecoveryTask::FramingDiscovery
                || matches!(c.task(), RecoveryTask::MaterializeFraming(_))
        })
        .flat_map(candidate_origins)
        .collect();
    assert!(origins.contains(&accepted) && origins.iter().all(|&o| o == accepted));
    assert_input_omission(&out.omissions, Some(&src), 3, &[("invalid_context", 3)]);
    Ok(())
}

#[test]
fn compact_and_minimal_framing_receipts_preserve_cohort_and_omission_counts() -> TestResult {
    let ctx = MessageContext {
        source: "source-identity".to_owned(),
        scope: "scope-a".to_owned(),
        session: 1,
        direction: Direction::FirstToSecond,
    };
    let bs = bootstrap_framing_with_limits(
        &[ByteRunSample {
            sample: 1,
            context: Some(ctx),
            bytes: b"one|two|",
        }],
        ProtocolLimits::default(),
    )?;
    let full = json!({
        "version": 1, "case_scope": "current_case", "source_id": "source-identity",
        "cohort": {"scope": "scope-a", "endpoint_pair": "endpoint-pair-a", "direction": "first_to_second"},
        "protocol_limits": ProtocolLimits::default(),
        "input_runs": [{"node_id":1,"details":"x".repeat(8_192)}],
        "bootstrap": &bs, "work_bound_bytes": 33,
    });
    let full_len = serde_json::to_vec(&full)?.len();
    let (compact_bytes, trunc) =
        super::framing_discovery::bounded_report_bytes(&full, Some(&bs), full_len - 1)?;
    let compact: Value = serde_json::from_slice(&compact_bytes)?;
    assert!(trunc && compact.get("cohort") == full.get("cohort"));
    assert_eq!(field!(&compact, "input_run_details_omitted"), 1);
    let summary = field!(&compact, "bootstrap_summary");
    let run_count = bs.discovery.len() + bs.holdout.len();
    let sample_count = bs.discovery_samples.len() + bs.holdout_samples.len();
    for (key, expected) in [
        ("hypotheses_omitted", json!(bs.hypotheses.len())),
        ("boundary_details_omitted", json!(run_count)),
        ("sample_ids_omitted", json!(sample_count)),
        ("limitations_omitted", json!(bs.limitations.len())),
        ("prefix_offset_limit", json!(bs.prefix_offset_limit)),
    ] {
        assert_eq!(summary.get(key), Some(&expected), "compact.{key}");
    }

    let max_min = compact_bytes.len() - 1;
    let (min_bytes, trunc) =
        super::framing_discovery::bounded_report_bytes(&full, Some(&bs), max_min)?;
    let minimal: Value = serde_json::from_slice(&min_bytes)?;
    assert!(trunc && min_bytes.len() <= max_min && minimal.get("cohort") == full.get("cohort"));
    for (key, expected) in [
        ("protocol_limits_omitted", json!(true)),
        ("bootstrap_details_omitted", json!(true)),
        ("bootstrap_prefix_offset_limit_omitted", json!(true)),
        ("input_run_details_omitted", json!(1)),
        ("work_bound_bytes", json!(33)),
        ("bootstrap_hypotheses_omitted", json!(bs.hypotheses.len())),
        ("bootstrap_run_details_omitted", json!(run_count)),
        ("bootstrap_sample_ids_omitted", json!(sample_count)),
        ("bootstrap_limitations_omitted", json!(bs.limitations.len())),
    ] {
        assert_eq!(minimal.get(key), Some(&expected), "minimal.{key}");
    }
    Ok(())
}

#[test]
fn default_recovery_uses_typed_framing_survivors_when_report_details_are_compact() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "compact-automatic-framing", 50_000_000)?;
    let mut input_runs = Vec::new();
    for packet in 1..=u32::try_from(ProtocolLimits::default().max_samples)? {
        input_runs.push(add_tcp_run(
            &mut case,
            &source,
            "scope-a",
            packet,
            0,
            0,
            b"one|two|",
        )?);
    }
    super::recover_case(&mut case)?;

    let report_node = case
        .nodes()
        .iter()
        .find(|n| n.kind == "recovery_framing_discovery_report")
        .ok_or("report")?;
    let report = decode_json_node(&case, report_node.id)?;
    assert_eq!(field!(&report, "report_truncated"), true);
    assert_eq!(
        field!(&report, "input_run_details_omitted"),
        input_runs.len()
    );
    assert!(report.get("bootstrap").is_none());

    let expected_rule = json!({"kind":"delimiter","byte":b'|'});
    let expected_basis = json!({"kind":"discovered","report_node":report_node.id});
    let receipt = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "custom_protocol_framing_receipt"
                && n.details.get("framing_rule") == Some(&expected_rule)
                && n.details.get("selection_basis") == Some(&expected_basis)
        })
        .ok_or("receipt")?;
    let input_node = field!(&receipt.details, "input_node")
        .as_u64()
        .ok_or("input_node")?;
    assert!(input_runs.contains(&input_node));
    assert!(case.edges().iter().any(|e| {
        e.from == report_node.id && e.to == receipt.id && e.relation == "framing_rule_selected_from"
    }));
    assert!(case.nodes().iter().any(|n| {
        n.kind == "custom_protocol_frame"
            && n.details.get("input_node") == Some(&json!(input_node))
            && case
                .edges()
                .iter()
                .any(|e| e.from == receipt.id && e.to == n.id && e.relation == "materialized")
    }));
    Ok(())
}

#[path = "recovery_framing_cohort_transitions.rs"]
mod cohort_transitions;
