use super::{RecoveryPlan, execute, policy, source};
use crate::workbench::recovery_executor::{
    RecoveryExecutionOutcome, RecoveryOmission,
    test_support::{
        TestResult, add_edge, capture_with_size, decode_json_node, node_blob_bytes, tcp_coverage,
    },
};
use l2_workbench::{
    derivation::{Base64Alphabet, Base64Padding, Operation, Recipe},
    evidence::{ByteMapping, Case, EvidenceStatus, MAX_EDGES, Node, SourceRange},
    protocol::FramingKind,
    recovery::{
        RecoveryCandidate, RecoveryCandidateState, RecoveryResource, RecoveryResult, RecoveryTask,
    },
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

const DERIVED_TEST_WORK_BYTES: usize = 128 * 1024 * 1024;
const DERIVED_TEST_MAX_DEPTH: usize = 4;

struct TcpContext {
    source_id: String,
    episode: u64,
    direction: u64,
    run: u64,
    start_known: bool,
    end_observed: bool,
    plaintext: Vec<u8>,
    records: Vec<Vec<u8>>,
}

fn delimited_records([first, second]: [u8; 2]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let records = vec![
        vec![0x42, 0, 2, first, 0xff],
        vec![0x42, 1, 2, second, 0xff],
    ];
    (records.iter().flatten().copied().collect(), records)
}

fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes).into_bytes()
}

fn base64_decode_recipe() -> Recipe {
    Recipe {
        steps: vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    }
}

fn merged_context_policy() -> super::RecoveryExecutionPolicy {
    let mut p = policy();
    p.resources.max_candidates = 1024;
    p.resources.max_frontier = 1024;
    p.resources.max_inputs_per_candidate = 64;
    p.resources.max_origins_per_candidate = 64;
    p.resources.max_depth = DERIVED_TEST_MAX_DEPTH;
    p.expansion_limits.depth = DERIVED_TEST_MAX_DEPTH;
    p.resources.max_work_bytes = DERIVED_TEST_WORK_BYTES;
    p.transform_exploration.proposal_budget.max_candidates = 1;
    p
}

fn add_tcp_context(
    case: &mut Case,
    source_id: &str,
    packet: u64,
    bytes: &[u8],
    plaintext: &[u8],
    records: &[Vec<u8>],
) -> TestResult<TcpContext> {
    let (start_known, end_observed) = (packet == 1, packet == 1);
    let e0 = json!({"address":"10.0.0.1","port":9000});
    let e1 = json!({"address":"10.0.0.2","port":9001});
    let episode = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope":{"interface":"phase-three","link_type":1},
            "endpoints":[e0, e1],"first_packet":packet,"generation_ambiguous":false
        }),
    )?;
    let direction = case.add_node(
        "tcp_direction",
        None,
        Vec::new(),
        json!({
            "source":e0,"destination":e1,"start_sequence":0,
            "start_known":start_known,"end_observed":end_observed,
            "sequence_ambiguous":false,"outside_segments":0,"coverage":tcp_coverage(bytes.len())
        }),
    )?;
    add_edge(
        case,
        episode,
        direction,
        "contains",
        EvidenceStatus::Observed,
        "TCP direction belongs to session",
    )?;
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        bytes,
        &[ByteMapping {
            offset: 0,
            range: SourceRange { source: source_id.to_owned(), packet: Some(packet), offset: packet * 1000, length: u64::try_from(bytes.len())? },
        }],
        json!({"offset":0,"length":bytes.len(),"start_known":start_known,"end_observed":end_observed,"generation_ambiguous":false}),
    )?;
    add_edge(
        case,
        direction,
        run,
        "contains",
        EvidenceStatus::Observed,
        "TCP run belongs to direction",
    )?;
    Ok(TcpContext {
        source_id: source_id.to_owned(),
        episode,
        direction,
        run,
        start_known,
        end_observed,
        plaintext: plaintext.to_vec(),
        records: records.to_vec(),
    })
}

fn add_http_coverage(
    case: &mut Case,
    run: u64,
    observed_len: usize,
    covered_len: usize,
) -> TestResult {
    let uncovered = observed_len
        .checked_sub(covered_len)
        .ok_or("coverage exceeds stream")?;
    let unparsed = if uncovered > 0 {
        json!([{"offset":covered_len,"length":uncovered}])
    } else {
        json!([])
    };
    let checks = case.add_node("application_checks", None, Vec::new(), json!({
        "http":{"status":if uncovered == 0 { "complete" } else { "incomplete" },"messages":1,"unparsed":unparsed,"budget_omissions":[]},
        "start_known":true,"end_observed":uncovered == 0
    }))?;
    let cand = case.add_node("http_message_candidate", None, Vec::new(), json!({
        "range":{"offset":0,"length":covered_len},"status":"complete","framing":{"kind":"content_length","expected":covered_len}
    }))?;
    add_edge(
        case,
        run,
        checks,
        "tested_by",
        EvidenceStatus::Observed,
        "Native HTTP coverage",
    )?;
    add_edge(
        case,
        run,
        cand,
        "parsed_as",
        EvidenceStatus::Hypothesis,
        "Complete native HTTP message",
    )?;
    Ok(())
}

fn source_input(node: &Node) -> Option<u64> {
    node.details
        .get("source_input_node")
        .and_then(Value::as_u64)
}

fn candidate_origins(candidate: &RecoveryCandidate) -> BTreeSet<u64> {
    candidate
        .inputs()
        .iter()
        .flat_map(|i| i.origin_node_ids().iter().copied())
        .collect()
}

fn has_ancestor(
    candidates: &[RecoveryCandidate],
    candidate: &RecoveryCandidate,
    expected: usize,
) -> bool {
    let mut pending = candidate.parent_ids().to_vec();
    let mut visited = BTreeSet::new();
    while let Some(parent) = pending.pop() {
        if parent.index() == expected {
            return true;
        }
        if visited.insert(parent.index())
            && let Some(c) = candidates.get(parent.index())
        {
            pending.extend(c.parent_ids().iter().copied());
        }
    }
    false
}

fn merged_base64_transform(
    case: &Case,
    candidates: &[RecoveryCandidate],
    encoded: &[u8],
    plaintext: &[u8],
    expected_origins: &BTreeSet<u64>,
) -> TestResult<(usize, u64)> {
    for (idx, c) in candidates.iter().enumerate() {
        let RecoveryTask::Transform(recipe) = c.task() else {
            continue;
        };
        if !recipe
            .steps
            .iter()
            .any(|op| matches!(op, Operation::Base64Decode { .. }))
            || c.inputs()
                .first()
                .is_none_or(|i| i.blob_id() != super::blob_id(encoded))
        {
            continue;
        }
        let RecoveryCandidateState::Finished {
            result:
                RecoveryResult::Derived {
                    evidence_node_id: receipt,
                },
            ..
        } = c.state()
        else {
            continue;
        };
        let produced = case.nodes().iter().any(|n| {
            n.kind == "decoding_output"
                && node_blob_bytes(case, n) == Some(plaintext)
                && case
                    .edges()
                    .iter()
                    .any(|e| e.from == n.id && e.to == *receipt && e.relation == "derived_from")
        });
        if &candidate_origins(c) == expected_origins && produced {
            return Ok((idx, *receipt));
        }
    }
    Err("automatic base64 transform did not merge all source contexts".into())
}

fn contextual_outputs<'a>(
    case: &'a Case,
    receipt: u64,
    plaintext: &[u8],
    expected: &BTreeSet<u64>,
) -> TestResult<Vec<&'a Node>> {
    let views: Vec<_> = case
        .nodes()
        .iter()
        .filter(|n| {
            n.kind == "decoding_output"
                && n.details
                    .get("shared_transform_receipt")
                    .and_then(Value::as_u64)
                    == Some(receipt)
                && node_blob_bytes(case, n) == Some(plaintext)
                && source_input(n).is_some_and(|i| expected.contains(&i))
        })
        .collect();
    if views.len() != expected.len() {
        return Err(format!(
            "expected {} contextual views, found {}",
            expected.len(),
            views.len()
        )
        .into());
    }
    Ok(views)
}

fn frames_for_one_view(case: &Case, view_id: u64) -> Vec<&Node> {
    case.nodes()
        .iter()
        .filter(|n| {
            n.kind == "custom_protocol_frame"
                && n.details.get("input_node").and_then(Value::as_u64) == Some(view_id)
                && case.edges().iter().any(|e| {
                    e.to == n.id
                        && e.relation == "materialized"
                        && case.node(e.from).is_some_and(|r| {
                            r.details.get("framing_rule").is_some_and(|rule| {
                                rule.get("kind").and_then(Value::as_str) == Some("delimiter")
                                    && rule.get("byte").and_then(Value::as_u64) == Some(0xff)
                            })
                        })
                })
        })
        .collect()
}

fn assert_derived_framing_reports(
    case: &Case,
    contexts: &[TcpContext],
    views: &[&Node],
) -> TestResult {
    // Transport completeness survives decode with one shared ancestry ID
    let all_reports: Vec<Value> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_framing_discovery_report")
        .filter_map(|n| node_blob_bytes(case, n))
        .filter_map(|b| serde_json::from_slice(b).ok())
        .collect();
    let mut ancestry_ids = BTreeSet::new();
    for (ctx, view) in contexts.iter().zip(views) {
        assert_eq!(node_blob_bytes(case, view), Some(ctx.plaintext.as_slice()));
        let reports: Vec<_> = all_reports
            .iter()
            .filter(|r| {
                r.pointer("/input_runs")
                    .and_then(Value::as_array)
                    .is_some_and(|runs| {
                        runs.iter()
                            .any(|x| x.get("node_id").and_then(Value::as_u64) == Some(view.id))
                    })
            })
            .collect();
        let [report] = reports.as_slice() else {
            return Err(format!(
                "expected 1 derived framing report for TCP run {}, found {}",
                ctx.run,
                reports.len()
            )
            .into());
        };
        let input = report
            .pointer("/input_runs")
            .and_then(Value::as_array)
            .and_then(|rs| {
                rs.iter()
                    .find(|r| r.get("node_id").and_then(Value::as_u64) == Some(view.id))
            })
            .ok_or("missing input in derived framing report")?;
        assert_eq!(
            report
                .pointer("/input_generation/kind")
                .and_then(Value::as_str),
            Some("transformed_stream")
        );
        assert_eq!(
            input.get("end_observed").and_then(Value::as_bool),
            Some(ctx.end_observed)
        );
        assert_eq!(
            input.get("start_known").and_then(Value::as_bool),
            Some(ctx.start_known)
        );
        ancestry_ids.insert(
            report
                .pointer("/input_generation/ancestry_id")
                .and_then(Value::as_str)
                .ok_or("ancestry_id")?
                .to_owned(),
        );
    }
    assert_eq!(ancestry_ids.len(), 1);
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|n| n.kind == "tcp_byte_run")
            .count(),
        contexts.len()
    );
    Ok(())
}

fn assert_derived_framing_and_frames<'a>(
    case: &'a Case,
    outcome: &RecoveryExecutionOutcome,
    contexts: &[TcpContext],
    views: &[&'a Node],
) -> TestResult<Vec<&'a Node>> {
    assert_derived_framing_reports(case, contexts, views)?;

    // Exact frames materialized per view & not reported as missing_source
    let expected_by_run: HashMap<u64, &[Vec<u8>]> = contexts
        .iter()
        .map(|c| (c.run, c.records.as_slice()))
        .collect();
    let mut derived_frames = Vec::new();
    for view in views {
        let mut frames = frames_for_one_view(case, view.id);
        frames.sort_by_key(|f| {
            f.details
                .get("frame_index")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX)
        });
        let bytes: Vec<_> = frames
            .iter()
            .map(|f| node_blob_bytes(case, f).ok_or("frame blob"))
            .collect::<Result<_, _>>()?;
        let exp: Vec<_> = expected_by_run
            .get(&source_input(view).ok_or("src")?)
            .ok_or("exp")?
            .iter()
            .map(Vec::as_slice)
            .collect();
        assert_eq!(bytes, exp);
        derived_frames.extend(frames);
    }
    assert_eq!(
        derived_frames.len(),
        contexts.iter().map(|c| c.records.len()).sum::<usize>()
    );
    assert!(derived_frames.iter().all(|f| f.ranges.is_empty()));
    let derived_ids: BTreeSet<u64> = derived_frames.iter().map(|f| f.id).collect();
    for omission in &outcome.omissions {
        if let RecoveryOmission::RecordDiscoveryInputs { examples, .. } = omission {
            assert!(examples.iter().all(|e| {
                e.get("reason").and_then(Value::as_str) != Some("missing_source")
                    || e.get("frame_node_id")
                        .and_then(Value::as_u64)
                        .is_none_or(|id| !derived_ids.contains(&id))
            }));
        }
    }
    Ok(derived_frames)
}

fn assert_derived_frames_and_records<'a>(
    case: &'a Case,
    outcome: &RecoveryExecutionOutcome,
    contexts: &[TcpContext],
    views: &[&'a Node],
    sources: &[(&str, &[TcpContext])],
    transform_indexes: &[usize],
) -> TestResult {
    let derived_frames = assert_derived_framing_and_frames(case, outcome, contexts, views)?;
    let derived_ids: BTreeSet<u64> = derived_frames.iter().map(|f| f.id).collect();

    // Source-scoped record discovery candidates & reports
    let record_cands: Vec<_> = outcome
        .candidates
        .iter()
        .filter(|c| {
            c.task() == &RecoveryTask::RecordDiscovery
                && !derived_ids.is_disjoint(&candidate_origins(c))
        })
        .collect();
    assert_eq!(record_cands.len(), sources.len());
    for (source_id, sessions) in sources {
        let expected_frames: BTreeSet<u64> = derived_frames
            .iter()
            .filter(|f| {
                f.details
                    .get("input_node")
                    .and_then(Value::as_u64)
                    .and_then(|id| case.node(id))
                    .and_then(source_input)
                    .is_some_and(|src| sessions.iter().any(|s| s.run == src))
            })
            .map(|f| f.id)
            .collect();
        let selected: Vec<_> = record_cands
            .iter()
            .copied()
            .filter(|c| expected_frames.is_subset(&candidate_origins(c)))
            .collect();
        assert_eq!(selected.len(), 1);
        let cand = *selected.first().ok_or("record candidate")?;
        assert!(transform_indexes.iter().any(|i| {
            outcome
                .candidates
                .get(*i)
                .is_some_and(|t| cand.depth() > t.depth())
        }));
        assert!(cand.depth() <= DERIVED_TEST_MAX_DEPTH);
        assert!(
            transform_indexes
                .iter()
                .any(|i| has_ancestor(&outcome.candidates, cand, *i))
        );
        let RecoveryCandidateState::Finished {
            result: RecoveryResult::Hypothesis { node_id: rid },
            ..
        } = cand.state()
        else {
            return Err("missing record report".into());
        };
        assert_eq!(
            case.node(*rid).map(|n| n.kind.as_str()),
            Some("recovery_record_discovery_report")
        );
        let rep = decode_json_node(case, *rid)?;
        assert_eq!(
            rep.pointer("/cohort/source_id").and_then(Value::as_str),
            Some(*source_id)
        );
        assert_eq!(
            rep.pointer("/cohort/scope"),
            Some(&json!({"interface":"phase-three","link_type":1}))
        );
        assert_eq!(rep.pointer("/application/session_count"), Some(&json!(2)));
        let retained: BTreeSet<u64> = [
            rep.pointer("/partition/training_session_nodes"),
            rep.pointer("/partition/held_out_session_nodes"),
        ]
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
        assert_eq!(retained, sessions.iter().map(|s| s.episode).collect());
    }
    Ok(())
}

#[test]
fn rejected_automatic_compression_proposals_do_not_omit_record_inputs() -> TestResult {
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    for (input, op) in [
        (
            [0x1f_u8, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3].as_slice(),
            Operation::GzipDecompress {},
        ),
        ([0x78, 0x9c].as_slice(), Operation::ZlibDecompress {}),
    ] {
        for tcp in [false, true] {
            let mut case = Case::new();
            let node = if tcp {
                let cap = capture_with_size(&mut case, "rejected-compression", 100_000)?;
                add_tcp_context(&mut case, &cap, 1, input, &[], &[])?.run
            } else {
                source(&mut case, "http_body", input)?
            };
            let out = execute(&mut case, &plan, &policy())?;
            assert!(out.candidates.iter().any(|c| {
                matches!(c.task(), RecoveryTask::Transform(r) if r.steps.as_slice() == std::slice::from_ref(&op))
                    && c.inputs().iter().any(|i| i.origin_node_ids().contains(&node))
                    && matches!(c.state(), RecoveryCandidateState::Finished { result: RecoveryResult::Rejected { .. }, .. })
            }));
            assert_eq!(out.omissions.len(), 0);
            assert!(out.complete);
        }
    }
    Ok(())
}

fn assert_tcp_context_ancestry(case: &Case, ctxs: &[TcpContext]) {
    for c in ctxs {
        assert_eq!(
            case.node(c.run)
                .and_then(|n| n.ranges.first())
                .map(|r| r.source.as_str()),
            Some(c.source_id.as_str())
        );
        assert!(
            case.edges()
                .iter()
                .any(|e| e.from == c.episode && e.to == c.direction && e.relation == "contains")
        );
        assert!(
            case.edges()
                .iter()
                .any(|e| e.from == c.direction && e.to == c.run && e.relation == "contains")
        );
    }
}

#[test]
fn automatic_discovery_keeps_merged_transform_contexts_and_schedules_derived_records() -> TestResult
{
    let ((p1, r1), (p2, r2)) = (
        delimited_records([0xa5, 0xb6]),
        delimited_records([0xc7, 0xd8]),
    );
    let (e1, e2) = (base64_encode(&p1), base64_encode(&p2));
    let mut case = Case::new();
    let imported = source(&mut case, "imported_source", &e1)?;
    let s1 = capture_with_size(&mut case, "first-capture", 100_000)?;
    let s2 = capture_with_size(&mut case, "second-capture", 100_000)?;
    let ctxs = [
        add_tcp_context(&mut case, &s1, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &s1, 2, &e2, &p2, &r2)?,
        add_tcp_context(&mut case, &s2, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &s2, 2, &e2, &p2, &r2)?,
    ];
    assert_tcp_context_ancestry(&case, &ctxs);
    let pol = merged_context_policy();
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let out = execute(&mut case, &plan, &pol)?;
    assert!(
        out.candidate_count <= pol.resources.max_candidates
            && out.resources.work_charged_bytes <= pol.resources.max_work_bytes
    );

    let o1: BTreeSet<u64> = std::iter::once(imported)
        .chain(ctxs.iter().filter(|c| c.end_observed).map(|c| c.run))
        .collect();
    let o2: BTreeSet<u64> = ctxs
        .iter()
        .filter(|c| !c.end_observed)
        .map(|c| c.run)
        .collect();
    let (ti1, rc1) = merged_base64_transform(&case, &out.candidates, &e1, &p1, &o1)?;
    let (ti2, rc2) = merged_base64_transform(&case, &out.candidates, &e2, &p2, &o2)?;
    let v1 = contextual_outputs(&case, rc1, &p1, &o1)?;
    let v2 = contextual_outputs(&case, rc2, &p2, &o2)?;
    let all: Vec<_> = v1.iter().chain(&v2).copied().collect();
    assert_eq!(all.len(), 5);
    assert!(all.iter().all(|v| v.ranges.is_empty()));
    assert!(
        all.iter()
            .filter(|v| source_input(v) == Some(imported))
            .all(|v| frames_for_one_view(&case, v.id).is_empty())
    );
    let tcp: Vec<_> = ctxs
        .iter()
        .map(|c| {
            all.iter()
                .copied()
                .find(|v| source_input(v) == Some(c.run))
                .ok_or("view")
        })
        .collect::<Result<_, _>>()?;
    let (s1_ctxs, s2_ctxs) = ctxs.split_at_checked(2).ok_or("split contexts")?;
    assert_derived_frames_and_records(
        &case,
        &out,
        &ctxs,
        &tcp,
        &[(&s1, s1_ctxs), (&s2, s2_ctxs)],
        &[ti1, ti2],
    )
}

#[test]
fn explicit_recipe_outputs_reenter_derived_framing_and_record_discovery() -> TestResult {
    let ((p1, r1), (p2, r2)) = (
        delimited_records([0xa5, 0xb6]),
        delimited_records([0xc7, 0xd8]),
    );
    let (e1, e2) = (base64_encode(&p1), base64_encode(&p2));
    let mut case = Case::new();
    let imported = source(&mut case, "imported_source", &e1)?;
    let src = capture_with_size(&mut case, "explicit-derived", 100_000)?;
    let ctxs = [
        add_tcp_context(&mut case, &src, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &src, 2, &e2, &p2, &r2)?,
    ];
    let plan = RecoveryPlan {
        recipes: vec![base64_decode_recipe()],
        discover_transforms: false,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let pol = merged_context_policy();
    let out = execute(&mut case, &plan, &pol)?;
    assert!(
        out.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::TransformDiscovery)
    );

    let mut tis = Vec::new();
    let mut views = Vec::new();
    for (idx, (c, enc)) in ctxs.iter().zip([&e1, &e2]).enumerate() {
        let exp_orig = if idx == 0 {
            BTreeSet::from([imported, c.run])
        } else {
            BTreeSet::from([c.run])
        };
        let (ti, rc) =
            merged_base64_transform(&case, &out.candidates, enc, &c.plaintext, &exp_orig)?;
        tis.push(ti);
        let v = *contextual_outputs(&case, rc, &c.plaintext, &BTreeSet::from([c.run]))?
            .first()
            .ok_or("view")?;
        assert_eq!(v.ranges.len(), 0);
        views.push(v);
    }
    assert!(
        case.nodes()
            .iter()
            .all(|n| n.kind != "decoding_output" || source_input(n) != Some(imported))
    );
    assert_derived_frames_and_records(&case, &out, &ctxs, &views, &[(&src, &ctxs)], &tis)
}

#[test]
fn disabled_framing_discovery_keeps_explicit_framing() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "disabled-framing", 100_000)?;
    let ctx = add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    let explicit = FramingKind::Delimiter { byte: 0xff };
    let plan = RecoveryPlan {
        recipes: vec![base64_decode_recipe()],
        framings: vec![explicit.clone()],
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let out = execute(&mut case, &plan, &policy())?;
    let origins = BTreeSet::from([ctx.run]);
    let (_, rc) = merged_base64_transform(&case, &out.candidates, &enc, &pt, &origins)?;
    assert_eq!(contextual_outputs(&case, rc, &pt, &origins)?.len(), 1);
    assert!(
        out.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert!(out.candidates.iter().any(|c| {
        c.task() == &RecoveryTask::MaterializeFraming(explicit.clone())
            && c.inputs()
                .iter()
                .any(|i| i.origin_node_ids().contains(&ctx.run))
    }));
    assert!(out.omissions.iter().all(|o| !matches!(
        o,
        RecoveryOmission::FramingDiscoveryInputs { .. }
            | RecoveryOmission::FramingDiscoveryAnalysis { .. }
            | RecoveryOmission::FramingDiscoveryReportDetails { .. }
            | RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::FramingDiscovery,
                ..
            }
    )));
    Ok(())
}

#[test]
fn native_http_coverage_eligibility_for_derived_framing() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    // Fully covered native HTTP run does NOT reopen derived framing; 1-byte uncovered tail DOES
    let full_plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    for fully_covered in [true, false] {
        let mut case = Case::new();
        let s = capture_with_size(
            &mut case,
            if fully_covered {
                "full-http"
            } else {
                "tail-http"
            },
            100_000,
        )?;
        let c = add_tcp_context(&mut case, &s, 1, &enc, &pt, &recs)?;
        add_http_coverage(
            &mut case,
            c.run,
            enc.len(),
            if fully_covered {
                enc.len()
            } else {
                enc.len() - 1
            },
        )?;
        let out = execute(&mut case, &full_plan, &policy())?;
        let orig = BTreeSet::from([c.run]);
        let (_, rc) = merged_base64_transform(&case, &out.candidates, &enc, &pt, &orig)?;
        if fully_covered {
            let decoded =
                case.nodes()
                    .iter()
                    .find(|n| {
                        n.kind == "decoding_output"
                            && node_blob_bytes(&case, n) == Some(pt.as_slice())
                            && case.edges().iter().any(|e| {
                                e.from == n.id && e.to == rc && e.relation == "derived_from"
                            })
                    })
                    .ok_or("decoded")?;
            assert!(out.candidates.iter().all(|cand| {
                cand.task() != &RecoveryTask::FramingDiscovery
                    || cand
                        .inputs()
                        .iter()
                        .all(|i| !i.origin_node_ids().contains(&decoded.id))
            }));
            assert!(out.omissions.iter().all(|o| !matches!(o, RecoveryOmission::FramingDiscoveryInputs { source_id: Some(os), .. } if os == &s)));
        } else {
            let view = *contextual_outputs(&case, rc, &pt, &orig)?
                .first()
                .ok_or("view")?;
            assert!(out.candidates.iter().any(|cand| {
                cand.task() == &RecoveryTask::FramingDiscovery
                    && cand
                        .inputs()
                        .iter()
                        .any(|i| i.origin_node_ids().contains(&view.id))
            }));
        }
    }
    Ok(())
}

#[test]
fn explicit_recipe_without_discovery_skips_contextual_output() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "no-disc", 100_000)?;
    add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    let out = execute(
        &mut case,
        &RecoveryPlan {
            recipes: vec![base64_decode_recipe()],
            ..RecoveryPlan::default()
        },
        &policy(),
    )?;
    assert!(
        out.candidates
            .iter()
            .any(|c| matches!(c.task(), RecoveryTask::Transform(_))
                && matches!(
                    c.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                ))
    );
    assert!(case.nodes().iter().all(|n| n.kind != "decoding_output"
        || n.details.get("shared_transform_receipt").is_none()
        || n.details.get("source_input_node").is_none()));
    Ok(())
}

#[test]
fn context_edge_quota_exhaustion_keeps_transform_and_records_omission() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "ctx-quota", 100_000)?;
    let ctx = add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    super::fill_edges_to_quota(&mut case, ctx.run, MAX_EDGES - 9)?;
    let recipe = base64_decode_recipe();
    let plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        discover_framing: true,
        ..RecoveryPlan::default()
    };
    let pol = policy();
    let mut executor = super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    let fplan = super::super::framing_discovery::collect_plan(
        executor.case,
        l2_workbench::protocol::ProtocolLimits::default(),
    )?;
    executor.seed_derived_tcp_contexts(&fplan)?;
    let cid = super::queued(executor.coordinator.enqueue(
        executor.case,
        ctx.run,
        RecoveryTask::Transform(recipe.clone()),
    )?)?;
    assert_eq!(executor.coordinator.pop_next()?, Some(cid));
    executor.run_transform(cid, ctx.run, &recipe)?;

    let RecoveryCandidateState::Finished {
        stage: super::RecoveryStage::Transform,
        result: RecoveryResult::Derived {
            evidence_node_id: rc,
        },
    } = executor.coordinator.candidate(cid).ok_or("cand")?.state()
    else {
        return Err("explicit transform did not finish".into());
    };
    assert!(executor.case.nodes().iter().any(|n| {
        n.kind == "decoding_output"
            && node_blob_bytes(executor.case, n) == Some(pt.as_slice())
            && executor
                .case
                .edges()
                .iter()
                .any(|e| e.from == n.id && e.to == *rc && e.relation == "derived_from")
    }));
    assert!(executor.case.nodes().iter().all(|n| {
        n.kind != "decoding_output"
            || n.details
                .get("shared_transform_receipt")
                .and_then(Value::as_u64)
                != Some(*rc)
            || source_input(n) != Some(ctx.run)
    }));
    let edges_after = executor.case.edges().len();
    assert!(executor.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted { task: RecoveryTask::Transform(r), input_node_ids, resource: RecoveryResource::EvidenceEdges, limit, used, requested }
            if r == &recipe && input_node_ids.as_slice() == std::slice::from_ref(&ctx.run) && *limit == MAX_EDGES && *used == edges_after && used + requested > *limit
    )));
    Ok(())
}
