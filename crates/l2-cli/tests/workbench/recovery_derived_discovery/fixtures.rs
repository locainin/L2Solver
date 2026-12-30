use super::*;

pub(super) const DERIVED_TEST_WORK_BYTES: usize = 128 * 1024 * 1024;
pub(super) const DERIVED_TEST_MAX_DEPTH: usize = 4;

pub(super) struct TcpContext {
    pub(super) source_id: String,
    pub(super) episode: u64,
    pub(super) direction: u64,
    pub(super) run: u64,
    pub(super) start_known: bool,
    pub(super) end_observed: bool,
    pub(super) plaintext: Vec<u8>,
    pub(super) records: Vec<Vec<u8>>,
}

pub(super) fn delimited_records([first, second]: [u8; 2]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let records = vec![
        vec![0x42, 0, 2, first, 0xff],
        vec![0x42, 1, 2, second, 0xff],
    ];
    (records.iter().flatten().copied().collect(), records)
}

pub(super) fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes).into_bytes()
}

pub(super) fn base64_decode_recipe() -> Recipe {
    super::super::super::test_support::base64_decode_recipe()
}

pub(super) fn merged_context_policy() -> super::super::RecoveryExecutionPolicy {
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

pub(super) fn add_tcp_context(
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

pub(super) fn add_http_coverage(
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

pub(super) fn source_input(node: &Node) -> Option<u64> {
    node.details
        .get("source_input_node")
        .and_then(Value::as_u64)
}

pub(super) fn candidate_origins(candidate: &RecoveryCandidate) -> BTreeSet<u64> {
    candidate
        .inputs()
        .iter()
        .flat_map(|i| i.origin_node_ids().iter().copied())
        .collect()
}

pub(super) fn has_ancestor(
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

pub(super) fn merged_base64_transform(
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
                .is_none_or(|i| i.blob_id() != super::super::blob_id(encoded))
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
                    .expect("read fixture relationships")
                    .iter()
                    .any(|e| e.from == n.id && e.to == *receipt && e.relation == "derived_from")
        });
        if &candidate_origins(c) == expected_origins && produced {
            return Ok((idx, *receipt));
        }
    }
    Err("automatic base64 transform did not merge all source contexts".into())
}

pub(super) fn contextual_outputs<'a>(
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

pub(super) fn frames_for_one_view(case: &Case, view_id: u64) -> Vec<&Node> {
    case.nodes()
        .iter()
        .filter(|n| {
            n.kind == "custom_protocol_frame"
                && n.details.get("input_node").and_then(Value::as_u64) == Some(view_id)
                && case
                    .edges()
                    .expect("read fixture relationships")
                    .iter()
                    .any(|e| {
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
