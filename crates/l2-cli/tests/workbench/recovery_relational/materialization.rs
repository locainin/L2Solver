use super::super::{
    RecoveryExecutionError, RecoveryPlan, finish_executor, normal_policy,
    record_discovery_tests::build_session_relative_fixture, test_support::build_executor,
};
use super::application::{
    DecodedFrameContext, decoded_payload_frames, should_retain_rule,
    validate_accepted_record_schema,
};
use super::record_gate::{
    AcceptedRecordSchema, GateResult, GateStatus, SchemaCandidateOptions, SchemaPlanCache,
};
use super::search::CandidateGate;
use super::{DecodedFrameOutput, StoredSample};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    evidence::{Case, Edge, EvidenceStatus},
    job::{Job, JobError},
    protocol::{
        ByteRange, Direction, HoldoutBasis, MessageContext, RecordSchemaProposalLimits,
        RelationalAppliedOutput, RelationalByteRangeLocator, RelationalCoordinateBasis,
        RelationalCounterReset, RelationalFit, RelationalFitStatus, RelationalOperationTemplate,
        RelationalOutputMapping, RelationalParserScope, RelationalRecordSample,
        RelationalSessionCheck, RelationalSessionId, RelationalSha256CounterXor,
        RelationalTransformCandidate, RelationalTransformEvaluationContext,
        RelationalTransformLimits, RelationalTransformReport, RelationalTransformRule,
        RelationalTransformStatus, apply_relational_transform_rule,
    },
    recovery::RecoveryTask,
    sha256,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, error::Error};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type MapSpec = (u64, usize, usize, usize, usize);

const fn map_spec((sample, s0, s1, o0, o1): MapSpec) -> RelationalOutputMapping {
    RelationalOutputMapping {
        sample,
        source_range: ByteRange { start: s0, end: s1 },
        output_range: ByteRange { start: o0, end: o1 },
    }
}

const fn xor_op() -> RelationalOperationTemplate {
    RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
        initial_counter: 0,
        counter_width: CounterWidth::OneByte,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    })
}

fn loc(m_off: usize, m: &[u8], v_off: usize, v_len: Option<usize>) -> RelationalByteRangeLocator {
    RelationalByteRangeLocator {
        coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
        direction: Direction::FirstToSecond,
        marker_offset: m_off,
        marker: m.to_vec(),
        value_offset: v_off,
        value_length: v_len,
        declared_length: None,
    }
}

fn mk_sample<'a>(
    id: u64,
    ctx: &MessageContext,
    ord: u64,
    ep: u64,
    off: usize,
    bytes: &'a [u8],
) -> (RelationalRecordSample<'a>, StoredSample) {
    let sample = RelationalRecordSample {
        sample: id,
        context: ctx.clone(),
        session_order: ord,
        bytes,
    };
    let stored = StoredSample {
        node_id: id,
        context: ctx.clone(),
        session_order: ord,
        direction_node_id: 20,
        episode_node_id: ep,
        stream_offset: off,
    };
    (sample, stored)
}

#[test]
fn rule_retention_follows_gate_status_and_search_coverage() {
    for (status, complete, keep) in [
        (GateStatus::ArtifactValidated, false, true),
        (GateStatus::StructurallySupported, false, false),
        (GateStatus::StructurallySupported, true, true),
        (GateStatus::Pending, true, false),
        (GateStatus::Contradicted, true, false),
    ] {
        assert_eq!(should_retain_rule(status, complete), keep);
    }
}

#[test]
fn decoded_frames_exact_mapping_rejections_and_cancellation() -> TestResult {
    let sess = session(1);
    let ctx = message_context(&sess);
    let frames = decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 7)], None)?;
    let f = frames.first().ok_or("decoded mapping produced no frame")?;
    assert_eq!(f.input_node_id, 101);
    assert_eq!(f.bytes, b"hdrPLAINTXtail");
    assert_eq!(f.payload_range, ByteRange { start: 3, end: 10 });
    assert_eq!(f.preserved_header_end, Some(3));
    assert_eq!(f.stream_offset, 500);
    assert_eq!(f.transformed_output_sha256, sha256(b"PLAINTX"));

    let invalid: [(&str, &[MapSpec]); 6] = [
        ("gap", &[(101, 3, 6, 0, 3), (102, 3, 6, 4, 7)]),
        ("overlap", &[(101, 3, 7, 0, 4), (102, 3, 7, 3, 7)]),
        ("reversed", &[(101, 10, 3, 0, 7)]),
        ("out-oob", &[(101, 3, 11, 0, 8)]),
        ("src-oob", &[(101, 3, 5, 0, 2), (102, 12, 17, 2, 7)]),
        ("dup-id", &[(101, 3, 6, 0, 3), (101, 6, 10, 3, 7)]),
    ];
    for (label, specs) in invalid {
        assert!(decode_mapping(&sess, &ctx, specs, None).is_err(), "{label}");
    }
    for (label, src, scope, sid) in [
        ("source", "other-source", "scope", 1),
        ("scope", "source", "other-scope", 1),
        ("session", "source", "scope", 2),
    ] {
        let mut other = ctx.clone();
        (other.source, other.scope, other.session) = (src.to_owned(), scope.to_owned(), sid);
        assert!(
            decode_mapping(&sess, &other, &[(101, 3, 10, 0, 7)], None).is_err(),
            "{label}"
        );
    }

    let job = Job::new("decoded frame cancellation regression");
    job.request_cancel();
    assert!(decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 7)], Some(&job)).is_err());
    let err = decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 8)], Some(&job))
        .err()
        .and_then(|e| e.downcast::<RecoveryExecutionError>().ok());
    assert!(matches!(
        err.as_deref(),
        Some(RecoveryExecutionError::Job(JobError::Cancelled))
    ));
    Ok(())
}

fn decode_mapping(
    sess: &RelationalSessionId,
    sample_ctx: &MessageContext,
    specs: &[MapSpec],
    job: Option<&Job>,
) -> TestResult<Vec<DecodedFrameOutput>> {
    let mappings: Vec<_> = specs.iter().copied().map(map_spec).collect();
    let mut ids = Vec::new();
    for m in &mappings {
        if !ids.contains(&m.sample) {
            ids.push(m.sample);
        }
    }
    let (samples, stored): (Vec<_>, Vec<_>) = ids
        .into_iter()
        .map(|id| mk_sample(id, sample_ctx, 1, sess.session, 500, b"hdrSOURCE!tail"))
        .unzip();
    let orders = [1];
    let ctx = DecodedFrameContext {
        samples: &samples,
        stored_samples: &stored,
        candidate_index: 0,
        expected_session_orders: &orders,
        raw_directional_run: false,
        job,
    };
    let applied = RelationalAppliedOutput {
        session: sess.clone(),
        session_order: 1,
        seed_sample: 102,
        payload_mappings: mappings,
        bytes: b"PLAINTX".to_vec(),
        parser_validation_deferred: true,
        work_bytes: 0,
    };
    let mut rule = frozen_session_relative_rule();
    // The applied mapping remains authoritative when the rule uses another coordinate basis
    rule.payload_locator.value_offset = 1;
    Ok(decoded_payload_frames(
        &ctx,
        &applied,
        &rule,
        &sha256(&applied.bytes),
    )?)
}

#[test]
fn evaluator_cache_does_not_reuse_a_plan_for_changed_transformed_bytes() -> TestResult {
    let sessions = [session(1), session(2), session(3)];
    let eval_ctx = RelationalTransformEvaluationContext {
        discovery_sessions: sessions.get(..2).ok_or("disc")?,
        heldout_sessions: sessions.get(2..).ok_or("held")?,
        work_bytes_remaining: 1,
    };
    let (samples, stored): (Vec<_>, Vec<_>) = [101, 102, 103]
        .into_iter()
        .zip(&sessions)
        .map(|(id, s)| {
            mk_sample(
                id,
                &message_context(s),
                s.session,
                s.session,
                0,
                b"HEADxxxxx",
            )
        })
        .unzip();
    let mut gate = CandidateGate::new(
        &samples,
        &stored,
        false,
        RecordSchemaProposalLimits::default(),
        ArtifactValidationPolicy::default(),
        None,
    );
    for (label, bytes, hit) in [
        ("first", &b"alpha"[..], false),
        ("repeated", &b"alpha"[..], true),
        ("second", &b"bravo"[..], false),
    ] {
        let (cand, outs) = candidate_with_outputs(bytes, &sessions);
        let disc = outs.get(..2).ok_or("disc")?;
        let held = outs.get(2..).ok_or("held")?;
        let eval = gate.evaluate(&eval_ctx, &cand, disc, held)?;
        let actual_hit = eval.assessment.details.get("schema_plan_cache_hit");
        assert_eq!(eval.assessment.status, GateStatus::Pending, "{label}");
        assert_eq!(actual_hit, Some(&Value::Bool(hit)), "{label}");
    }
    Ok(())
}

#[test]
fn frozen_session_relative_rule_replays_through_the_existing_record_gate() -> TestResult {
    let fixture = build_session_relative_fixture()?;
    let owned = session_relative_messages(&fixture.case, &fixture.episode_nodes)?;
    assert_eq!(owned.len(), 12);
    let (samples, stored): (Vec<_>, Vec<_>) = owned
        .iter()
        .map(|s| {
            let mut pair = mk_sample(
                s.sample,
                &s.context,
                s.session_order,
                s.episode_node_id,
                s.stream_offset,
                &s.bytes,
            );
            pair.1.direction_node_id = s.direction_node_id;
            pair
        })
        .unzip();
    let sessions = session_ids(&owned);
    assert_eq!(sessions.len(), 4);
    let work = RelationalTransformLimits::default().max_work_bytes;
    let rule = frozen_session_relative_rule();
    let mut frames = replay_frozen_frames(&samples, &stored, &sessions, &rule, work)?;
    assert_eq!(frames.len(), 8);
    assert_replayed_frames_match_fixture(&frames, &owned, &fixture.plaintext)?;

    let report = frozen_session_relative_report(&sessions, work)?;
    let accepted =
        assert_gate_accepts_frozen_schema(&mut frames, &report, work, &fixture.plaintext)?;
    assert_frozen_schema_final_assembly(fixture.case, &frames, &accepted, 7, &fixture.plaintext)?;
    let mut small = RecordSchemaProposalLimits::default();
    small.discovery.max_survivors = 4;
    let _capped = screen_png(&frames, &report, small, work)?;
    Ok(())
}

pub(super) fn frozen_session_relative_rule() -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: loc(3, &[0x1a, 0x73], 10, Some(8)),
        payload_locator: loc(3, &[0xb2, 0x39], 10, None),
        operation: xor_op(),
        counter_reset: RelationalCounterReset::PerRecord,
        parser_scope: RelationalParserScope::AcrossSessions,
        parser_format: ArtifactValidationFormat::Png,
    }
}

pub(super) fn replay_frozen_frames(
    samples: &[RelationalRecordSample<'_>],
    stored_samples: &[StoredSample],
    sessions: &[RelationalSessionId],
    rule: &RelationalTransformRule,
    work_limit: usize,
) -> TestResult<Vec<DecodedFrameOutput>> {
    let limits = RelationalTransformLimits::default();
    let mut outputs = Vec::with_capacity(sessions.len());
    for s in sessions {
        let ss: Vec<_> = samples
            .iter()
            .filter(|x| x.context.session == s.session)
            .cloned()
            .collect();
        outputs.push(apply_relational_transform_rule(
            &ss, rule, limits, work_limit,
        )?);
    }
    assert_eq!(outputs.len(), 4);
    let orders: Vec<_> = outputs.iter().map(|o| o.session_order).collect();
    let ctx = DecodedFrameContext {
        samples,
        stored_samples,
        candidate_index: 0,
        expected_session_orders: &orders,
        raw_directional_run: false,
        job: None,
    };
    let mut frames = Vec::new();
    for out in &outputs {
        frames.extend(decoded_payload_frames(
            &ctx,
            out,
            rule,
            &sha256(&out.bytes),
        )?);
    }
    assert_eq!(frames.len(), 8);
    for f in &frames {
        let inp = stored_samples
            .iter()
            .find(|s| s.node_id == f.input_node_id)
            .ok_or("input")?;
        assert_eq!(f.session_order, inp.session_order);
        assert_eq!(f.stream_offset, inp.stream_offset);
    }
    Ok(frames)
}

pub(super) fn frozen_session_relative_report(
    sessions: &[RelationalSessionId],
    work_limit: usize,
) -> TestResult<RelationalTransformReport> {
    Ok(RelationalTransformReport {
        split_basis: HoldoutBasis::CompleteSessions,
        discovery_sessions: sessions.get(..2).ok_or("disc")?.to_vec(),
        heldout_sessions: sessions.get(2..).ok_or("held")?.to_vec(),
        candidates: Vec::new(),
        equivalent_candidate_aliases: 0,
        candidates_examined: 0,
        omitted_candidates: 0,
        omitted_candidates_exact: true,
        candidate_limit_remaining: 0,
        locator_candidates_examined: 0,
        locator_candidate_limit_remaining: 0,
        prefix_probe_hypotheses_examined: 0,
        prefix_probes_examined: 0,
        prefix_probe_cache_reuses: 0,
        prefix_probe_candidates_with_novelty: 0,
        prefix_probe_work_bytes: 0,
        prefix_probe_complete: true,
        work_bytes: 0,
        work_bytes_remaining: work_limit,
        search_exhaustive_within_plan: true,
        search_limits: Vec::new(),
        search_limit: None,
    })
}

fn screen_png(
    frames: &[DecodedFrameOutput],
    report: &RelationalTransformReport,
    schema_limits: RecordSchemaProposalLimits,
    work_limit: usize,
) -> TestResult<GateResult> {
    let mut cache = SchemaPlanCache::default();
    let opts = SchemaCandidateOptions {
        parser_format: ArtifactValidationFormat::Png,
        schema_limits,
        artifact_policy: ArtifactValidationPolicy::default(),
        work_limit,
        job: None,
        producer_rule: None,
        structural_admission: None,
    };
    let gate = cache.screen_candidate(frames, report, opts)?;
    assert!(gate.work_bytes <= work_limit);
    assert_eq!(
        gate.status,
        GateStatus::ArtifactValidated,
        "gate={:?}",
        gate.details
    );
    let matches = gate
        .details
        .get("exact_artifact_matches")
        .and_then(Value::as_u64);
    assert!(matches.is_some_and(|m| m > 0), "gate={:?}", gate.details);
    Ok(gate)
}

fn assert_frame_ids(frames: &[DecodedFrameOutput], accepted: &AcceptedRecordSchema) -> TestResult {
    assert_eq!(accepted.frame_identities.len(), frames.len());
    for (idx, f) in frames.iter().enumerate() {
        let id = accepted
            .frame_identities
            .get(idx)
            .ok_or("missing identity")?;
        assert_eq!(id.frame_index, idx);
        assert_eq!(id.input_node_id, f.input_node_id);
        assert_eq!(id.context, f.context);
        assert_eq!(id.session_order, f.session_order);
        assert_eq!(id.stream_offset, f.stream_offset);
        assert_eq!(id.frame_byte_length, f.bytes.len());
        assert_eq!(id.frame_bytes_sha256, sha256(&f.bytes));
    }
    Ok(())
}

fn assert_gate_accepts_frozen_schema(
    frames: &mut [DecodedFrameOutput],
    report: &RelationalTransformReport,
    work_limit: usize,
    plaintext: &[u8],
) -> TestResult<AcceptedRecordSchema> {
    let gate = screen_png(
        frames,
        report,
        RecordSchemaProposalLimits::default(),
        work_limit,
    )?;
    let accepted = gate.accepted_schema.ok_or("missing accepted schema")?;
    assert_eq!(
        accepted.frame_indices,
        (0..frames.len()).collect::<Vec<_>>()
    );
    assert_frame_ids(frames, &accepted)?;
    assert_eq!(
        accepted.artifact_receipt.output_sha256.as_deref(),
        Some(sha256(plaintext).as_str())
    );
    assert_eq!(
        accepted.artifact_receipt.output_length,
        Some(plaintext.len())
    );

    // Gate evaluation uses index zero; final application assigns the retained candidate index
    for f in frames.iter_mut() {
        f.candidate_index = 7;
    }
    let hash_fn = |_: usize, f: &DecodedFrameOutput| Ok(sha256(&f.bytes).into());
    assert!(validate_accepted_record_schema(7, frames, &accepted, hash_fn).is_ok());
    let orig = frames.first().ok_or("no frame")?.bytes.clone();
    *frames
        .first_mut()
        .and_then(|f| f.bytes.first_mut())
        .ok_or("empty")? ^= 1;
    assert!(validate_accepted_record_schema(7, frames, &accepted, hash_fn).is_err());
    frames.first_mut().ok_or("missing frame")?.bytes = orig;
    Ok(accepted)
}

fn assert_frozen_schema_final_assembly(
    mut case: Case,
    frames: &[DecodedFrameOutput],
    accepted: &AcceptedRecordSchema,
    candidate_index: usize,
    expected: &[u8],
) -> TestResult {
    let report_id = case.add_bytes_node(
        "recovery_relational_transform_report",
        b"accepted schema fixture",
        Vec::new(),
        json!({"fixture":"accepted schema handoff"}),
    )?;
    assert_frame_ids(frames, accepted)?;
    let mut frame_ids = Vec::with_capacity(frames.len());
    for f in frames {
        assert_eq!(f.candidate_index, candidate_index);
        let fid = case.add_bytes_node(
            super::DECODED_FRAME_KIND,
            &f.bytes,
            Vec::new(),
            json!({
                "representation":"raw_bytes", "relational_decoded_frame":true,
                "logical_source_id":f.context.source, "relational_report_node_id":report_id,
                "relational_candidate_index":f.candidate_index, "relational_parser_format":format!("{:?}", f.parser_format),
                "expected_session_orders":f.expected_session_orders, "session_node_id":f.context.session,
                "session_order":f.session_order, "direction_node_id":f.direction_node_id,
                "episode_node_id":f.episode_node_id, "stream_offset":f.stream_offset,
                "input_frame_node_id":f.input_node_id, "seed_sample":f.seed_sample,
                "payload_range":f.payload_range, "length":f.bytes.len(), "sha256":sha256(&f.bytes),
            }),
        )?;
        case.add_edge(Edge {
            from: report_id,
            to: fid,
            relation: "supports_relational_frame".to_owned(),
            status: EvidenceStatus::Hypothesis,
            reason: "The accepted frozen schema applies to this exact decoded frame".to_owned(),
        })?;
        frame_ids.push(fid);
    }
    let plan = RecoveryPlan {
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let policy = normal_policy(&case)?;
    let mut exec = build_executor(&mut case, &plan, &policy)?;
    exec.defer_record_schema_group(vec![(
        frame_ids.clone(),
        accepted.schema.clone(),
        report_id,
    )])?;
    assert!(exec.flush_pending_record_assemblies()?);
    let cid = exec.coordinator.pop_next()?.ok_or("missing from queue")?;
    let cand = exec.coordinator.candidate(cid).ok_or("missing candidate")?;
    assert_eq!(
        cand.task(),
        &RecoveryTask::AssembleRecords(accepted.schema.clone())
    );
    let origins: Vec<_> = cand
        .inputs()
        .iter()
        .map(|i| {
            i.origin_node_ids()
                .first()
                .copied()
                .ok_or_else(|| Box::<dyn Error>::from("origin"))
        })
        .collect::<TestResult<_>>()?;
    assert_eq!(origins, frame_ids);
    exec.execute_candidate(cid)?;
    let _outcome = finish_executor(exec)?;
    assert_final_handoff_receipt(&case, report_id, &frame_ids, accepted, expected)
}

fn node_blob_bytes(case: &Case, id: u64) -> TestResult<&[u8]> {
    let blob_id = case
        .node(id)
        .ok_or("node")?
        .blob
        .as_deref()
        .ok_or("no blob")?;
    Ok(&case.blob(blob_id).ok_or("blob")?.bytes)
}

fn assert_final_handoff_receipt(
    case: &Case,
    report_id: u64,
    frame_ids: &[u64],
    accepted: &AcceptedRecordSchema,
    expected: &[u8],
) -> TestResult {
    let selected: Vec<_> = case
        .edges()
        .iter()
        .filter(|e| e.from == report_id && e.relation == "record_schema_selected_from")
        .map(|e| e.to)
        .collect();
    assert_eq!(selected.len(), 1);
    let rid = *selected.first().ok_or("receipt link")?;
    let rnode = case
        .node(rid)
        .filter(|n| n.kind == "record_parse_receipt")
        .ok_or("receipt")?;
    let receipt: Value = serde_json::from_slice(node_blob_bytes(case, rnode.id)?)?;

    let schema_val = serde_json::to_value(&accepted.schema)?;
    let inputs = receipt
        .get("inputs")
        .and_then(Value::as_array)
        .ok_or("inputs")?;
    assert_eq!(inputs.len(), frame_ids.len());
    for (inp, &fid) in inputs.iter().zip(frame_ids) {
        let hash = sha256(node_blob_bytes(case, fid)?);
        assert_eq!(inp.get("input_node").and_then(Value::as_u64), Some(fid));
        assert_eq!(inp.pointer("/parse/schema"), Some(&schema_val));
        assert_eq!(
            inp.pointer("/parse/input_sha256").and_then(Value::as_str),
            Some(hash.as_str())
        );
    }
    let sha = sha256(expected);
    let exp_len = u64::try_from(expected.len()).ok();
    let groups = receipt
        .pointer("/assembly/groups")
        .and_then(Value::as_array)
        .ok_or("groups")?;
    assert!(groups.iter().any(|g| {
        g.get("output_sha256").and_then(Value::as_str) == Some(sha.as_str())
            && g.get("output_length").and_then(Value::as_u64) == exp_len
    }));
    assert!(case.nodes().iter().any(|n| {
        matches!(n.kind.as_str(), "record_candidate" | "record_object")
            && n.blob
                .as_deref()
                .and_then(|id| case.blob(id))
                .is_some_and(|b| b.bytes == expected)
    }));
    for &fid in frame_ids {
        assert!(
            case.edges()
                .iter()
                .any(|e| e.from == rid && e.to == fid && e.relation == "record_assembly")
        );
    }
    Ok(())
}

fn be_u16_at(bytes: &[u8], start: usize) -> TestResult<u16> {
    let end = start.checked_add(2).ok_or("u16 offset overflow")?;
    Ok(u16::from_be_bytes(
        bytes.get(start..end).ok_or("u16 truncated")?.try_into()?,
    ))
}

fn assert_replayed_frames_match_fixture(
    frames: &[DecodedFrameOutput],
    inputs: &[ReplayMessage],
    plaintext: &[u8],
) -> TestResult {
    let mut lens = BTreeMap::new();
    for inp in inputs {
        if inp.bytes.get(3..5) == Some(&[0xb2, 0x39]) {
            let len = inp
                .bytes
                .len()
                .checked_sub(10)
                .ok_or("header exceeds record")?;
            lens.insert(be_u16_at(&inp.bytes, 5)?, len);
        }
    }
    let n = plaintext.len();
    let bounds = [0, n / 5, n * 2 / 5, n * 3 / 5, n];
    let mut frags = Vec::with_capacity(frames.len());
    for f in frames {
        let seq = be_u16_at(&f.bytes, 5)?;
        let base = *bounds.get(usize::from(seq / 2)).ok_or("invalid part")?;
        let start = if seq.is_multiple_of(2) {
            base
        } else {
            let prev = *lens.get(&(seq - 1)).ok_or("first fragment missing")?;
            base.checked_add(prev).ok_or("start overflow")?
        };
        let len = *lens.get(&seq).ok_or("length missing")?;
        let end = start.checked_add(len).ok_or("end overflow")?;
        let actual = f.bytes.get(10..).ok_or("payload missing")?;
        assert_eq!(
            actual,
            plaintext.get(start..end).ok_or("outside artifact")?,
            "seq {seq}"
        );
        frags.push((seq, actual));
    }
    frags.sort_unstable_by_key(|&(seq, _)| seq);
    let reassembled: Vec<u8> = frags.into_iter().flat_map(|(_, b)| b).copied().collect();
    assert_eq!(reassembled, plaintext);
    Ok(())
}

pub(super) struct ReplayMessage {
    pub(super) sample: u64,
    pub(super) context: MessageContext,
    pub(super) session_order: u64,
    pub(super) direction_node_id: u64,
    pub(super) episode_node_id: u64,
    pub(super) stream_offset: usize,
    pub(super) bytes: Vec<u8>,
}

fn contains_child(case: &Case, parent: u64) -> TestResult<u64> {
    case.edges()
        .iter()
        .find(|e| e.from == parent && e.relation == "contains")
        .map(|e| e.to)
        .ok_or_else(|| "fixture session child missing".into())
}

pub(super) fn session_relative_messages(
    case: &Case,
    episodes: &[u64],
) -> Result<Vec<ReplayMessage>, Box<dyn Error>> {
    let mut out = Vec::new();
    for (idx, &ep) in episodes.iter().enumerate() {
        let dir = contains_child(case, ep)?;
        let run_id = contains_child(case, dir)?;
        let run = case.node(run_id).ok_or("run node")?;
        let wire = node_blob_bytes(case, run_id)?;
        let source = run.ranges.first().ok_or("run source")?.source.clone();
        let scope_v = case
            .node(ep)
            .and_then(|n| n.details.get("scope"))
            .ok_or("scope")?;
        let ctx = MessageContext {
            source,
            scope: serde_json::to_string(scope_v)?,
            session: ep,
            direction: Direction::FirstToSecond,
        };
        let ord = u64::try_from(idx)?.checked_add(1).ok_or("order overflow")?;
        let mut off = 0_usize;
        while off < wire.len() {
            let body = usize::from(be_u16_at(wire, off)?);
            let end = off
                .checked_add(2)
                .and_then(|v| v.checked_add(body))
                .ok_or("rec")?;
            let sample = u64::try_from(out.len())?.checked_add(1).ok_or("sample")?;
            let bytes = wire.get(off..end).ok_or("truncated")?.to_vec();
            out.push(ReplayMessage {
                sample,
                context: ctx.clone(),
                session_order: ord,
                direction_node_id: dir,
                episode_node_id: ep,
                stream_offset: off,
                bytes,
            });
            off = end;
        }
    }
    Ok(out)
}

pub(super) fn session_ids(samples: &[ReplayMessage]) -> Vec<RelationalSessionId> {
    let mut sessions: Vec<RelationalSessionId> = Vec::new();
    for s in samples {
        if sessions
            .last()
            .is_none_or(|l| l.session != s.context.session)
        {
            sessions.push(RelationalSessionId {
                source: s.context.source.clone(),
                scope: s.context.scope.clone(),
                session: s.context.session,
            });
        }
    }
    sessions
}

fn candidate_with_outputs(
    bytes: &[u8],
    sessions: &[RelationalSessionId; 3],
) -> (RelationalTransformCandidate, Vec<RelationalAppliedOutput>) {
    let outputs: Vec<_> = sessions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let id = 101 + u64::try_from(i).unwrap_or_default();
            RelationalAppliedOutput {
                session: s.clone(),
                session_order: s.session,
                seed_sample: id.saturating_add(100),
                payload_mappings: vec![map_spec((id, 4, 9, 0, bytes.len()))],
                bytes: bytes.to_vec(),
                parser_validation_deferred: true,
                work_bytes: 0,
            }
        })
        .collect();
    let checks: Vec<_> = outputs
        .iter()
        .map(|o| RelationalSessionCheck {
            session: o.session.clone(),
            seed_sample: Some(o.seed_sample),
            payload_samples: o.payload_mappings.iter().map(|m| m.sample).collect(),
            status: RelationalFitStatus::TransformConstraintsSatisfied,
            output_length: Some(o.bytes.len()),
            output_sha256: Some(sha256(&o.bytes)),
            falsification: None,
        })
        .collect();
    let fit = |c: Vec<RelationalSessionCheck>| RelationalFit {
        status: RelationalFitStatus::TransformConstraintsSatisfied,
        supported_sessions: c.iter().map(|x| x.session.clone()).collect(),
        contradicted_sessions: Vec::new(),
        unresolved_sessions: Vec::new(),
        checks: c,
    };
    let candidate = RelationalTransformCandidate {
        rule: RelationalTransformRule {
            seed_locator: loc(0, &[0x4d], 0, None),
            payload_locator: loc(0, &[0x4d], 4, None),
            operation: xor_op(),
            counter_reset: RelationalCounterReset::Continuous,
            parser_scope: RelationalParserScope::AcrossSessions,
            parser_format: ArtifactValidationFormat::Png,
        },
        discovery: fit(checks.iter().take(2).cloned().collect()),
        heldout: fit(checks.iter().skip(2).cloned().collect()),
        status: RelationalTransformStatus::AwaitingAcrossSessionValidation,
    };
    (candidate, outputs)
}

fn session(session: u64) -> RelationalSessionId {
    RelationalSessionId {
        source: "source".to_owned(),
        scope: "scope".to_owned(),
        session,
    }
}

fn message_context(s: &RelationalSessionId) -> MessageContext {
    MessageContext {
        source: s.source.clone(),
        scope: s.scope.clone(),
        session: s.session,
        direction: Direction::FirstToSecond,
    }
}
