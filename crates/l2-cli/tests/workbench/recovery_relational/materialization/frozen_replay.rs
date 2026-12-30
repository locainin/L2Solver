use super::*;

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
            super::super::DECODED_FRAME_KIND,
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

pub(super) fn node_blob_bytes(case: &Case, id: u64) -> TestResult<&[u8]> {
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
        .edges()?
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
            case.edges()?
                .iter()
                .any(|e| e.from == rid && e.to == fid && e.relation == "record_assembly")
        );
    }
    Ok(())
}

pub(super) fn be_u16_at(bytes: &[u8], start: usize) -> TestResult<u16> {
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
