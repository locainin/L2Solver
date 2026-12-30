use super::*;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;
pub(super) type MapSpec = (u64, usize, usize, usize, usize);

pub(super) const fn map_spec((sample, s0, s1, o0, o1): MapSpec) -> RelationalOutputMapping {
    RelationalOutputMapping {
        sample,
        source_range: ByteRange { start: s0, end: s1 },
        output_range: ByteRange { start: o0, end: o1 },
    }
}

pub(super) const fn xor_op() -> RelationalOperationTemplate {
    RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
        initial_counter: 0,
        counter_width: CounterWidth::OneByte,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    })
}

pub(super) fn loc(
    m_off: usize,
    m: &[u8],
    v_off: usize,
    v_len: Option<usize>,
) -> RelationalByteRangeLocator {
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

pub(super) fn mk_sample<'a>(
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

pub(super) fn decode_mapping(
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

pub(in super::super) fn frozen_session_relative_rule() -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: loc(3, &[0x1a, 0x73], 10, Some(8)),
        payload_locator: loc(3, &[0xb2, 0x39], 10, None),
        operation: xor_op(),
        counter_reset: RelationalCounterReset::PerRecord,
        parser_scope: RelationalParserScope::AcrossSessions,
        parser_format: ArtifactValidationFormat::Png,
    }
}

pub(in super::super) fn replay_frozen_frames(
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

pub(in super::super) fn frozen_session_relative_report(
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

pub(in super::super) struct ReplayMessage {
    pub(in super::super) sample: u64,
    pub(in super::super) context: MessageContext,
    pub(in super::super) session_order: u64,
    pub(in super::super) direction_node_id: u64,
    pub(in super::super) episode_node_id: u64,
    pub(in super::super) stream_offset: usize,
    pub(in super::super) bytes: Vec<u8>,
}

pub(super) fn contains_child(case: &Case, parent: u64) -> TestResult<u64> {
    case.edges()?
        .iter()
        .find(|e| e.from == parent && e.relation == "contains")
        .map(|e| e.to)
        .ok_or_else(|| "fixture session child missing".into())
}

pub(in super::super) fn session_relative_messages(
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

pub(in super::super) fn session_ids(samples: &[ReplayMessage]) -> Vec<RelationalSessionId> {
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

pub(super) fn candidate_with_outputs(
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

pub(super) fn session(session: u64) -> RelationalSessionId {
    RelationalSessionId {
        source: "source".to_owned(),
        scope: "scope".to_owned(),
        session,
    }
}

pub(super) fn message_context(s: &RelationalSessionId) -> MessageContext {
    MessageContext {
        source: s.source.clone(),
        scope: s.scope.clone(),
        session: s.session,
        direction: Direction::FirstToSecond,
    }
}
