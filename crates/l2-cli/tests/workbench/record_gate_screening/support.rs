use super::*;

pub(super) type TestResult<T> = Result<T, Box<dyn Error>>;
pub(super) const DEFAULT_WORK: usize = 1024 * 1024;
pub(super) const LARGE_WORK: usize = 64 * 1024 * 1024;
pub(super) const PNG_SEQS: [(u16, u64); 8] = [
    (4, 1),
    (7, 1),
    (5, 2),
    (6, 2),
    (0, 3),
    (3, 3),
    (1, 4),
    (2, 4),
];

pub(super) fn png_opts(work: usize) -> SchemaCandidateOptions<'static> {
    candidate_options(
        ArtifactValidationFormat::Png,
        RecordSchemaProposalLimits::default(),
        ArtifactValidationPolicy::default(),
        work,
    )
}

pub(super) fn d_bool(d: &Value, k: &str) -> Option<bool> {
    d.get(k).and_then(Value::as_bool)
}

pub(super) fn d_u64(d: &Value, k: &str) -> Option<u64> {
    d.get(k).and_then(Value::as_u64)
}

pub(super) fn cache_hit(r: &GateResult) -> Option<bool> {
    d_bool(&r.details, "schema_plan_cache_hit")
}

pub(super) fn fallback_tried(r: &GateResult) -> Option<bool> {
    r.details
        .pointer("/full_inference_fallback/attempted")
        .and_then(Value::as_bool)
}

pub(super) fn screen_one(
    frames: &[DecodedFrameOutput],
    disc: &[u64],
    held: &[u64],
    work: usize,
) -> TestResult<(SchemaPlanCache, GateResult)> {
    let mut cache = SchemaPlanCache::default();
    let res = cache.screen_candidate(frames, &report_with_sessions(disc, held), png_opts(work))?;
    Ok((cache, res))
}

pub(super) fn warm_header_cache(
    plaintext: &[u8],
    nested: bool,
    report: &RelationalTransformReport,
) -> TestResult<(SchemaPlanCache, GateResult, GateResult)> {
    let make = |fill| -> TestResult<_> {
        let mut f = if nested {
            build_png_frames(plaintext, 3, preserved_outer_inner_record)?
        } else {
            source_framed_png_frames(plaintext)?
        };
        replace_transformed_payloads(&mut f, fill)?;
        Ok(f)
    };
    let opts = png_opts(LARGE_WORK);
    let mut cache = SchemaPlanCache::default();
    let first = cache.screen_candidate(&make(0xa5)?, report, opts)?;
    assert_ne!(first.status, GateStatus::ArtifactValidated);
    assert_eq!(cache.header_plans.len(), 1);
    let plan_count = cache.plans.len();
    let second = cache.screen_candidate(&make(0x5a)?, report, opts)?;
    assert_eq!(
        (second.status, cache.plans.len()),
        (GateStatus::Pending, plan_count)
    );
    assert!(second.needs_full_inference());
    Ok((cache, first, second))
}

pub(super) fn assert_fresh_cached_artifact_validation(
    validated: &GateResult,
    plaintext: &[u8],
    work_limit: usize,
) -> TestResult<()> {
    assert_eq!(
        d_bool(&validated.details, "header_schema_plan_cache_hit"),
        Some(true)
    );
    assert!(d_u64(&validated.details, "header_schema_models_checked").is_some_and(|n| n > 0));
    assert_eq!(validated.status, GateStatus::ArtifactValidated);
    let acc = validated
        .accepted_schema
        .as_ref()
        .ok_or("accepted schema")?;
    let sha = l2_workbench::sha256(plaintext);
    assert_eq!(
        acc.artifact_receipt.output_sha256.as_deref(),
        Some(sha.as_str())
    );
    assert!(validated.work_bytes <= work_limit);
    Ok(())
}

pub(super) fn observe_with_one_omitted_frame(
    frames: &[DecodedFrameOutput],
    limits: RecordSchemaProposalLimits,
) -> TestResult<SchemaAlternativeEvaluation> {
    let inputs = record_inputs(frames)?;
    let idxs = |tr: bool, n: usize| -> Vec<usize> {
        (0..n)
            .filter(|&i| {
                frames
                    .get(i)
                    .is_some_and(|f| (f.context.session <= 2) == tr)
            })
            .collect()
    };
    let (n, sel_n) = (frames.len(), frames.len().saturating_sub(1));
    let (all_tr, all_ho) = (idxs(true, n), idxs(false, n));
    let (sel_tr, sel_ho) = (idxs(true, sel_n), idxs(false, sel_n));
    let all_frames: Vec<usize> = (0..n).collect();
    let schema = source_record_schema();
    let rl = limits.discovery.record_limits;
    let parse = |is: &[usize]| -> TestResult<Vec<_>> {
        is.iter()
            .map(|i| Ok(inputs.get(*i).ok_or("input")?.parse(&schema, rl)?))
            .collect()
    };
    let (tr_rep, ho_rep) = (parse(&sel_tr)?, parse(&sel_ho)?);
    let hyp = RecordSchemaHypothesis {
        schema,
        training_message_count: sel_tr.len(),
        held_out_message_count: sel_ho.len(),
        training_record_count: sel_tr.len(),
        held_out_record_count: sel_ho.len(),
    };
    let ctx = SchemaScreenContext {
        frames,
        inputs: &inputs,
        frame_indices: &all_frames,
        limits,
        parser_format: ArtifactValidationFormat::Png,
        artifact_policy: ArtifactValidationPolicy::default(),
        work_limit: DEFAULT_WORK,
        job: None,
        structural_admission: None,
        full_input_bytes: frames.iter().map(|f| f.bytes.len()).sum(),
    };
    let (mut work, mut eval) = (0, SchemaAlternativeEvaluation::default());
    let _ = observe_surviving_schema(
        &ctx,
        RecordSchemaStrategy::FixedLayout,
        &hyp,
        &SurvivingSchemaInputs {
            selected_training_indices: &sel_tr,
            selected_heldout_indices: &sel_ho,
            all_training_indices: &all_tr,
            all_heldout_indices: &all_ho,
            training_reports: &tr_rep,
            heldout_reports: &ho_rep,
        },
        &mut work,
        &mut eval,
    )?;
    assert!(work <= ctx.work_limit);
    eval.work_bytes = work;
    Ok(eval)
}

pub(super) const fn make_schema(
    id: (usize, usize),
    seq: (usize, usize),
    len: (usize, usize, ByteOrder),
    data_offset: usize,
) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: id.0,
            width: id.1,
        },
        sequence: IntegerField {
            offset: seq.0,
            width: seq.1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: len.0,
            width: len.1,
            byte_order: len.2,
        },
        data_offset,
        length_meaning: RecordLengthMeaning::BytesAfterLengthField,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

pub(super) const fn source_record_schema() -> RecordSchema {
    make_schema((3, 2), (5, 2), (7, 2, ByteOrder::LittleEndian), 10)
}

pub(super) fn source_framed_png_frames(plaintext: &[u8]) -> TestResult<Vec<DecodedFrameOutput>> {
    build_png_frames(plaintext, 10, source_framed_record)
}

pub(super) fn build_png_frames(
    plaintext: &[u8],
    hdr_end: usize,
    mut make: impl FnMut(u16, &[u8]) -> TestResult<Vec<u8>>,
) -> TestResult<Vec<DecodedFrameOutput>> {
    let bounds = [0_usize, 6, 11, 21, 27, 32, 38, 44, plaintext.len()];
    PNG_SEQS
        .into_iter()
        .enumerate()
        .map(|(i, (seq, sess))| {
            let s = usize::from(seq);
            let a = *bounds.get(s).ok_or("start")?;
            let b = *bounds.get(s + 1).ok_or("end")?;
            let bytes = make(seq, plaintext.get(a..b).ok_or("range")?)?;
            let mut f = make_frame(u64::try_from(i)? + 1, sess, Some(hdr_end), &bytes)?;
            f.session_order = sess;
            f.episode_node_id = sess;
            f.stream_offset = s;
            Ok(f)
        })
        .collect()
}

pub(super) fn preserved_outer_inner_record(seq: u16, p: &[u8]) -> TestResult<Vec<u8>> {
    let outer = u8::try_from(p.len().checked_add(2).ok_or("outer len")?)?;
    let hdr = [
        b'I',
        u8::try_from(7_u16.saturating_sub(seq))?,
        outer,
        u8::try_from(seq)?,
        u8::try_from(p.len())?,
    ];
    Ok([hdr.as_slice(), p].concat())
}

pub(super) fn replace_transformed_payloads(
    frames: &mut [DecodedFrameOutput],
    fill: u8,
) -> TestResult<()> {
    for f in frames {
        let p = f.bytes.get_mut(f.payload_range.start..).ok_or("range")?;
        p.fill(fill);
        f.transformed_output_sha256 = l2_workbench::sha256(p);
    }
    Ok(())
}

pub(super) fn source_framed_record(seq: u16, p: &[u8]) -> TestResult<Vec<u8>> {
    let [l0, l1] = u16::try_from(p.len().checked_add(1).ok_or("record len")?)?.to_le_bytes();
    let [s0, s1] = seq.to_be_bytes();
    let hdr = [0x2d, b'I', b'D', s0, s1, l0, l1, 0x6e];
    let total = u16::try_from(hdr.len() + p.len())?.to_be_bytes();
    Ok([total.as_slice(), &hdr, p].concat())
}

pub(super) fn length_prefixed_record(p: &[u8]) -> TestResult<Vec<u8>> {
    Ok([[0, u8::try_from(p.len())?].as_slice(), p].concat())
}

pub(super) fn header_frame(hdr: &[u8], payload: &[u8]) -> TestResult<DecodedFrameOutput> {
    make_frame(1, 1, Some(hdr.len()), &[hdr, payload].concat())
}

pub(super) fn make_frame(
    sample: u64,
    session: u64,
    hdr_end: Option<usize>,
    bytes: &[u8],
) -> TestResult<DecodedFrameOutput> {
    let start = hdr_end.unwrap_or(0).min(bytes.len());
    let sha = l2_workbench::sha256(bytes.get(start..).ok_or("bad start")?);
    Ok(DecodedFrameOutput {
        context: MessageContext {
            source: "source".to_owned(),
            scope: "scope".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        },
        input_node_id: sample,
        seed_sample: sample.saturating_add(1),
        session_order: 0,
        transformed_output_sha256: sha,
        direction_node_id: 3,
        episode_node_id: 4,
        stream_offset: 0,
        candidate_index: 0,
        parser_format: ArtifactValidationFormat::Png,
        expected_session_orders: vec![0],
        payload_range: ByteRange {
            start,
            end: bytes.len(),
        },
        preserved_header_end: hdr_end,
        bytes: bytes.to_vec(),
    })
}

pub(super) fn late_frame(src: &DecodedFrameOutput, bytes: &[u8]) -> TestResult<DecodedFrameOutput> {
    let mut f = make_frame(100, src.context.session, src.preserved_header_end, bytes)?;
    f.context = src.context.clone();
    f.session_order = src.session_order;
    f.episode_node_id = src.episode_node_id;
    f.stream_offset = 10;
    Ok(f)
}

pub(super) fn report_with_sessions(
    discovery: &[u64],
    heldout: &[u64],
) -> RelationalTransformReport {
    let sess = |session| RelationalSessionId {
        source: "source".to_owned(),
        scope: "scope".to_owned(),
        session,
    };
    RelationalTransformReport {
        split_basis: HoldoutBasis::CompleteSessions,
        discovery_sessions: discovery.iter().copied().map(sess).collect(),
        heldout_sessions: heldout.iter().copied().map(sess).collect(),
        candidates: Vec::new(),
        equivalent_candidate_aliases: 0,
        candidates_examined: 0,
        omitted_candidates: 0,
        omitted_candidates_exact: true,
        candidate_limit_remaining: 0,
        locator_candidates_examined: 0,
        prefix_probe_hypotheses_examined: 0,
        prefix_probes_examined: 0,
        prefix_probe_cache_reuses: 0,
        prefix_probe_candidates_with_novelty: 0,
        prefix_probe_work_bytes: 0,
        prefix_probe_complete: true,
        locator_candidate_limit_remaining: 0,
        work_bytes: 0,
        work_bytes_remaining: 0,
        search_exhaustive_within_plan: true,
        search_limits: Vec::new(),
        search_limit: None,
    }
}

pub(super) const fn candidate_options(
    parser_format: ArtifactValidationFormat,
    schema_limits: RecordSchemaProposalLimits,
    artifact_policy: ArtifactValidationPolicy,
    work_limit: usize,
) -> SchemaCandidateOptions<'static> {
    SchemaCandidateOptions {
        parser_format,
        schema_limits,
        artifact_policy,
        work_limit,
        job: None,
        producer_rule: None,
        structural_admission: None,
    }
}
