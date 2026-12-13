use super::key::schema_layout_key;
use super::plan::build_schema_plan;
use super::screen::{
    SchemaAlternativeEvaluation, SchemaScreenContext, SurvivingSchemaInputs,
    observe_surviving_schema,
};
use super::{
    GateResult, GateStatus, MAX_CACHED_SCHEMA_PLANS, SchemaCandidateOptions, SchemaOffsetScope,
    SchemaPlan, SchemaPlanCache, header_plan_model_budget, record_inputs, screen_with_schema_plan,
};
use crate::workbench::recovery_executor::record_discovery_tests::build_session_relative_fixture;
use crate::workbench::recovery_executor::relational::DecodedFrameOutput;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy, PNG_SIGNATURE},
    protocol::{
        ByteField, ByteOrder, ByteRange, Direction, HoldoutBasis, IntegerField, MessageContext,
        RecordAssemblyInput, RecordAssemblyModelStatus, RecordCount, RecordInput,
        RecordLengthMeaning, RecordLimits, RecordSchema, RecordSchemaHypothesis,
        RecordSchemaProposalLimits, RecordSchemaStrategy, RelationalSessionId,
        RelationalTransformReport, assemble_record_groups_from_inputs, parse_records,
        parse_records_with_limits,
    },
};
use serde_json::Value;
use std::{error::Error, sync::Arc};

type TestResult<T> = Result<T, Box<dyn Error>>;
const DEFAULT_WORK: usize = 1024 * 1024;
const LARGE_WORK: usize = 64 * 1024 * 1024;
const PNG_SEQS: [(u16, u64); 8] = [
    (4, 1),
    (7, 1),
    (5, 2),
    (6, 2),
    (0, 3),
    (3, 3),
    (1, 4),
    (2, 4),
];

fn png_opts(work: usize) -> SchemaCandidateOptions<'static> {
    candidate_options(
        ArtifactValidationFormat::Png,
        RecordSchemaProposalLimits::default(),
        ArtifactValidationPolicy::default(),
        work,
    )
}

fn d_bool(d: &Value, k: &str) -> Option<bool> {
    d.get(k).and_then(Value::as_bool)
}

fn d_u64(d: &Value, k: &str) -> Option<u64> {
    d.get(k).and_then(Value::as_u64)
}

fn cache_hit(r: &GateResult) -> Option<bool> {
    d_bool(&r.details, "schema_plan_cache_hit")
}

fn fallback_tried(r: &GateResult) -> Option<bool> {
    r.details
        .pointer("/full_inference_fallback/attempted")
        .and_then(Value::as_bool)
}

fn screen_one(
    frames: &[DecodedFrameOutput],
    disc: &[u64],
    held: &[u64],
    work: usize,
) -> TestResult<(SchemaPlanCache, GateResult)> {
    let mut cache = SchemaPlanCache::default();
    let res = cache.screen_candidate(frames, &report_with_sessions(disc, held), png_opts(work))?;
    Ok((cache, res))
}

fn warm_header_cache(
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

#[test]
fn header_budget_and_basic_schema_discovery_screening() -> TestResult<()> {
    let without = header_plan_model_budget(4096, 0, 0);
    assert_eq!(header_plan_model_budget(4096, 128, 64), without - 192);
    assert_eq!(header_plan_model_budget(192, 128, 64), 0);
    assert_eq!(header_plan_model_budget(0, 0, 0), 0);

    // Single input with multiple records and split multi-input fragments both reach discovery
    let (pre, suf) = PNG_SIGNATURE.split_at_checked(4).ok_or("png split")?;
    let (r_pre, r_suf) = (length_prefixed_record(pre)?, length_prefixed_record(suf)?);
    let joined = header_frame(&[], &[r_pre.as_slice(), &r_suf].concat())?;
    let (c1, r1) = screen_one(&[joined], &[1], &[], DEFAULT_WORK)?;
    assert_eq!(c1.plans.len(), 1);
    assert_eq!(cache_hit(&r1), Some(false));

    let mut f2 = header_frame(&[], &r_suf)?;
    f2.input_node_id = 2;
    f2.context.session = 2;
    let (c2, r2) = screen_one(&[header_frame(&[], &r_pre)?, f2], &[1], &[2], DEFAULT_WORK)?;
    assert_eq!(c2.plans.len(), 1);
    assert_eq!(cache_hit(&r2), Some(false));

    // Preserved header reaches complete-input fallback; empty prefix does not force header-only pending
    let http = b"HEADGET /index.html HTTP/1.1\r\n";
    let pres = make_frame(1, 1, Some(4), http)?;
    let (c3, r3) = screen_one(&[pres], &[1], &[], DEFAULT_WORK)?;
    assert_eq!(c3.plans.len(), 1);
    assert_eq!(r3.assessment_scope, SchemaOffsetScope::CompleteInput);
    assert_eq!(fallback_tried(&r3), Some(true));

    let (_, r4) = screen_one(&[header_frame(&[], http)?], &[1], &[], DEFAULT_WORK)?;
    assert_ne!(
        r4.details.get("reason").and_then(Value::as_str),
        Some("clear_header_schema_only")
    );

    // Small work budget stays pending and records the cap
    let (c5, r5) = screen_one(&[header_frame(&[], &[b'x'; 128])?], &[1], &[], 16)?;
    assert_eq!(r5.status, GateStatus::Pending);
    assert_eq!(r5.work_limited_at, Some(16));
    assert_eq!(c5.plans.len(), 1);
    assert!(r5.work_bytes <= 16);
    Ok(())
}

#[test]
fn schema_plan_cache_invalidation_and_option_scoping() -> TestResult<()> {
    let report = report_with_sessions(&[1], &[]);
    let opts = png_opts(DEFAULT_WORK);
    let mut cache = SchemaPlanCache::default();
    let _ = cache.screen_candidate(&[header_frame(b"HEAD", b"first value")?], &report, opts)?;
    let r2 = cache.screen_candidate(&[header_frame(b"HEAD", b"other value")?], &report, opts)?;
    assert_eq!(cache_hit(&r2), Some(false));

    let frames = [header_frame(b"HEAD", b"same layout")?];
    let pol = ArtifactValidationPolicy::default();
    let lim = RecordSchemaProposalLimits::default();
    let mut lim2 = lim;
    lim2.max_field_offset = lim2.max_field_offset.saturating_sub(1);
    let mut pol2 = pol;
    pol2.max_input_bytes = pol2.max_input_bytes.saturating_sub(1);
    let png = ArtifactValidationFormat::Png;
    for (fmt, vp, vl, w) in [
        (ArtifactValidationFormat::Zip, pol, lim, DEFAULT_WORK),
        (png, pol2, lim, DEFAULT_WORK),
        (png, pol, lim2, DEFAULT_WORK),
        (png, pol, lim, DEFAULT_WORK + 1),
    ] {
        let mut scoped = SchemaPlanCache::default();
        let _ = scoped.screen_candidate(&frames, &report, opts)?;
        let res = scoped.screen_candidate(&frames, &report, candidate_options(fmt, vl, vp, w))?;
        assert_eq!(cache_hit(&res), Some(false));
    }
    Ok(())
}

#[test]
fn header_only_models_revalidate_and_defer_full_inference() -> TestResult<()> {
    let plaintext = build_session_relative_fixture()?.plaintext;
    let report = report_with_sessions(&[1, 2], &[3, 4]);
    let valid = source_framed_png_frames(&plaintext)?;
    let (mut cache, first, second) = warm_header_cache(&plaintext, false, &report)?;
    assert!(first.needs_full_inference());
    assert_eq!(
        d_bool(&first.details, "full_inference_deferred"),
        Some(true)
    );
    assert_eq!(
        second
            .details
            .get("assessment_scope")
            .and_then(Value::as_str),
        Some("cached_partial_models")
    );
    assert_eq!(
        d_bool(&second.details, "full_inference_deferred"),
        Some(true)
    );

    // Cached header templates rebind before revalidating the valid payload under a tight budget
    let plan = cache.header_plans.values().next().ok_or("header plan")?;
    let inputs: Vec<_> = valid.iter().map(|f| RecordInput::new(&f.bytes)).collect();
    let bound = plan.assembly_plan.bind(&inputs)?;
    let models = plan.assembly_plan.model_count();
    assert!(models > 0);
    assert!((0..models).all(|i| bound.model_status(i) == Some(RecordAssemblyModelStatus::Ready)));
    let work_limit = 16 * 1024;
    let validated = cache.screen_candidate(&valid, &report, png_opts(work_limit))?;
    assert_fresh_cached_artifact_validation(&validated, &plaintext, work_limit)
}

#[test]
fn nested_preserved_header_cold_and_deferred_full_inference() -> TestResult<()> {
    let plaintext = build_session_relative_fixture()?.plaintext;
    let report = report_with_sessions(&[1, 2], &[3, 4]);
    let valid = build_png_frames(&plaintext, 3, preserved_outer_inner_record)?;
    let opts = png_opts(LARGE_WORK);

    // Cold candidate with a full schema plan cache runs complete-input inference
    let mut cold = SchemaPlanCache::default();
    let empty = Arc::new(SchemaPlan {
        alternatives: Vec::new(),
        observation_work_bytes: 0,
        details: Value::Null,
        work_limited: false,
        has_unassigned_family_messages: false,
        family_search_complete: true,
        assessment_scope: SchemaOffsetScope::CompleteInput,
        producer_rule: None,
    });
    for w in 0..MAX_CACHED_SCHEMA_PLANS {
        let key = schema_layout_key(
            &valid,
            &report,
            opts.parser_format,
            opts.artifact_policy,
            opts.schema_limits,
            w,
        )?;
        cold.plans.insert(key, Arc::clone(&empty));
    }
    assert_eq!(cold.plans.len(), MAX_CACHED_SCHEMA_PLANS);
    let cold_res = cold.screen_candidate(&valid, &report, opts)?;
    assert_eq!(cold_res.status, GateStatus::ArtifactValidated);
    assert_eq!(cold_res.assessment_scope, SchemaOffsetScope::CompleteInput);
    assert_eq!(fallback_tried(&cold_res), Some(true));
    assert!(cold.header_plans.is_empty());

    // Nested schema reconstructs the PNG, and deferred full inference validates after preserved headers
    let schema = make_schema((0, 1), (3, 1), (4, 1, ByteOrder::BigEndian), 5);
    let parsed: Vec<_> = valid
        .iter()
        .map(|f| parse_records(&f.bytes, &schema))
        .collect::<Result<_, _>>()?;
    let inputs: Vec<_> = valid
        .iter()
        .zip(&parsed)
        .map(|(f, p)| RecordAssemblyInput::new(&f.bytes, p))
        .collect();
    let asm = assemble_record_groups_from_inputs(&inputs, RecordLimits::default())?;
    assert!(
        asm.report()
            .groups
            .iter()
            .any(|g| g.candidate_bytes() == plaintext)
    );

    let _ = warm_header_cache(&plaintext, true, &report)?;
    let fb = SchemaPlanCache::screen_full_inference(&valid, &report, opts)?;
    assert_eq!(fb.status, GateStatus::ArtifactValidated);
    assert!(!fb.needs_full_inference());
    let acc = fb.accepted_schema.as_ref().ok_or("no accepted schema")?;
    assert!(acc.schema.sequence.offset >= 3 && acc.schema.length.offset >= 3);
    assert!(acc.schema.data_offset > 3);
    assert_eq!(d_bool(&fb.details, "full_inference_fallback"), Some(true));
    let sha = l2_workbench::sha256(&plaintext);
    assert_eq!(
        acc.artifact_receipt.output_sha256.as_deref(),
        Some(sha.as_str())
    );
    Ok(())
}

fn assert_fresh_cached_artifact_validation(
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

#[test]
fn exact_artifact_validation_uses_a_survivor_omitted_from_report_details() -> TestResult<()> {
    let plaintext = build_session_relative_fixture()?.plaintext;
    let frames = source_framed_png_frames(&plaintext)?;
    let mut limits = RecordSchemaProposalLimits::default();
    limits.discovery.max_survivors = 2;
    limits.max_field_offset = 10;
    let png = ArtifactValidationFormat::Png;
    let pol = ArtifactValidationPolicy::default();
    let sess_rep = report_with_sessions(&[1, 2], &[3, 4]);
    let plan = build_schema_plan(&frames, &sess_rep, limits, LARGE_WORK, png, pol, None)?;
    let alt = plan
        .alternatives
        .iter()
        .find(|a| {
            a.observed
                .as_ref()
                .is_some_and(|o| o.exact_artifact_matches > 0)
        })
        .ok_or("no observed schema validated PNG")?;
    let report = alt.discovery_report.as_ref().ok_or("discovery report")?;
    let obs = alt.observed.as_ref().ok_or("observer")?;
    let ord = obs.exact_artifact_survivor_ordinal.ok_or("ordinal")?;
    assert!(ord > report.surviving.len() && report.omitted_survivors > 0);

    let gate = screen_with_schema_plan(&frames, png, pol, LARGE_WORK, None, &plan, false)?;
    assert_eq!(gate.status, GateStatus::ArtifactValidated);
    assert_eq!(gate.work_limited_at, None);
    assert!(gate.work_bytes <= LARGE_WORK);
    let alts = gate
        .details
        .get("schema_alternatives")
        .and_then(Value::as_array)
        .ok_or("alts")?;
    let retained = u64::try_from(report.surviving.len())?;
    assert!(alts.iter().any(|a| {
        d_u64(a, "artifact_validating_survivor_ordinal").is_some_and(|o| o > retained)
            && d_u64(a, "omitted_schema_survivors").is_some_and(|o| o > 0)
    }));
    Ok(())
}

#[test]
fn exact_artifact_validation_applies_surviving_schema_to_omitted_eligible_frames() -> TestResult<()>
{
    let plaintext = build_session_relative_fixture()?.plaintext;
    let mut rem: Vec<_> = source_framed_png_frames(&plaintext)?
        .into_iter()
        .map(Some)
        .collect();
    let mut frames = Vec::with_capacity(9);
    for i in [0_usize, 4, 1, 5, 2, 6, 3, 7] {
        frames.push(rem.get_mut(i).and_then(Option::take).ok_or("frame")?);
    }
    let src = frames.first().ok_or("no frames")?;
    frames.push(late_frame(src, &source_framed_record(8, &[])?)?);

    let eval = observe_with_one_omitted_frame(&frames, RecordSchemaProposalLimits::default())?;
    assert_eq!((eval.exact_artifact_matches, eval.pending), (1, false));
    let acc = eval.accepted_schema.as_ref().ok_or("handoff")?;
    assert_eq!(acc.artifact_receipt.output_length, Some(plaintext.len()));
    assert!(acc.artifact_receipt.output_sha256.is_some());
    assert_eq!(acc.frame_indices, (0..frames.len()).collect::<Vec<_>>());
    assert_eq!(acc.frame_identities.len(), frames.len());
    for (idx, (id, f)) in acc.frame_identities.iter().zip(&frames).enumerate() {
        assert_eq!(
            (id.frame_index, id.input_node_id, id.context.session),
            (idx, f.input_node_id, f.context.session)
        );
        assert_eq!(
            (id.session_order, id.stream_offset, id.frame_byte_length),
            (f.session_order, f.stream_offset, f.bytes.len())
        );
        assert_eq!(id.frame_bytes_sha256, l2_workbench::sha256(&f.bytes));
    }
    Ok(())
}

#[test]
fn omitted_frame_conflicts_and_aggregate_budgets_block_validation() -> TestResult<()> {
    let plaintext = build_session_relative_fixture()?.plaintext;
    let mut frames = source_framed_png_frames(&plaintext)?;
    let src = frames.first().ok_or("no frames")?;

    // Conflicting declared length on an omitted frame prevents sampled validation
    let mut late = late_frame(src, &src.bytes)?;
    late.bytes
        .get_mut(7..9)
        .ok_or("len")?
        .copy_from_slice(&u16::MAX.to_le_bytes());
    late.transformed_output_sha256 = l2_workbench::sha256(&late.bytes);
    frames.push(late);
    let ceval = observe_with_one_omitted_frame(&frames, RecordSchemaProposalLimits::default())?;
    assert_eq!(ceval.exact_artifact_matches, 0);
    assert!(ceval.pending || !ceval.survives);

    // Aggregate record, metadata, and output budgets each keep full application pending
    frames.pop();
    let f0 = frames.first().ok_or("no frames")?;
    frames.push(late_frame(f0, &source_framed_record(8, &[])?)?);
    let def = RecordSchemaProposalLimits::default();
    let f0_bytes = &frames.first().ok_or("no frames")?.bytes;
    let sample = parse_records_with_limits(
        f0_bytes,
        &source_record_schema(),
        def.discovery.record_limits,
    )?;
    let [mut rec, mut meta, mut out] = [def; 3];
    rec.discovery.record_limits.max_records = 8;
    meta.discovery.record_limits.max_report_bytes = sample.metadata_bytes().saturating_mul(8);
    out.discovery.record_limits.max_output_bytes = plaintext.len().saturating_sub(1);
    for lim in [rec, meta, out] {
        let eval = observe_with_one_omitted_frame(&frames, lim)?;
        assert_eq!((eval.exact_artifact_matches, eval.pending), (0, true));
    }
    Ok(())
}

fn observe_with_one_omitted_frame(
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

const fn make_schema(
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

const fn source_record_schema() -> RecordSchema {
    make_schema((3, 2), (5, 2), (7, 2, ByteOrder::LittleEndian), 10)
}

fn source_framed_png_frames(plaintext: &[u8]) -> TestResult<Vec<DecodedFrameOutput>> {
    build_png_frames(plaintext, 10, source_framed_record)
}

fn build_png_frames(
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

fn preserved_outer_inner_record(seq: u16, p: &[u8]) -> TestResult<Vec<u8>> {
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

fn replace_transformed_payloads(frames: &mut [DecodedFrameOutput], fill: u8) -> TestResult<()> {
    for f in frames {
        let p = f.bytes.get_mut(f.payload_range.start..).ok_or("range")?;
        p.fill(fill);
        f.transformed_output_sha256 = l2_workbench::sha256(p);
    }
    Ok(())
}

fn source_framed_record(seq: u16, p: &[u8]) -> TestResult<Vec<u8>> {
    let [l0, l1] = u16::try_from(p.len().checked_add(1).ok_or("record len")?)?.to_le_bytes();
    let [s0, s1] = seq.to_be_bytes();
    let hdr = [0x2d, b'I', b'D', s0, s1, l0, l1, 0x6e];
    let total = u16::try_from(hdr.len() + p.len())?.to_be_bytes();
    Ok([total.as_slice(), &hdr, p].concat())
}

fn length_prefixed_record(p: &[u8]) -> TestResult<Vec<u8>> {
    Ok([[0, u8::try_from(p.len())?].as_slice(), p].concat())
}

fn header_frame(hdr: &[u8], payload: &[u8]) -> TestResult<DecodedFrameOutput> {
    make_frame(1, 1, Some(hdr.len()), &[hdr, payload].concat())
}

fn make_frame(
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

fn late_frame(src: &DecodedFrameOutput, bytes: &[u8]) -> TestResult<DecodedFrameOutput> {
    let mut f = make_frame(100, src.context.session, src.preserved_header_end, bytes)?;
    f.context = src.context.clone();
    f.session_order = src.session_order;
    f.episode_node_id = src.episode_node_id;
    f.stream_offset = 10;
    Ok(f)
}

fn report_with_sessions(discovery: &[u64], heldout: &[u64]) -> RelationalTransformReport {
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

const fn candidate_options(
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

#[path = "record_gate_header_reuse.rs"]
mod header_model_reuse;
