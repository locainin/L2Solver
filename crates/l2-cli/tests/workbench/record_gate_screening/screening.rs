use super::*;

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
