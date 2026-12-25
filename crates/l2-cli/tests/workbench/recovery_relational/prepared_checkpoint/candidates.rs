use super::*;

#[test]
fn prepared_candidate_verification_work_scope_and_frame_tamper_checks() -> TestResult {
    let (fixture, mut frames, accepted) = candidate()?;
    // Valid candidate accepted
    check_candidate(
        &fixture,
        &fixture.correct,
        &[],
        &frames,
        Some(&accepted),
        WORK_LIMIT,
    )?;

    // Unavailable work & incompatible parser scope rejected
    assert!(check_candidate(&fixture, &fixture.correct, &[], &frames, Some(&accepted), 0).is_err());
    let mut each_rule = fixture.correct.clone();
    each_rule.parser_scope = RelationalParserScope::EachSession;
    assert!(
        check_candidate(
            &fixture,
            &each_rule,
            &[],
            &frames,
            Some(&accepted),
            WORK_LIMIT
        )
        .is_err()
    );

    // Tampered frame bytes & direction provenance rejected
    *frames
        .first_mut()
        .and_then(|f| f.bytes.first_mut())
        .ok_or("frame byte")? ^= 1;
    assert_invalid_checkpoint(&check_candidate(
        &fixture,
        &fixture.correct,
        &[],
        &frames,
        Some(&accepted),
        WORK_LIMIT,
    ));
    *frames
        .first_mut()
        .and_then(|f| f.bytes.first_mut())
        .ok_or("frame byte")? ^= 1;
    let first = frames.first_mut().ok_or("frame")?;
    first.direction_node_id = first.direction_node_id.checked_add(1).ok_or("overflow")?;
    assert_invalid_checkpoint(&check_candidate(
        &fixture,
        &fixture.correct,
        &[],
        &frames,
        Some(&accepted),
        WORK_LIMIT,
    ));
    Ok(())
}

#[test]
fn prepared_candidate_rejects_source_mutation_and_forged_receipt() -> TestResult {
    let (mut fixture, frames, mut accepted) = candidate()?;
    // Changed source sample & forged schema receipt rejected
    *fixture
        .messages
        .first_mut()
        .and_then(|m| m.bytes.get_mut(10))
        .ok_or("src byte")? ^= 1;
    assert!(
        check_candidate(
            &fixture,
            &fixture.correct,
            &[],
            &frames,
            Some(&accepted),
            WORK_LIMIT
        )
        .is_err()
    );
    *fixture
        .messages
        .first_mut()
        .and_then(|m| m.bytes.get_mut(10))
        .ok_or("src byte")? ^= 1;
    accepted.artifact_receipt.output_sha256 = Some("0".repeat(64));
    assert!(
        check_candidate(
            &fixture,
            &fixture.correct,
            &[],
            &frames,
            Some(&accepted),
            WORK_LIMIT
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn prepared_candidate_rejects_a_forged_aggregate_output() -> TestResult {
    let (fixture, frames, accepted) = candidate()?;
    let samples = fixture.samples();
    let session = fixture.sessions.first().ok_or("session")?;
    let selected: Vec<_> = samples
        .iter()
        .filter(|s| s.context.session == session.session)
        .cloned()
        .collect();
    let output = apply_relational_transform_rule(
        &selected,
        &fixture.correct,
        RelationalTransformLimits::default(),
        WORK_LIMIT,
    )?;
    let saved = AppliedOutput {
        candidate_index: 0,
        sha256: sha256(&output.bytes),
        parser_format: ArtifactValidationFormat::Png,
        session_ids: vec![output.session.session],
        session_orders: vec![output.session_order],
        seed_samples: vec![output.seed_sample],
        value: output,
    };
    assert!(
        check_candidate(
            &fixture,
            &fixture.correct,
            &[saved],
            &frames,
            Some(&accepted),
            WORK_LIMIT
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn prepared_candidate_accepts_a_real_across_session_aggregate() -> TestResult {
    let mut fixture = Fixture::new()?;
    let mut rule = fixture.correct.clone();
    rule.parser_format = ArtifactValidationFormat::Der;
    let outputs = session_outputs(&fixture, &rule)?;
    let total = outputs
        .iter()
        .try_fold(0_usize, |sum, o| sum.checked_add(o.bytes.len()))
        .ok_or("overflow")?;
    let target = der_target(total)?;
    retarget_payloads(&mut fixture, &outputs, &target)?;
    let replayed = session_outputs(&fixture, &rule)?;
    let mut saved = saved_aggregate(&replayed, target)?;
    check_candidate(
        &fixture,
        &rule,
        std::slice::from_ref(&saved),
        &[],
        None,
        WORK_LIMIT,
    )?;
    *saved.value.bytes.last_mut().ok_or("empty")? ^= 1;
    assert!(check_candidate(&fixture, &rule, &[saved], &[], None, WORK_LIMIT).is_err());
    Ok(())
}

#[test]
fn evicted_positive_schema_is_replayed_from_its_report_receipt() -> TestResult {
    let (fixture, _, accepted) = candidate()?;
    let (samples, stored) = (fixture.samples(), fixture.stored());
    let memory = MemoryBudget::new(256 * 1024 * 1024);
    let mut work = RelationalRestoreBudget::new(WORK_LIMIT, 100_000);
    let mut ctx = fixture.restore_context(
        &samples,
        &stored,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    );

    let mut positive = json!({
        "candidate_index":0,"artifact_validated":true,"structurally_supported":false,
        "accepted_record_schema":super::super::application::accepted_record_schema_json(&accepted),
    });
    verify_candidate(
        reported_candidate(&fixture.correct, &positive, None),
        &mut ctx,
    )?;

    let structural = json!({"candidate_index":0,"artifact_validated":false,"structurally_supported":true,"accepted_record_schema":null});
    assert!(
        verify_candidate(
            reported_candidate(&fixture.correct, &structural, None),
            &mut ctx
        )
        .is_err()
    );
    let forged_witness: StructuralEvidence =
        serde_json::from_value(json!({"witnesses":[],"family_selectors":[]}))?;
    assert!(
        verify_candidate(
            reported_candidate(&fixture.correct, &structural, Some(&forged_witness)),
            &mut ctx
        )
        .is_err()
    );

    *positive
        .pointer_mut("/accepted_record_schema/artifact_receipt/output_sha256")
        .ok_or("digest")? = json!("0".repeat(64));
    assert!(
        verify_candidate(
            reported_candidate(&fixture.correct, &positive, None),
            &mut ctx
        )
        .is_err()
    );
    Ok(())
}
