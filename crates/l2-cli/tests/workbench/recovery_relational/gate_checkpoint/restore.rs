use super::*;

#[test]
fn gate_checkpoint_version_and_size_limits() -> TestResult {
    let fixture = Fixture::new()?;
    let memory = budget();
    let (cache, _) = learn_decoy(&fixture, &memory)?;
    let limits = RecordSchemaProposalLimits::default()
        .discovery
        .record_limits;

    // Prior format rejected before replaying rules
    let mut desc = serde_json::to_value(cache.checkpoint_description(limits, CHECKPOINT_LIMIT)?)?;
    let version = desc.get_mut("version").ok_or("missing gate version")?;
    assert_eq!(*version, json!(3));
    *version = json!(2);
    let bytes = serde_json::to_vec(&desc)?;
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    assert!(
        fixture
            .restore_gate(
                &bytes,
                RecordSchemaProposalLimits::default(),
                &memory,
                &mut work
            )
            .is_err()
    );
    assert_eq!(work.verification_work_bytes(), bytes.len() * 2);

    // Typed size limit reported
    let Err(error) = cache.checkpoint_description(limits, 1) else {
        return Err("gate size limit was ignored".into());
    };
    assert_eq!(
        super::super::super::checkpoint::unavailable_reason(&error),
        Some(super::super::super::checkpoint::CheckpointUnavailable::SizeLimit),
    );
    Ok(())
}

#[test]
fn restored_gate_reuses_a_verified_decoy_plan_and_validates_the_artifact() -> TestResult {
    let fixture = Fixture::new()?;
    let memory = budget();
    let (mut original, decoy) = learn_decoy(&fixture, &memory)?;
    let correct = replay_frozen_frames(
        &fixture.samples(),
        &fixture.stored(),
        &fixture.sessions,
        &fixture.correct,
        LEARNING_WORK,
    )?;
    let limits = RecordSchemaProposalLimits::default()
        .discovery
        .record_limits;
    assert!(original.checkpoint_description(limits, 0).is_err());
    let encoded = encode_checkpoint(&original)?;
    assert!(encoded.len() <= CHECKPOINT_LIMIT);
    let mut work = RelationalRestoreBudget::new(RESTORE_WORK, 100_000);
    let mut restored = fixture.restore_gate(
        &encoded,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    )?;
    assert!(work.verification_work_bytes() > 0);

    let exp_decoy = original.screen_candidate(
        &decoy,
        &fixture.report,
        options(&fixture.decoy, LEARNING_WORK),
    )?;
    let act_decoy = restored.screen_candidate(
        &decoy,
        &fixture.report,
        options(&fixture.decoy, LEARNING_WORK),
    )?;
    assert_eq!(
        (act_decoy.status, act_decoy.work_bytes, &act_decoy.details),
        (exp_decoy.status, exp_decoy.work_bytes, &exp_decoy.details)
    );
    assert_eq!(
        act_decoy.details.get("schema_plan_cache_hit"),
        Some(&Value::Bool(true))
    );

    let exp = original.screen_candidate(
        &correct,
        &fixture.report,
        options(&fixture.correct, PROBE_WORK),
    )?;
    let act = restored.screen_candidate(
        &correct,
        &fixture.report,
        options(&fixture.correct, PROBE_WORK),
    )?;
    assert_eq!(
        (act.status, act.work_bytes, &act.details),
        (exp.status, exp.work_bytes, &exp.details)
    );
    let exp_s = exp.accepted_schema.ok_or("original accepted missing")?;
    let act_s = act.accepted_schema.ok_or("restored accepted missing")?;
    assert_eq!(
        (act_s.schema, act_s.frame_indices, act_s.artifact_receipt),
        (exp_s.schema, exp_s.frame_indices, exp_s.artifact_receipt)
    );
    Ok(())
}

#[test]
fn gate_checkpoint_rejects_a_changed_producer_source_and_forged_output_digest() -> TestResult {
    let mut fixture = Fixture::new()?;
    let memory = budget();
    let (cache, _) = learn_decoy(&fixture, &memory)?;
    let encoded = encode_checkpoint(&cache)?;

    *fixture
        .messages
        .first_mut()
        .and_then(|m| m.bytes.get_mut(10))
        .ok_or("seed byte")? ^= 1;
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    assert!(
        fixture
            .restore_gate(
                &encoded,
                RecordSchemaProposalLimits::default(),
                &memory,
                &mut work
            )
            .is_err()
    );

    *fixture
        .messages
        .first_mut()
        .and_then(|m| m.bytes.get_mut(10))
        .ok_or("seed byte")? ^= 1;
    let mut forged: Value = serde_json::from_slice(&encoded)?;
    *forged
        .pointer_mut("/plans/0/key/frames/0/transformed_output_sha256")
        .ok_or("digest")? = Value::String("0".repeat(64));
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    assert!(
        fixture
            .restore_gate(
                &serde_json::to_vec(&forged)?,
                RecordSchemaProposalLimits::default(),
                &memory,
                &mut work
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn a_gate_checkpoint_preserves_positive_cached_schema_evidence() -> TestResult {
    let fixture = Fixture::new()?;
    let frames = replay_frozen_frames(
        &fixture.samples(),
        &fixture.stored(),
        &fixture.sessions,
        &fixture.correct,
        LEARNING_WORK,
    )?;
    let mut cache = SchemaPlanCache::default();
    let accepted = cache.screen_candidate(
        &frames,
        &fixture.report,
        options(&fixture.correct, LEARNING_WORK),
    )?;
    assert_eq!(accepted.status, GateStatus::ArtifactValidated);
    let encoded = encode_checkpoint(&cache)?;
    let memory = budget();
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    let mut restored = fixture.restore_gate(
        &encoded,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    )?;

    let exp = cache.screen_candidate(
        &frames,
        &fixture.report,
        options(&fixture.correct, LEARNING_WORK),
    )?;
    let act = restored.screen_candidate(
        &frames,
        &fixture.report,
        options(&fixture.correct, LEARNING_WORK),
    )?;
    assert_eq!(
        (act.status, act.work_bytes, &act.details),
        (GateStatus::ArtifactValidated, exp.work_bytes, &exp.details)
    );
    assert_eq!(
        act.accepted_schema
            .ok_or("restored schema")?
            .artifact_receipt,
        exp.accepted_schema
            .ok_or("expected schema")?
            .artifact_receipt
    );
    assert!(memory.snapshot()?.used_bytes > 0);
    drop(restored);
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    // Forged cached positive schema receipt rejected
    let forged = forge_cached_schema_receipt(&encoded)?;
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    assert!(
        fixture
            .restore_gate(
                &forged,
                RecordSchemaProposalLimits::default(),
                &memory,
                &mut work
            )
            .is_err()
    );
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}
