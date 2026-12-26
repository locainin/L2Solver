use super::*;

#[test]
fn gate_replay_late_session_failure_charges_remaining_allowance() -> TestResult {
    let mut fixture = Fixture::new()?;
    let sessions: Vec<_> = fixture
        .report
        .discovery_sessions
        .iter()
        .chain(&fixture.report.heldout_sessions)
        .cloned()
        .collect();
    let first = sessions.first().ok_or("first")?.session;
    let later = sessions.get(1).ok_or("later")?.session;
    let first_samples: Vec<_> = fixture
        .samples()
        .into_iter()
        .filter(|s| s.context.session == first)
        .collect();
    l2_workbench::protocol::apply_relational_transform_rule(
        &first_samples,
        &fixture.correct,
        RelationalTransformLimits::default(),
        LEARNING_WORK,
    )?;
    drop(first_samples);
    for msg in fixture
        .messages
        .iter_mut()
        .filter(|m| m.context.session == later)
    {
        msg.bytes.fill(0);
    }
    let memory = budget();
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    let (samples, stored) = (fixture.samples(), fixture.stored());
    let mut ctx = fixture.restore_context(
        &samples,
        &stored,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    );
    assert!(
        super::super::record_gate::checkpoint::replay::replay(&fixture.correct, &mut ctx).is_err()
    );
    assert_eq!(work.remaining_verification_work_bytes(), 0);
    Ok(())
}

#[test]
fn gate_replay_charges_frame_lookup_and_order_vector_work() -> TestResult {
    let fixture = Fixture::new()?;
    let memory = budget();
    let (samples, stored) = (fixture.samples(), fixture.stored());
    let sessions: Vec<_> = fixture
        .report
        .discovery_sessions
        .iter()
        .chain(&fixture.report.heldout_sessions)
        .collect();
    let (mut baseline, mut mappings) = (0_usize, 0_usize);
    for s in &sessions {
        let sel: Vec<_> = samples
            .iter()
            .filter(|m| {
                m.context.source == s.source
                    && m.context.scope == s.scope
                    && m.context.session == s.session
            })
            .cloned()
            .collect();
        let out = l2_workbench::protocol::apply_relational_transform_rule(
            &sel,
            &fixture.correct,
            RelationalTransformLimits::default(),
            LEARNING_WORK,
        )?;
        baseline += samples.len()
            * (fixture.correct.seed_locator.marker.len()
                + fixture.correct.payload_locator.marker.len()
                + 4 * size_of::<usize>());
        baseline += out.work_bytes + out.bytes.len();
        mappings += out.payload_mappings.len();
    }
    let required = baseline
        + mappings * (samples.len() + stored.len()) * size_of::<u64>()
        + mappings * sessions.len() * size_of::<u64>();
    let mut work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    let mut ctx = fixture.restore_context(
        &samples,
        &stored,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    );
    super::super::record_gate::checkpoint::replay::replay(&fixture.correct, &mut ctx)?;
    assert!(work.verification_work_bytes() >= required);
    Ok(())
}

#[test]
fn restoring_header_plan_requires_work_and_rejects_duplicates() -> TestResult {
    let fixture = Fixture::new()?;
    let memory = budget();
    let limits = RecordSchemaProposalLimits::default();
    let desc = decoy_header_only_desc(&fixture, &memory, limits)?;

    // Requires work after producer replay
    let bytes = serde_json::to_vec(&desc)?;
    let (samples, stored) = (fixture.samples(), fixture.stored());
    let mut replay_work = RelationalRestoreBudget::new(LEARNING_WORK, 100_000);
    let mut replay_ctx =
        fixture.restore_context(&samples, &stored, limits, &memory, &mut replay_work);
    super::super::record_gate::checkpoint::replay::replay(&fixture.decoy, &mut replay_ctx)?;
    let mut work = RelationalRestoreBudget::new(
        bytes.len() * 2 + replay_work.verification_work_bytes(),
        100_000,
    );
    let err = fixture
        .restore_gate(&bytes, limits, &memory, &mut work)
        .err()
        .ok_or("ignored exhausted work")?;
    let mut src: Option<&(dyn Error + 'static)> = Some(&err);
    let mut work_limited = false;
    while let Some(e) = src {
        work_limited |= matches!(
            e.downcast_ref::<RelationalCursorError<std::convert::Infallible>>(),
            Some(RelationalCursorError::RestoreWorkLimit)
        );
        src = e.source();
    }
    assert!(
        work_limited,
        "header reconstruction must report exhausted verification allowance"
    );
    assert_eq!(work.remaining_verification_work_bytes(), 0);

    // Rejects duplicate header entry
    let original_header = desc
        .get("headers")
        .and_then(Value::as_array)
        .and_then(|h| h.first())
        .ok_or("header")?
        .clone();
    let mut duplicate = desc;
    duplicate
        .get_mut("headers")
        .and_then(Value::as_array_mut)
        .ok_or("headers")?
        .push(original_header);
    assert_invalid_header(&fixture, &memory, limits, &duplicate)
}

#[test]
fn restoring_header_plan_rejects_unadmitted_entry_exceeding_report_ceiling() -> TestResult {
    let fixture = Fixture::new()?;
    let memory = budget();
    let mut limits = RecordSchemaProposalLimits::default();
    let mut desc = decoy_header_only_desc(&fixture, &memory, limits)?;
    let original_header = desc
        .get("headers")
        .and_then(Value::as_array)
        .and_then(|h| h.first())
        .ok_or("header")?
        .clone();

    let key_bytes = usize::try_from(
        original_header
            .pointer("/key/retained_bytes")
            .and_then(Value::as_u64)
            .ok_or("key size")?,
    )?;
    let saved: l2_workbench::protocol::RecordAssemblyPlanDescription =
        serde_json::from_value(original_header.get("description").ok_or("plan")?.clone())?;
    let plan = saved.restore(
        limits.discovery.record_limits,
        CHECKPOINT_LIMIT,
        PLAN_WORKSPACE_LIMIT,
        &mut |_| Ok(()),
    )?;
    let ceiling = key_bytes
        .checked_add(plan.retained_bytes())
        .and_then(|b| b.checked_sub(1))
        .ok_or("ceiling")?;
    limits.discovery.record_limits.max_report_bytes = ceiling;
    let header = desc
        .get_mut("headers")
        .and_then(Value::as_array_mut)
        .and_then(|h| h.first_mut())
        .ok_or("header")?;
    *header
        .pointer_mut("/key/schema_limits/discovery/record_limits/max_report_bytes")
        .ok_or("key limit")? = json!(ceiling);
    *header
        .pointer_mut("/description/limits/max_report_bytes")
        .ok_or("plan limit")? = json!(ceiling);
    for model in header
        .pointer_mut("/description/models")
        .and_then(Value::as_array_mut)
        .ok_or("models")?
    {
        *model
            .pointer_mut("/limits/max_report_bytes")
            .ok_or("model limit")? = json!(ceiling);
    }
    assert_invalid_header(&fixture, &memory, limits, &desc)
}
