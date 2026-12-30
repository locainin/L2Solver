use super::*;

pub(super) const WORK_LIMIT: usize = 64 * 1024 * 1024;
pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) type ReportMutator = Box<dyn FnOnce(&mut Value) -> TestResult>;

pub(super) fn assert_invalid_checkpoint<T>(res: &Result<T, RecoveryExecutionError>) {
    assert!(matches!(
        res,
        Err(RecoveryExecutionError::Coordinator(
            RecoveryError::InvalidCheckpoint
        ))
    ));
}

pub(super) fn candidate() -> TestResult<(Fixture, Vec<DecodedFrameOutput>, AcceptedRecordSchema)> {
    let fixture = Fixture::new()?;
    let frames = replay_frozen_frames(
        &fixture.samples(),
        &fixture.stored(),
        &fixture.sessions,
        &fixture.correct,
        WORK_LIMIT,
    )?;
    let mut cache = SchemaPlanCache::default();
    let accepted = cache
        .screen_candidate(
            &frames,
            &fixture.report,
            SchemaCandidateOptions {
                parser_format: ArtifactValidationFormat::Png,
                schema_limits: RecordSchemaProposalLimits::default(),
                artifact_policy: ArtifactValidationPolicy::default(),
                work_limit: WORK_LIMIT,
                job: None,
                producer_rule: Some(&fixture.correct),
                structural_admission: None,
            },
        )?
        .accepted_schema
        .ok_or("fixture did not produce a verified record schema")?;
    Ok((fixture, frames, accepted))
}

pub(super) fn check_candidate(
    fixture: &Fixture,
    rule: &RelationalTransformRule,
    outputs: &[AppliedOutput],
    frames: &[DecodedFrameOutput],
    accepted: Option<&AcceptedRecordSchema>,
    work_limit: usize,
) -> Result<(), RecoveryExecutionError> {
    let (samples, stored) = (fixture.samples(), fixture.stored());
    let memory = MemoryBudget::new(256 * 1024 * 1024);
    let mut work = RelationalRestoreBudget::new(work_limit, 100_000);
    let mut ctx = fixture.restore_context(
        &samples,
        &stored,
        RecordSchemaProposalLimits::default(),
        &memory,
        &mut work,
    );
    verify_candidate(
        CandidateVerification {
            candidate_index: 0,
            rule,
            saved_outputs: outputs,
            saved_frames: frames,
            accepted_schema: accepted,
            structural_evidence: None,
            reported: None,
            reported_evidence: None,
            reported_aggregate: None,
        },
        &mut ctx,
    )
}

pub(super) fn reported_candidate<'a>(
    rule: &'a RelationalTransformRule,
    evidence: &'a Value,
    structural: Option<&'a StructuralEvidence>,
) -> CandidateVerification<'a> {
    CandidateVerification {
        candidate_index: 0,
        rule,
        saved_outputs: &[],
        saved_frames: &[],
        accepted_schema: None,
        structural_evidence: structural,
        reported: None,
        reported_evidence: Some(evidence),
        reported_aggregate: None,
    }
}

pub(super) fn session_outputs(
    fixture: &Fixture,
    rule: &RelationalTransformRule,
) -> TestResult<Vec<RelationalAppliedOutput>> {
    let samples = fixture.samples();
    let mut outputs = Vec::new();
    for s in fixture
        .report
        .discovery_sessions
        .iter()
        .chain(&fixture.report.heldout_sessions)
    {
        let sel: Vec<_> = samples
            .iter()
            .filter(|m| {
                m.context.source == s.source
                    && m.context.scope == s.scope
                    && m.context.session == s.session
            })
            .cloned()
            .collect();
        outputs.push(apply_relational_transform_rule(
            &sel,
            rule,
            RelationalTransformLimits::default(),
            WORK_LIMIT,
        )?);
    }
    outputs.sort_unstable_by_key(|o| o.session_order);
    Ok(outputs)
}

pub(super) fn der_target(total: usize) -> TestResult<Vec<u8>> {
    let mut target = vec![0_u8; total];
    *target.first_mut().ok_or("tag")? = 0x04;
    if total <= 129 {
        *target.get_mut(1).ok_or("len")? = u8::try_from(total.checked_sub(2).ok_or("short")?)?;
    } else if (131..=258).contains(&total) {
        *target.get_mut(1).ok_or("len")? = 0x81;
        *target.get_mut(2).ok_or("len")? = u8::try_from(total - 3)?;
    } else {
        if total == 130 {
            return Err("fixture size cannot encode a canonical DER octet string".into());
        }
        *target.get_mut(1).ok_or("len")? = 0x82;
        target
            .get_mut(2..4)
            .ok_or("len")?
            .copy_from_slice(&u16::try_from(total.checked_sub(4).ok_or("short")?)?.to_be_bytes());
    }
    Ok(target)
}

pub(super) fn retarget_payloads(
    fixture: &mut Fixture,
    outputs: &[RelationalAppliedOutput],
    target: &[u8],
) -> TestResult {
    let mut offset = 0_usize;
    for output in outputs {
        for m in &output.payload_mappings {
            let msg = fixture
                .messages
                .iter_mut()
                .find(|x| x.sample == m.sample)
                .ok_or("source")?;
            let src = msg
                .bytes
                .get_mut(m.source_range.start..m.source_range.end)
                .ok_or("src range")?;
            let dec = output
                .bytes
                .get(m.output_range.start..m.output_range.end)
                .ok_or("out range")?;
            let start = offset.checked_add(m.output_range.start).ok_or("overflow")?;
            let end = offset.checked_add(m.output_range.end).ok_or("overflow")?;
            for ((b, prev), des) in src
                .iter_mut()
                .zip(dec)
                .zip(target.get(start..end).ok_or("target")?)
            {
                *b ^= prev ^ des;
            }
        }
        offset = offset.checked_add(output.bytes.len()).ok_or("offset")?;
    }
    Ok(())
}

pub(super) fn saved_aggregate(
    replayed: &[RelationalAppliedOutput],
    target: Vec<u8>,
) -> TestResult<AppliedOutput> {
    let total = target.len();
    let first = replayed.first().ok_or("session output")?;
    let (mut mappings, mut offset, mut work_bytes) = (Vec::new(), 0_usize, 0_usize);
    for out in replayed {
        for m in &out.payload_mappings {
            let mut m = m.clone();
            m.output_range.start = m.output_range.start.checked_add(offset).ok_or("overflow")?;
            m.output_range.end = m.output_range.end.checked_add(offset).ok_or("overflow")?;
            mappings.push(m);
        }
        offset = offset.checked_add(out.bytes.len()).ok_or("offset")?;
        work_bytes = work_bytes.checked_add(out.work_bytes).ok_or("work")?;
    }
    Ok(AppliedOutput {
        candidate_index: 0,
        sha256: sha256(&target),
        parser_format: ArtifactValidationFormat::Der,
        session_ids: replayed.iter().map(|o| o.session.session).collect(),
        session_orders: replayed.iter().map(|o| o.session_order).collect(),
        seed_samples: replayed.iter().map(|o| o.seed_sample).collect(),
        value: RelationalAppliedOutput {
            session: first.session.clone(),
            session_order: first.session_order,
            seed_sample: first.seed_sample,
            payload_mappings: mappings,
            bytes: target,
            parser_validation_deferred: false,
            work_bytes: work_bytes.checked_add(total).ok_or("work")?,
        },
    })
}

pub(super) fn with_prepared(
    check: impl FnOnce(&mut Executor<'_>, &mut RelationalProgress) -> TestResult,
) -> TestResult {
    with_prepared_setup(2, None, check)
}

pub(super) fn with_prepared_setup(
    first_sessions: usize,
    remaining_work: Option<usize>,
    check: impl FnOnce(&mut Executor<'_>, &mut RelationalProgress) -> TestResult,
) -> TestResult {
    let mut case = l2_workbench::evidence::Case::new();
    let (k1, s1) = simple_cohort(&mut case, 1)?;
    let (k2, s2) = simple_cohort(&mut case, 2)?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    policy.relational_transform_plan.parser_scope = RelationalParserScope::AcrossSessions;
    policy.relational_transform_plan.limits.max_candidates = 4;
    policy
        .relational_transform_plan
        .limits
        .max_locator_candidates = 16;
    policy.relational_transform_plan.limits.max_work_bytes = 8_192;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let s1 = s1.get(..first_sessions).ok_or("first sessions")?;
    add_cohort_views(&mut executor, k1, s1, s1);
    add_cohort_views(&mut executor, k2, &s2, &s2);
    assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
    let cid = executor.coordinator.peek_next_id().ok_or("candidate")?;
    let first = executor
        .relational_discoveries
        .get(&cid)
        .and_then(|v| v.first())
        .ok_or("first")?
        .clone();
    let second = executor
        .relational_discoveries
        .values()
        .flatten()
        .find(|c| c != &&first)
        .ok_or("second")?
        .clone();
    executor
        .relational_discoveries
        .insert(cid, vec![first.clone(), second]);
    if let Some(rem) = remaining_work {
        let charge = executor
            .coordinator
            .remaining_work_bytes()
            .checked_sub(rem)
            .ok_or("charge")?;
        assert_eq!(
            executor.coordinator.charge_case_work(charge),
            BudgetCheck::WithinBudget
        );
    }
    let (_, base_plan) = executor.relational_task_plan(cid)?;
    let mut remaining = executor.coordinator.remaining_work_bytes();
    let cohort = search::prepare_cohort(&executor, first, &base_plan, &mut remaining, None)?;
    let mut progress = RelationalProgress {
        candidate_id: cid,
        next_context: 1,
        work_remaining: remaining,
        prepared: vec![cohort],
        active: Some(super::super::checkpoint::Boundary::Search(ActiveSearch {
            cursor: vec![1],
            gate: vec![1],
            history: Vec::new(),
            candidates_examined: 0,
            _memory: Vec::new(),
        })),
    };
    check(&mut executor, &mut progress)
}

pub(super) fn check_prepared(
    executor: &Executor<'_>,
    progress: &RelationalProgress,
    work_bytes: usize,
) -> Result<(), RecoveryExecutionError> {
    let memory = MemoryBudget::new(256 * 1024 * 1024);
    let mut work = RelationalRestoreBudget::new(work_bytes, 100_000);
    validate_prepared(
        executor,
        progress,
        &memory,
        &mut work,
        CHECKPOINT_LIMIT,
        PLAN_WORKSPACE_LIMIT,
    )
}

pub(super) fn first_prepared_mut(
    progress: &mut RelationalProgress,
) -> TestResult<&mut PreparedRelationalCohort> {
    progress
        .prepared
        .first_mut()
        .ok_or_else(|| "missing prepared cohort".into())
}
