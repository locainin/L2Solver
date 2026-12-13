use super::{
    AppliedOutput, DecodedFrameOutput, PreparedRelationalCohort, RelationalLane,
    checkpoint::{
        ActiveSearch, RelationalProgress,
        prepared::{CandidateVerification, validate_prepared, verify_candidate},
    },
    gate_checkpoint_tests::{CHECKPOINT_LIMIT, Fixture, PLAN_WORKSPACE_LIMIT},
    materialization_tests::replay_frozen_frames,
    record_gate::{
        AcceptedRecordSchema, SchemaCandidateOptions, SchemaPlanCache, StructuralEvidence,
    },
    scheduler_tests::{add_cohort_views, simple_cohort},
    search,
};
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{
        Executor, RecoveryExecutionError, RecoveryPlan,
        execution_state::{SchedulerCursor, SchedulerPhase},
        normal_policy,
        resume::RecoveryResume,
        test_support,
    },
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::{
        MemoryBudget,
        cache::{Cache, SourceIdentity, StageKey},
    },
    protocol::{
        RecordSchemaProposalLimits, RelationalAppliedOutput, RelationalParserScope,
        RelationalRestoreBudget, RelationalTransformLimits, RelationalTransformRule,
        apply_relational_transform_rule,
    },
    recovery::{BudgetCheck, RecoveryError},
    sha256,
};
use serde_json::{Value, json};
use std::error::Error;

const WORK_LIMIT: usize = 64 * 1024 * 1024;
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

type ReportMutator = Box<dyn FnOnce(&mut Value) -> TestResult>;

fn assert_invalid_checkpoint<T>(res: &Result<T, RecoveryExecutionError>) {
    assert!(matches!(
        res,
        Err(RecoveryExecutionError::Coordinator(
            RecoveryError::InvalidCheckpoint
        ))
    ));
}

fn candidate() -> TestResult<(Fixture, Vec<DecodedFrameOutput>, AcceptedRecordSchema)> {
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

fn check_candidate(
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

fn reported_candidate<'a>(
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

fn session_outputs(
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

fn der_target(total: usize) -> TestResult<Vec<u8>> {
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

fn retarget_payloads(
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

fn saved_aggregate(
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
        "accepted_record_schema":super::application::accepted_record_schema_json(&accepted),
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

fn with_prepared(
    check: impl FnOnce(&mut Executor<'_>, &mut RelationalProgress) -> TestResult,
) -> TestResult {
    with_prepared_setup(2, None, check)
}

fn with_prepared_setup(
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
        active: Some(ActiveSearch {
            cursor: vec![1],
            gate: vec![1],
            history: Vec::new(),
            candidates_examined: 0,
            _memory: Vec::new(),
        }),
    };
    check(&mut executor, &mut progress)
}

fn check_prepared(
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

fn first_prepared_mut(
    progress: &mut RelationalProgress,
) -> TestResult<&mut PreparedRelationalCohort> {
    progress
        .prepared
        .first_mut()
        .ok_or_else(|| "missing prepared cohort".into())
}

#[test]
fn completed_cohort_preflight_and_zero_work_checkpoints() -> TestResult {
    with_prepared(|e, p| {
        check_prepared(e, p, WORK_LIMIT)?;
        assert!(check_prepared(e, p, 0).is_err());
        let mem = MemoryBudget::new(256 * 1024 * 1024);
        let mut work = RelationalRestoreBudget::new(WORK_LIMIT, 100_000);
        assert!(validate_prepared(e, p, &mem, &mut work, CHECKPOINT_LIMIT, 1).is_err());
        Ok(())
    })?;
    for (sessions, remaining, expected_reason) in [
        (1, None, None),
        (2, Some(9), Some("coordinator_work_limit")),
    ] {
        with_prepared_setup(sessions, remaining, |e, p| {
            if let Some(reason) = expected_reason {
                assert_eq!(first_prepared_mut(p)?.reason.as_deref(), Some(reason));
            }
            check_prepared(e, p, WORK_LIMIT)?;
            let tampered = p.work_remaining.checked_sub(1).ok_or("tamper")?;
            p.work_remaining = tampered;
            first_prepared_mut(p)?.work_bytes_remaining = tampered;
            assert!(check_prepared(e, p, WORK_LIMIT).is_err());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn completed_cohort_rejects_corrupt_forged_and_boundary_mutations() -> TestResult {
    with_prepared(|e, p| {
        let original = first_prepared_mut(p)?.report_bytes.clone();

        // Corrupt JSON, forged remaining work, duplicate keys, swapped partitions, published rule, missing active boundary
        first_prepared_mut(p)?.report_bytes = b"{broken".to_vec();
        assert_invalid_checkpoint(&check_prepared(e, p, WORK_LIMIT));
        first_prepared_mut(p)?.report_bytes = original.clone();

        let duplicate = std::str::from_utf8(&original)?.replacen(
            "\"uniqueness_established\":false",
            "\"uniqueness_established\":true,\"uniqueness_established\":false",
            1,
        );
        assert_ne!(duplicate.as_bytes(), original.as_slice());
        first_prepared_mut(p)?.report_bytes = duplicate.into_bytes();
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.report_bytes = original.clone();

        let mutations: Vec<ReportMutator> = vec![
            Box::new(|r| {
                *r.pointer_mut("/output_application/uniqueness_established")
                    .ok_or("u")? = json!(true);
                Ok(())
            }),
            Box::new(|r| {
                *r.pointer_mut("/prefix_probe_work_bytes").ok_or("p")? = json!(u64::MAX);
                Ok(())
            }),
            Box::new(|r| {
                *r.pointer_mut("/output_application/supported_rules")
                    .ok_or("s")? = json!(u64::MAX);
                Ok(())
            }),
            Box::new(|r| {
                r.get_mut("aggregate_parser_checks")
                    .and_then(Value::as_array_mut)
                    .ok_or("a")?
                    .push(json!({"accepted":false,"parser_work_bytes":u64::MAX}));
                Ok(())
            }),
            Box::new(|r| {
                r.get_mut("application_evidence_checks").and_then(Value::as_array_mut).ok_or("e")?.push(json!({"candidate_index":0,"status":"pending","artifact_validated":"true","structurally_supported":false,"accepted_record_schema":null}));
                Ok(())
            }),
            Box::new(|r| {
                r.as_object_mut().ok_or("obj")?.insert(
                    "all_candidates_independently_verified".to_owned(),
                    json!(true),
                );
                Ok(())
            }),
            Box::new(|r| {
                *r.get_mut("search_limits").ok_or("l")? = json!(["forged_limit"]);
                Ok(())
            }),
            Box::new(|r| {
                let d = r.get("discovery_sessions").cloned().ok_or("d")?;
                let h = r.get("heldout_sessions").cloned().ok_or("h")?;
                let obj = r.as_object_mut().ok_or("obj")?;
                obj.insert("discovery_sessions".to_owned(), h);
                obj.insert("heldout_sessions".to_owned(), d);
                Ok(())
            }),
        ];
        for mutate in mutations {
            let mut report: Value = serde_json::from_slice(&original)?;
            mutate(&mut report)?;
            first_prepared_mut(p)?.report_bytes = serde_json::to_vec(&report)?;
            assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        }
        first_prepared_mut(p)?.report_bytes = original;

        let orig_work =
            std::mem::replace(&mut first_prepared_mut(p)?.work_bytes_remaining, usize::MAX);
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.work_bytes_remaining = orig_work;

        first_prepared_mut(p)?
            .published_rules
            .push(Fixture::new()?.correct);
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.published_rules.clear();

        p.active = None;
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        Ok(())
    })
}

#[test]
fn live_restore_checks_completed_report_before_active_cursor() -> TestResult {
    with_prepared(|executor, progress| {
        let correct_report = std::mem::replace(
            &mut first_prepared_mut(progress)?.report_bytes,
            b"{broken".to_vec(),
        );
        let cid = progress.candidate_id;
        let saved = std::mem::replace(
            progress,
            RelationalProgress {
                candidate_id: cid,
                next_context: 0,
                work_remaining: 0,
                prepared: Vec::new(),
                active: None,
            },
        );
        let mut cursor = SchedulerCursor::default();
        cursor.phase = SchedulerPhase::Running;
        cursor.begun_relational = Some(cid);
        cursor.active_relational = Some(saved);
        cursor.restoration_pending = true;
        let dir = tempfile::tempdir()?;
        let options = RecoveryOptions {
            memory_limit: 256 * 1024 * 1024,
            ..RecoveryOptions::default()
        };
        let cache = Cache::open_at(
            dir.path().join("cache"),
            dir.path().join("state"),
            options.cache_max_bytes,
        )?;
        let source = SourceIdentity::from_sha256("c".repeat(64))?;
        let key = StageKey::new(
            "prepared_order",
            1,
            "prepared_order",
            &json!({}),
            &source,
            &[],
        )?;
        let mut lease = cache.lease(&key)?;
        let memory = MemoryBudget::new(256 * 1024 * 1024);
        let mut resume = RecoveryResume::new(&mut lease, &options, Some(&memory));

        assert_invalid_checkpoint(&super::checkpoint::prepare(
            executor,
            cid,
            &mut cursor,
            &mut resume,
        ));
        let prog = cursor
            .active_relational
            .as_mut()
            .ok_or("consumed progress")?;
        first_prepared_mut(prog)?.report_bytes = correct_report;
        assert!(matches!(
            super::checkpoint::prepare(executor, cid, &mut cursor, &mut resume),
            Err(RecoveryExecutionError::Operational { .. })
        ));
        Ok(())
    })
}
