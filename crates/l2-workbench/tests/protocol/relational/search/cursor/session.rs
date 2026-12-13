use super::{
    CHECKPOINT_LIMIT, Infallible, Job, RelationalCandidateEvaluation, RelationalParserScope,
    RelationalReplayHistory, RelationalSearchStep, RelationalTransformEvaluationOptions, SCOPE,
    TestResult, across_plan, ample_memory, borrow_samples, decode_assessment,
    encode_json_checkpoint, evaluate,
    infer_relational_transform_candidates_with_evaluator_and_history, pause_step,
    paused_checkpoint, rehash, restore_default, search_plan, synthetic_sessions, unlimited_restore,
};
use l2_workbench::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    job::{MemoryBudget, MemoryClass, admit_json},
    protocol::{
        Direction, RelationalCandidateEvaluationReport, RelationalCounterReset,
        RelationalCursorError, RelationalRecordSample, RelationalSearchSession,
        RelationalSessionId, RelationalTransformPlan, RelationalTransformRule,
    },
};

fn retained_candidates_plan() -> RelationalTransformPlan {
    across_plan(160, Some(6))
}

fn assert_synthetic_partition(discovery: &[RelationalSessionId], heldout: &[RelationalSessionId]) {
    assert_eq!(
        discovery.iter().map(|s| s.session).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        heldout.iter().map(|s| s.session).collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(
        discovery
            .iter()
            .chain(heldout)
            .all(|s| s.source == "synthetic-source" && s.scope == "synthetic-scope")
    );
}

fn assert_memory_denied_restore(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    bytes: &[u8],
    limit: u64,
) -> TestResult<()> {
    let memory = MemoryBudget::new(limit);
    let mut session = RelationalSearchSession::new(samples, plan, None, options, None)?;
    let mut decoded = 0;
    let result = session.restore_checkpoint(
        bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            decoded += 1;
            decode_assessment(context, candidate, outputs, value, work)
        },
    );
    assert!(matches!(result, Err(RelationalCursorError::Memory(_))));
    assert_eq!(decoded, 0);
    assert_eq!(memory.snapshot()?.used(MemoryClass::Executor), 0);
    Ok(())
}

fn baseline_report(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    job: &Job,
) -> TestResult<(
    RelationalCandidateEvaluationReport<usize>,
    Vec<RelationalTransformRule>,
)> {
    let mut history = RelationalReplayHistory::new(256 * 1024);
    let mut calls = Vec::new();
    let report = infer_relational_transform_candidates_with_evaluator_and_history(
        samples,
        plan,
        Some(job),
        options,
        Some(&mut history),
        |_, candidate, _, _| {
            calls.push(candidate.rule.clone());
            Ok::<_, Infallible>(evaluate(candidate))
        },
    )?;
    Ok((report, calls))
}

#[derive(Debug, Eq, PartialEq)]
enum Assessment {
    PartialGate,
    Invalid,
    Equivalent,
    Other(usize),
}

#[test]
fn paused_cursor_borrows_every_retained_assessment_in_candidate_order() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = retained_candidates_plan();
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
    )?;
    let mut calls = 0_usize;
    let mut paused = None;
    for _ in 0..128 {
        let step = session.step(paused.take(), 1, |_, _, _, _| {
            let ordinal = calls;
            calls += 1;
            let assessment = match ordinal {
                0 => Assessment::PartialGate,
                1 => Assessment::Invalid,
                2 | 3 => Assessment::Equivalent,
                _ => Assessment::Other(ordinal),
            };
            Ok::<_, Infallible>(RelationalCandidateEvaluation {
                priority: u8::from(ordinal < 6),
                work_bytes: 0,
                assessment,
            })
        })?;
        let RelationalSearchStep::Paused(cursor) = step else {
            return Err("fixture completed before exercising retained assessments".into());
        };
        paused = Some(cursor);
        if calls >= 9 {
            break;
        }
    }
    assert!(calls >= 9, "fixture did not exercise the retention limit");
    let cursor = paused.ok_or("fixture did not produce a paused cursor")?;
    let retained = cursor.assessments().collect::<Vec<_>>();
    assert_eq!(
        retained,
        [
            &Assessment::PartialGate,
            &Assessment::Invalid,
            &Assessment::Equivalent,
            &Assessment::Equivalent,
            &Assessment::Other(4),
            &Assessment::Other(5),
        ]
    );
    let first_eq = retained.get(2).ok_or("first equivalent missing")?;
    let second_eq = retained.get(3).ok_or("second equivalent missing")?;
    assert!(!std::ptr::eq(*first_eq, *second_eq));
    Ok(())
}

#[test]
fn cursor_partition_survives_rejected_step_and_restore() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = retained_candidates_plan();
    let options = RelationalTransformEvaluationOptions::default();
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    // A rejected slice leaves preparation available for a later attempt
    assert!(pause_step(&mut session, None, 0).is_err());

    let mut calls = 0;
    let mut expected = None;
    let RelationalSearchStep::Paused(cursor) =
        session.step(None, 1, |context, candidate, _, _| {
            calls += 1;
            assert_synthetic_partition(context.discovery_sessions, context.heldout_sessions);
            let partition = (
                context.discovery_sessions.to_vec(),
                context.heldout_sessions.to_vec(),
            );
            if let Some(prev) = &expected {
                assert_eq!(&partition, prev);
            } else {
                expected = Some(partition);
            }
            Ok::<_, Infallible>(evaluate(candidate))
        })?
    else {
        return Err("fixture did not pause".into());
    };
    assert!(calls > 0, "fixture did not evaluate a candidate");
    let expected = expected.ok_or("fixture did not supply a partition")?;
    assert_eq!(
        cursor.session_partition(),
        (expected.0.as_slice(), expected.1.as_slice())
    );

    let memory = ample_memory();
    let (bytes, _encoded_lease) =
        encode_json_checkpoint(&session, &cursor, CHECKPOINT_LIMIT, &memory)?;
    drop((cursor, session));

    let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut invalid: serde_json::Value = serde_json::from_slice(&bytes)?;
    *invalid
        .pointer_mut("/payload/search/work_bytes")
        .ok_or("missing saved work")? = serde_json::json!(plan.limits.max_work_bytes + 1);
    assert!(restore_default(&mut restored, &rehash(invalid)?, &memory).is_err());
    let (cursor, _restored_lease) = restore_default(&mut restored, &bytes, &memory)?;
    assert_eq!(
        cursor.session_partition(),
        (expected.0.as_slice(), expected.1.as_slice())
    );
    Ok(())
}

#[test]
fn restored_assessments_receive_the_validated_session_partition_and_remaining_work()
-> TestResult<()> {
    let (records, plan, options, bytes, _encoded_lease) = paused_checkpoint(
        retained_candidates_plan(),
        RelationalTransformEvaluationOptions::default(),
        32,
        false,
    )?;
    let samples = borrow_samples(&records)?;
    let document: serde_json::Value = serde_json::from_slice(&bytes)?;
    let saved_work = usize::try_from(
        document
            .pointer("/payload/search/work_bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or("missing saved search work")?,
    )?;

    let memory = ample_memory();
    let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut calls = 0;
    let mut decoded = Vec::new();
    let (cursor, _lease) = restored.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            calls += 1;
            assert_synthetic_partition(context.discovery_sessions, context.heldout_sessions);
            assert_eq!(
                context.work_bytes_remaining,
                plan.limits.max_work_bytes - saved_work
            );
            let assessment = decode_assessment(context, candidate, outputs, value, work)?;
            decoded.push(assessment);
            Ok(assessment)
        },
    )?;
    assert!(calls > 0, "fixture had no retained assessments");
    assert_eq!(cursor.assessments().copied().collect::<Vec<_>>(), decoded);
    Ok(())
}

#[test]
fn restored_empty_cursor_exposes_the_validated_session_partition() -> TestResult<()> {
    let mut records = synthetic_sessions(false)?;
    for (_, _, bytes) in &mut records {
        // Short decoys would fit in the final counter block
        bytes.resize(64, 0x77);
    }
    let samples = borrow_samples(&records)?;
    let mut plan = retained_candidates_plan();
    // A one-byte counter starting at its maximum cannot process these long sessions
    plan.counter_widths = vec![CounterWidth::OneByte];
    plan.initial_counters = vec![u64::from(u8::MAX)];
    plan.counter_resets = vec![RelationalCounterReset::Continuous];
    plan.limits.max_locator_offset = 1;
    let options = RelationalTransformEvaluationOptions::default();
    let mut original = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut evaluated = 0;
    let RelationalSearchStep::Paused(cursor) = original.step(None, 1, |_, candidate, _, _| {
        evaluated += 1;
        Ok::<_, Infallible>(evaluate(candidate))
    })?
    else {
        return Err("empty fixture did not pause".into());
    };
    assert_eq!((evaluated, cursor.assessments().count()), (0, 0));
    let memory = ample_memory();
    let (bytes, _encoded_lease) =
        encode_json_checkpoint(&original, &cursor, CHECKPOINT_LIMIT, &memory)?;
    let envelope: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        envelope
            .pointer("/payload/search/candidates")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    drop((cursor, original));

    let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut decoded = 0;
    let (cursor, _lease) = restored.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            decoded += 1;
            decode_assessment(context, candidate, outputs, value, work)
        },
    )?;
    assert_eq!((decoded, cursor.assessments().count()), (0, 0));
    let (discovery, heldout) = cursor.session_partition();
    assert_synthetic_partition(discovery, heldout);
    Ok(())
}

#[test]
fn live_slices_reuse_preparation_and_restart_preserves_the_same_search() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = retained_candidates_plan();
    let options = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: 8 * 1024,
    };
    let baseline_job = Job::new("whole search").work_scope(SCOPE)?;
    let (baseline, baseline_calls) = baseline_report(&samples, &plan, options, &baseline_job)?;

    let resumed_job = Job::new("sliced search").work_scope(SCOPE)?;
    let mut history = RelationalReplayHistory::new(256 * 1024);
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        Some(&resumed_job),
        options,
        Some(&mut history),
    )?;
    let (mut cursor, mut calls, mut pauses, mut previous_count, mut restored_memory) =
        (None, Vec::new(), 0_usize, 0_usize, None);
    let actual = loop {
        let step = session.step(cursor, 7, |_, candidate, _, _| {
            calls.push(candidate.rule.clone());
            Ok::<_, Infallible>(evaluate(candidate))
        })?;
        match step {
            RelationalSearchStep::Complete(report) => break report,
            RelationalSearchStep::Paused(saved) => {
                pauses += 1;
                assert!(pauses < 10_000, "cursor did not make bounded progress");
                assert!(saved.candidates_examined() >= previous_count);
                previous_count = saved.candidates_examined();
                if pauses == 2 {
                    assert!(saved.candidates_examined() > 0);
                    // A restart restores one committed cursor and its matching history and work
                    let (bytes, _encoded_lease) = encode_json_checkpoint(
                        &session,
                        &saved,
                        CHECKPOINT_LIMIT,
                        &ample_memory(),
                    )?;
                    let history_bytes =
                        serde_json::to_vec(session.history().ok_or("missing history")?)?;
                    let work = resumed_job.work_snapshot()?;
                    drop((saved, session));
                    history = serde_json::from_slice(&history_bytes)?;
                    resumed_job.restore_work(work)?;
                    session = RelationalSearchSession::new(
                        &samples,
                        &plan,
                        Some(&resumed_job),
                        options,
                        Some(&mut history),
                    )?;
                    let (restored, lease) = restore_default(&mut session, &bytes, &ample_memory())?;
                    restored_memory = Some(lease);
                    cursor = Some(restored);
                } else {
                    cursor = Some(saved);
                }
            }
        }
    };
    assert!(pauses > 2 && previous_count > 16);
    assert_ne!(baseline.evaluations.len(), 0);
    assert_eq!((actual, calls), (baseline, baseline_calls));
    assert_eq!(resumed_job.work_snapshot()?, baseline_job.work_snapshot()?);
    assert!(restored_memory.is_some());
    Ok(())
}

#[test]
fn decoded_metadata_and_dimensions_require_admission_before_assessment_conversion() -> TestResult<()>
{
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;

    // 1. Scratch space fits, but parsed assessment values exceed the memory allowance
    let meta_plan = retained_candidates_plan();
    let meta_opts = RelationalTransformEvaluationOptions::default();
    let mut session = RelationalSearchSession::new(&samples, &meta_plan, None, meta_opts, None)?;
    let cursor = pause_step(&mut session, None, 32)?;
    let (meta_bytes, _encoded_lease) =
        session.encode_checkpoint(&cursor, CHECKPOINT_LIMIT, &ample_memory(), |_, writer| {
            serde_json::to_writer(writer, [0_u8; 4096].as_slice())
        })?;
    drop((cursor, session));
    let meta_limit = u64::try_from(meta_bytes.len())?
        .checked_mul(4)
        .ok_or("limit overflow")?;
    assert_memory_denied_restore(&samples, &meta_plan, meta_opts, &meta_bytes, meta_limit)?;

    // 2. Restored dimensions need separate admission beyond raw JSON allowance
    let dim_plan = across_plan(160, None);
    let dim_opts = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: 8 * 1024,
    };
    let mut source = RelationalSearchSession::new(&samples, &dim_plan, None, dim_opts, None)?;
    let cursor = pause_step(&mut source, None, 32)?;
    let (dim_bytes, _encoded_lease) =
        encode_json_checkpoint(&source, &cursor, CHECKPOINT_LIMIT, &ample_memory())?;
    let probe = MemoryBudget::new(512 * 1024 * 1024);
    let admission = admit_json(&dim_bytes, &probe, MemoryClass::Executor)?;
    let json_allowance = probe.snapshot()?.used(MemoryClass::Executor);
    drop(admission);
    assert_memory_denied_restore(&samples, &dim_plan, dim_opts, &dim_bytes, json_allowance)
}

#[test]
fn session_lifecycle_guards_reject_misuse_and_cancellation() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = across_plan(160, None);
    let options = RelationalTransformEvaluationOptions::default();

    // 1. Zero step budget leaves a fresh session available
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    assert!(pause_step(&mut session, None, 0).is_err());
    let cursor = pause_step(&mut session, None, 7)?;

    // 2. A live session cannot restore a second cursor while preserving existing leases
    let encode_memory = ample_memory();
    let (bytes, encoded_lease) =
        encode_json_checkpoint(&session, &cursor, CHECKPOINT_LIMIT, &encode_memory)?;
    let restore_memory = ample_memory();
    assert!(matches!(
        restore_default(&mut session, &bytes, &restore_memory),
        Err(RelationalCursorError::InvalidCheckpoint)
    ));
    assert_eq!(restore_memory.snapshot()?.used(MemoryClass::Executor), 0);
    assert_eq!(
        encode_memory.snapshot()?.used(MemoryClass::Executor),
        encoded_lease.bytes()
    );
    drop((bytes, encoded_lease));
    assert_eq!(encode_memory.snapshot()?.used(MemoryClass::Executor), 0);

    // 3. A live cursor cannot be used by another session
    let mut other = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut calls = 0;
    assert!(
        other
            .step(Some(cursor), 7, |_, candidate, _, _| {
                calls += 1;
                Ok::<_, Infallible>(evaluate(candidate))
            })
            .is_err()
    );
    assert_eq!(calls, 0);

    // 4. Session creation stops for a cancelled job
    let job = Job::new("cancelled search preparation");
    job.request_cancel();
    assert!(RelationalSearchSession::new(&samples, &plan, Some(&job), options, None).is_err());
    Ok(())
}

#[test]
fn history_reuse_pauses_after_bounded_traversal_even_without_a_new_transform() -> TestResult<()> {
    let mut records = Vec::new();
    for session in 1_u32..=4 {
        records.push((session, Direction::FirstToSecond, vec![0x31]));
        records.push((session, Direction::SecondToFirst, vec![0x82; 512]));
        records.push((session, Direction::SecondToFirst, vec![0x82; 512]));
    }
    let samples = borrow_samples(&records)?;
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.limits.max_candidates = 256;
    plan.limits.max_locator_candidates = 64;
    plan.limits.max_seed_bytes = 1;
    plan.limits.max_record_bytes = 1024;
    plan.counter_widths = vec![CounterWidth::OneByte];
    plan.counter_byte_orders = vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian];
    plan.seed_orders = vec![
        SeedCounterOrder::SeedThenCounter,
        SeedCounterOrder::CounterThenSeed,
    ];
    plan.initial_counters = vec![254, 255];
    plan.counter_resets = vec![
        RelationalCounterReset::Continuous,
        RelationalCounterReset::PerRecord,
    ];
    plan.parser_formats = vec![ArtifactValidationFormat::Der, ArtifactValidationFormat::Png];
    let options = RelationalTransformEvaluationOptions::default();
    let mut history = RelationalReplayHistory::new(1024 * 1024);
    let baseline = infer_relational_transform_candidates_with_evaluator_and_history(
        &samples,
        &plan,
        None,
        options,
        Some(&mut history),
        |_, candidate, _, _| Ok::<_, Infallible>(evaluate(candidate)),
    )?;
    assert!(baseline.report.candidates_examined > 16);
    assert_eq!(baseline.evaluations.len(), 0);
    let mut session =
        RelationalSearchSession::new(&samples, &plan, None, options, Some(&mut history))?;
    let mut calls = 0;
    let RelationalSearchStep::Paused(cursor) = session.step(None, 7, |_, candidate, _, _| {
        calls += 1;
        Ok::<_, Infallible>(evaluate(candidate))
    })?
    else {
        return Err("history traversal did not yield".into());
    };
    assert_eq!((cursor.candidates_examined(), calls), (0, 0));
    Ok(())
}
