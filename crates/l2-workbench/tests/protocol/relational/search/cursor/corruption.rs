use super::{
    CHECKPOINT_LIMIT, CheckpointFixture, Job, RelationalCursorError, RelationalParserScope,
    RelationalRestoreBudget, RelationalSearchSession, RelationalTransformEvaluationOptions,
    TestResult, across_plan, ample_memory, assert_mutated_rejected, assert_resume_rejected,
    borrow_samples, checkpoint_fixture, decode_assessment, encode_json_checkpoint,
    output_checkpoint_fixture, pause_step, rehash, restore_default, search_plan,
    synthetic_sessions, unlimited_restore,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use l2_workbench::job::{JsonMemoryError, MemoryBudget};
use l2_workbench::protocol::{Direction, RelationalCounterReset};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn malformed_json_is_corruption_and_real_admission_denial_is_memory_pressure() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
    )?;
    assert!(matches!(
        restore_default(&mut session, b"{", &ample_memory()),
        Err(RelationalCursorError::InvalidCheckpoint)
    ));
    assert!(matches!(
        restore_default(&mut session, b"{}", &MemoryBudget::new(0)),
        Err(RelationalCursorError::Memory(JsonMemoryError::Memory(_)))
    ));
    Ok(())
}

fn absolute_checkpoint_fixture() -> TestResult<CheckpointFixture> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.limits.max_retained_candidates = 6;
    let options = RelationalTransformEvaluationOptions::default();
    let memory = ample_memory();
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut cursor = None;
    let mut absolute = None;
    for _ in 0..1_000 {
        let saved = pause_step(&mut session, cursor, 128)?;
        let (bytes, lease) = encode_json_checkpoint(&session, &saved, CHECKPOINT_LIMIT, &memory)?;
        let env: Value = serde_json::from_slice(&bytes)?;
        if env
            .pointer("/payload/position/stage/stage")
            .and_then(Value::as_str)
            == Some("absolute")
            && env
                .pointer("/payload/position/stage/schedule/pairs_returned")
                .and_then(Value::as_u64)
                .is_some_and(|n| n > 2)
            && env
                .pointer("/payload/position/stage/schedule/initial_pair_cursor")
                .and_then(Value::as_u64)
                == Some(2)
        {
            absolute = Some((bytes, lease));
            break;
        }
        cursor = Some(saved);
    }
    let (bytes, lease) = absolute.ok_or("no absolute-stage boundary")?;
    drop(session);
    drop(samples);
    Ok((records, plan, options, bytes, lease))
}

#[test]
fn missing_absolute_scheduler_rows_cannot_claim_exhaustive_completion() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = absolute_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let memory = ample_memory();

    let mut denied_session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut denied = RelationalRestoreBudget::new(usize::MAX, 0);
    assert!(matches!(
        denied_session.restore_checkpoint(
            &bytes,
            CHECKPOINT_LIMIT,
            &memory,
            &mut denied,
            decode_assessment
        ),
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert_eq!(denied.schedule_steps(), 0);

    let mut valid = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut allowed = RelationalRestoreBudget::new(usize::MAX, 100_000);
    let (_cursor, _restored_lease) = valid.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut allowed,
        decode_assessment,
    )?;
    assert!(allowed.schedule_steps() > 0);

    assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
        let rotation = env
            .pointer_mut("/payload/position/stage/schedule/stream_cursor")
            .ok_or("missing stream cursor")?;
        *rotation = json!((rotation.as_u64().ok_or("invalid stream cursor")? + 1) % 7);
        Ok(())
    })?;
    assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
        let schedule = env
            .pointer_mut("/payload/position/stage/schedule")
            .ok_or("missing saved schedule")?;
        let mut removed = 0;
        for name in ["header", "aligned", "fallback"] {
            let entries = schedule
                .get_mut(name)
                .and_then(Value::as_array_mut)
                .ok_or("missing scheduler heap")?;
            removed += entries.len();
            entries.clear();
        }
        assert!(removed > 0, "fixture has no pending scheduler work");
        *schedule
            .get_mut("initial_pair_cursor")
            .ok_or("missing initial cursor")? = json!(2);
        *env.pointer_mut("/payload/position/current")
            .ok_or("missing current pair")? = Value::Null;
        Ok(())
    })
}

#[test]
fn changed_output_with_matching_hash_is_not_a_valid_rule_result() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let mut envelope: Value = serde_json::from_slice(&bytes)?;
    let candidate = envelope
        .pointer_mut("/payload/search/candidates")
        .and_then(Value::as_array_mut)
        .and_then(|cs| {
            cs.iter_mut()
                .find(|c| c.pointer("/outputs/discovery/0/bytes").is_some())
        })
        .ok_or("fixture has no retained output")?;
    let output = candidate
        .pointer_mut("/outputs/discovery/0")
        .ok_or("missing output")?;
    let session_id = output
        .get("session")
        .ok_or("missing output session")?
        .clone();
    let payload = output.get_mut("bytes").ok_or("missing output bytes")?;
    let mut raw = STANDARD.decode(payload.as_str().ok_or("invalid output encoding")?)?;
    *raw.first_mut().ok_or("empty output")? ^= 1;
    *payload = json!(STANDARD.encode(&raw));
    let digest = l2_core::hex::encode_hex(&Sha256::digest(&raw));
    let check = candidate
        .pointer_mut("/candidate/discovery/checks")
        .and_then(Value::as_array_mut)
        .and_then(|cs| {
            cs.iter_mut()
                .find(|c| c.get("session") == Some(&session_id))
        })
        .ok_or("missing output check")?;
    *check.get_mut("output_sha256").ok_or("missing digest")? = json!(digest);

    let changed = rehash(envelope)?;
    assert_resume_rejected(&samples, &plan, options, None, &changed)?;
    let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let mut work = RelationalRestoreBudget::new(usize::MAX, 100_000);
    assert!(matches!(
        restored.restore_checkpoint(
            &changed,
            CHECKPOINT_LIMIT,
            &ample_memory(),
            &mut work,
            decode_assessment
        ),
        Err(RelationalCursorError::InvalidCheckpoint)
    ));
    assert!(work.verification_work_bytes() > 0);
    Ok(())
}

#[test]
fn cancellation_stops_checkpoint_encoding_and_restore_between_assessments() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let memory = ample_memory();

    let restore_job = Job::new("cancel restored assessments");
    let mut restore_session =
        RelationalSearchSession::new(&samples, &plan, Some(&restore_job), options, None)?;
    let mut decoded = 0;
    let res = restore_session.restore_checkpoint(
        &bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            decoded += 1;
            restore_job.request_cancel();
            decode_assessment(context, candidate, outputs, value, work)
        },
    );
    assert!(matches!(res, Err(RelationalCursorError::Search(_))));
    assert_eq!(decoded, 1);

    let encode_job = Job::new("cancel checkpoint encoding");
    let enc_plan = across_plan(160, None);
    let mut enc_session =
        RelationalSearchSession::new(&samples, &enc_plan, Some(&encode_job), options, None)?;
    let cursor = pause_step(&mut enc_session, None, 32)?;
    let mut encoded = 0;
    let res = enc_session.encode_checkpoint(&cursor, CHECKPOINT_LIMIT, &memory, |value, writer| {
        encoded += 1;
        encode_job.request_cancel();
        serde_json::to_writer(writer, value)
    });
    assert!(matches!(res, Err(RelationalCursorError::Search(_))));
    assert_eq!(encoded, 1);
    Ok(())
}

#[test]
fn valid_output_replays_across_record_and_chunk_boundaries_in_both_reset_modes() -> TestResult<()> {
    let mut records = Vec::new();
    for session in 1_u8..=4 {
        records.push((
            u32::from(session),
            Direction::FirstToSecond,
            vec![0x31, session, session.wrapping_mul(3)],
        ));
        for length in [17, 4_096, 19] {
            let mut bytes = vec![0x82];
            bytes.extend(
                (0_u8..=u8::MAX)
                    .cycle()
                    .take(length)
                    .map(|b| b.wrapping_add(session)),
            );
            records.push((u32::from(session), Direction::SecondToFirst, bytes));
        }
    }
    let samples = borrow_samples(&records)?;
    for reset in [
        RelationalCounterReset::Continuous,
        RelationalCounterReset::PerRecord,
    ] {
        let mut plan = across_plan(120, None);
        plan.counter_resets = vec![reset];
        plan.limits.max_seed_bytes = 2;
        plan.limits.max_locator_offset = 2;
        plan.limits.max_locator_candidates = 32;
        plan.limits.max_record_bytes = 5_000;
        plan.limits.max_total_bytes = 32 * 1024;
        let options = RelationalTransformEvaluationOptions {
            max_retained_output_bytes: 32 * 1024,
        };
        let memory = ample_memory();
        let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
        let saved = pause_step(&mut session, None, 32)?;
        let (bytes, _lease) = encode_json_checkpoint(&session, &saved, CHECKPOINT_LIMIT, &memory)?;
        let env: Value = serde_json::from_slice(&bytes)?;
        let candidates = env
            .pointer("/payload/search/candidates")
            .and_then(Value::as_array)
            .ok_or("missing candidates")?;
        assert!(
            candidates.iter().any(|c| {
                c.pointer("/outputs/discovery/0/bytes")
                    .and_then(Value::as_str)
                    .and_then(|s| STANDARD.decode(s).ok())
                    .is_some_and(|b| b.len() > 4_096)
            }),
            "fixture did not retain a multi-chunk output"
        );
        drop((saved, session));
        let mut restored = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
        let (_cursor, _restored_lease) = restore_default(&mut restored, &bytes, &memory)?;
    }
    Ok(())
}
