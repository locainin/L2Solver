use super::{
    CHECKPOINT_LIMIT, Infallible, Job, OwnedRecord, RelationalCursorError, RelationalParserScope,
    RelationalSearchCursor, RelationalSearchSession, RelationalSearchStep,
    RelationalTransformEvaluationOptions, SCOPE, TestResult, ample_memory, assert_mutated_rejected,
    borrow_samples, decode_assessment, encode_json_checkpoint, evaluate, output_checkpoint_fixture,
    pause_step, restore_default, search_plan, unlimited_restore,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use l2_workbench::{
    derivation::CounterWidth,
    job::{MemoryBudget, MemoryClass},
    protocol::{
        Direction, RelationalCandidateEvaluationReport, RelationalCounterReset,
        RelationalTransformPlan, RelationalTransformRule,
    },
};
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

fn first_output_mut(envelope: &mut Value) -> TestResult<&mut Value> {
    envelope
        .pointer_mut("/payload/search/candidates")
        .and_then(Value::as_array_mut)
        .and_then(|cs| {
            cs.iter_mut()
                .find_map(|c| c.pointer_mut("/outputs/discovery/0/bytes"))
        })
        .ok_or_else(|| "fixture has no retained discovery output".into())
}

fn padded_output_mut(envelope: &mut Value) -> TestResult<&mut Value> {
    envelope
        .pointer_mut("/payload/search/candidates")
        .and_then(Value::as_array_mut)
        .and_then(|cs| {
            cs.iter_mut()
                .filter_map(|c| {
                    c.pointer_mut("/outputs/discovery")
                        .and_then(Value::as_array_mut)
                })
                .flatten()
                .filter_map(|o| o.get_mut("bytes"))
                .find(|b| b.as_str().is_some_and(|s| s.ends_with('=')))
        })
        .ok_or_else(|| "fixture has no padded discovery output".into())
}

#[test]
fn checkpoint_output_requires_canonical_padded_base64() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let mut envelope: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(envelope.get("version").and_then(Value::as_u64), Some(3));
    let output = first_output_mut(&mut envelope)?
        .as_str()
        .ok_or("output was not encoded as a string")?;
    let decoded = STANDARD.decode(output)?;
    assert!(!decoded.is_empty() && STANDARD.encode(&decoded) == output);

    // Alter unused trailing bits while keeping the same decoded bytes under a permissive decoder
    assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
        let padded = padded_output_mut(env)?;
        let mut encoded = padded
            .as_str()
            .ok_or("invalid output encoding")?
            .as_bytes()
            .to_vec();
        let trailing = encoded.iter().rev().take_while(|&&b| b == b'=').count();
        let idx = encoded
            .len()
            .checked_sub(trailing)
            .and_then(|l| l.checked_sub(1))
            .ok_or("padded output has no Base64 symbol")?;
        let symbol = *encoded.get(idx).ok_or("missing Base64 symbol")?;
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let pos = alphabet
            .iter()
            .position(|b| *b == symbol)
            .ok_or("invalid Base64 alphabet")?;
        assert_eq!(pos & 1, 0);
        *encoded.get_mut(idx).ok_or("missing Base64 symbol")? =
            *alphabet.get(pos + 1).ok_or("missing Base64 symbol")?;
        *padded = Value::String(String::from_utf8(encoded)?);
        Ok(())
    })?;

    // A fresh digest must not make malformed or noncanonical text acceptable
    for invalid in [
        serde_json::json!("*"),
        serde_json::json!("A"),
        serde_json::json!("AA="),
        serde_json::json!("AB=="),
        serde_json::json!("AA==="),
        serde_json::json!("AA=A"),
        serde_json::json!([0, 1, 2]),
    ] {
        assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
            *first_output_mut(env)? = invalid;
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn checkpoint_keeps_discovery_and_heldout_outputs_in_their_sessions() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
        let candidate = env
            .pointer_mut("/payload/search/candidates")
            .and_then(Value::as_array_mut)
            .and_then(|cs| {
                cs.iter_mut().find(|c| {
                    c.pointer("/outputs/heldout/0")
                        .is_some_and(Value::is_object)
                })
            })
            .ok_or("fixture has no held-out output")?;
        let heldout = candidate
            .pointer_mut("/outputs/heldout")
            .and_then(Value::as_array_mut)
            .ok_or("missing held-out outputs")?
            .remove(0);
        candidate
            .pointer_mut("/outputs/discovery")
            .and_then(Value::as_array_mut)
            .ok_or("missing discovery outputs")?
            .push(heldout);
        Ok(())
    })
}

#[derive(Deserialize)]
struct RawEnvelope<'a> {
    version: u32,
    #[serde(borrow)]
    payload: &'a RawValue,
}

#[test]
fn escaped_output_string_is_admitted_before_decoding() -> TestResult<()> {
    let (records, plan, options, bytes, _lease) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let raw: RawEnvelope<'_> = serde_json::from_slice(&bytes)?;
    let mut envelope: Value = serde_json::from_slice(&bytes)?;
    let encoded = first_output_mut(&mut envelope)?
        .as_str()
        .ok_or("output was not encoded as a string")?;
    let mut escaped_text = String::new();
    for byte in encoded.bytes() {
        write!(&mut escaped_text, "\\u{byte:04x}")?;
    }
    let payload = raw.payload.get().replacen(
        &format!("\"bytes\":\"{encoded}\""),
        &format!("\"bytes\":\"{escaped_text}\""),
        1,
    );
    assert_ne!(payload, raw.payload.get(), "fixture output was not escaped");
    let digest = <[u8; 32]>::from(Sha256::digest(payload.as_bytes()));
    let escaped = format!(
        "{{\"version\":{},\"digest\":{},\"payload\":{payload}}}",
        raw.version,
        serde_json::to_string(&digest)?
    );
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let denied = MemoryBudget::new(u64::try_from(escaped.len())? * 3 - 1);
    let mut calls = 0;
    let result = session.restore_checkpoint(
        escaped.as_bytes(),
        CHECKPOINT_LIMIT,
        &denied,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            calls += 1;
            decode_assessment(context, candidate, outputs, value, work)
        },
    );
    assert!(matches!(result, Err(RelationalCursorError::Memory(_))));
    assert_eq!(calls, 0);
    assert_eq!(denied.snapshot()?.used(MemoryClass::Executor), 0);

    // JSON escaping changes the representation, not the canonical decoded Base64 text
    let (_cursor, _restored_lease) =
        restore_default(&mut session, escaped.as_bytes(), &ample_memory())?;
    Ok(())
}

fn large_search_fixture() -> (
    Vec<OwnedRecord>,
    RelationalTransformPlan,
    RelationalTransformEvaluationOptions,
) {
    const PAYLOAD_BYTES: usize = 512 * 1024 + 17;
    let mut records = Vec::new();
    for session in 1_u8..=4 {
        records.push((
            u32::from(session),
            Direction::FirstToSecond,
            vec![0x31, session, session.wrapping_mul(3)],
        ));
        let mut payload = Vec::with_capacity(PAYLOAD_BYTES + 1);
        payload.push(0x82);
        payload.extend(
            (0_u8..=u8::MAX)
                .cycle()
                .take(PAYLOAD_BYTES)
                .map(|b| b.wrapping_add(session)),
        );
        records.push((u32::from(session), Direction::SecondToFirst, payload));
    }
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.counter_widths = vec![CounterWidth::EightBytes];
    plan.counter_resets = vec![RelationalCounterReset::PerRecord];
    plan.limits.max_seed_bytes = 2;
    plan.limits.max_locator_offset = 2;
    plan.limits.max_locator_candidates = 32;
    plan.limits.max_candidates = 12;
    plan.limits.max_retained_candidates = 1;
    plan.limits.max_record_bytes = PAYLOAD_BYTES + 1;
    plan.limits.max_total_bytes = 3 * 1024 * 1024;
    plan.limits.max_work_bytes = 512 * 1024 * 1024;
    let options = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: 3 * 1024 * 1024,
    };
    (records, plan, options)
}

fn finish_session(
    session: &mut RelationalSearchSession<'_, '_>,
    cursor: RelationalSearchCursor<usize>,
) -> TestResult<(
    RelationalCandidateEvaluationReport<usize>,
    Vec<RelationalTransformRule>,
)> {
    let mut calls = Vec::new();
    match session.step(Some(cursor), usize::MAX, |_, candidate, _, _| {
        calls.push(candidate.rule.clone());
        Ok::<_, Infallible>(evaluate(candidate))
    })? {
        RelationalSearchStep::Complete(report) => Ok((report, calls)),
        RelationalSearchStep::Paused(_) => Err("search did not finish".into()),
    }
}

fn assert_large_checkpoint_outputs(bytes: &[u8]) -> TestResult<u64> {
    let envelope: Value = serde_json::from_slice(bytes)?;
    let retained = envelope
        .pointer("/payload/search/output_bytes_retained")
        .and_then(Value::as_u64)
        .ok_or("missing retained output count")?;
    assert!(
        retained >= 2 * 1024 * 1024,
        "fixture did not retain large outputs"
    );
    let candidate = envelope
        .pointer("/payload/search/candidates/0")
        .ok_or("missing retained candidates")?;
    for split in ["discovery", "heldout"] {
        let outputs = candidate
            .pointer(&format!("/outputs/{split}"))
            .and_then(Value::as_array)
            .ok_or("missing output split")?;
        assert!(!outputs.is_empty(), "{split} has no retained output");
        assert!(
            outputs
                .iter()
                .all(|o| o.get("bytes").is_some_and(Value::is_string))
        );
    }
    Ok(retained)
}

#[test]
fn multi_megabyte_outputs_restore_with_bounded_memory_and_unchanged_search() -> TestResult<()> {
    const ENCODED_LIMIT: usize = 6 * 1024 * 1024;
    let (records, plan, options) = large_search_fixture();
    let samples = borrow_samples(&records)?;
    let job = Job::new("original multi-megabyte search").work_scope(SCOPE)?;
    let mut session = RelationalSearchSession::new(&samples, &plan, Some(&job), options, None)?;
    let saved = pause_step(&mut session, None, 1)?;
    let (bytes, _encoded_lease) =
        encode_json_checkpoint(&session, &saved, ENCODED_LIMIT, &ample_memory())?;
    let retained = assert_large_checkpoint_outputs(&bytes)?;
    let work_at_pause = job.work_snapshot()?;
    let (original, original_calls) = finish_session(&mut session, saved)?;
    let final_work = job.work_snapshot()?;
    drop(session);

    let resumed_job = Job::new("resumed multi-megabyte search").work_scope(SCOPE)?;
    resumed_job.restore_work(work_at_pause)?;
    let mut resumed =
        RelationalSearchSession::new(&samples, &plan, Some(&resumed_job), options, None)?;
    let restore_memory = MemoryBudget::new(24 * 1024 * 1024);
    let mut restore_work = unlimited_restore();
    let (cursor, restored_lease) = resumed.restore_checkpoint(
        &bytes,
        ENCODED_LIMIT,
        &restore_memory,
        &mut restore_work,
        decode_assessment,
    )?;
    assert!(restore_work.verification_work_bytes() > 0 && restored_lease.bytes() >= retained);
    let (actual, resumed_calls) = finish_session(&mut resumed, cursor)?;
    assert_eq!((actual.clone(), resumed_calls), (original, original_calls));
    assert_eq!(resumed_job.work_snapshot()?, final_work);
    let output = actual
        .evaluations
        .iter()
        .filter_map(|e| e.outputs.as_ref())
        .flat_map(|o| o.discovery.iter().chain(&o.heldout))
        .next()
        .ok_or("final report has no captured output")?;
    assert!(
        serde_json::to_value(output)?
            .get("bytes")
            .is_some_and(Value::is_array)
    );
    Ok(())
}
