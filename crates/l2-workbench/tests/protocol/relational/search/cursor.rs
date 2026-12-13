use super::{
    OwnedRecord, RelationalCandidateEvaluation, RelationalParserScope,
    RelationalTransformEvaluationOptions, RelationalTransformPlan, TestResult, borrow_samples,
    search_plan, synthetic_sessions,
};
use l2_workbench::{
    job::{Job, MemoryBudget, MemoryClass, MemoryLease},
    protocol::{
        RelationalCandidateOutputs, RelationalCursorError, RelationalRecordSample,
        RelationalReplayHistory, RelationalRestoreBudget, RelationalSearchCursor,
        RelationalSearchSession, RelationalSearchStep, RelationalTransformCandidate,
        RelationalTransformEvaluationContext,
        infer_relational_transform_candidates_with_evaluator_and_history,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::convert::Infallible;

const CHECKPOINT_LIMIT: usize = 4 * 1024 * 1024;
const AMPLE_MEMORY: u64 = 64 * 1024 * 1024;
const SCOPE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

type CheckpointFixture = (
    Vec<OwnedRecord>,
    RelationalTransformPlan,
    RelationalTransformEvaluationOptions,
    Vec<u8>,
    MemoryLease,
);

#[path = "cursor/absolute_resume.rs"]
mod absolute_resume;
#[path = "cursor/compact.rs"]
mod compact;
#[path = "cursor/corruption.rs"]
mod corruption;
#[path = "cursor/parameters.rs"]
mod parameters;
#[path = "cursor/partition.rs"]
mod partition;
#[path = "cursor/resources.rs"]
mod resources;
#[path = "cursor/session.rs"]
mod session;

fn ample_memory() -> MemoryBudget {
    MemoryBudget::new(AMPLE_MEMORY)
}

const fn unlimited_restore() -> RelationalRestoreBudget {
    RelationalRestoreBudget::new(usize::MAX, usize::MAX)
}

fn across_plan(max_candidates: usize, max_retained: Option<usize>) -> RelationalTransformPlan {
    let mut plan = search_plan();
    plan.parser_scope = RelationalParserScope::AcrossSessions;
    plan.limits.max_candidates = max_candidates;
    if let Some(retained) = max_retained {
        plan.limits.max_retained_candidates = retained;
    }
    plan
}

fn evaluate(candidate: &RelationalTransformCandidate) -> RelationalCandidateEvaluation<usize> {
    RelationalCandidateEvaluation {
        priority: u8::from(!candidate.discovery.supported_sessions.is_empty()),
        work_bytes: 1,
        assessment: candidate.discovery.checks.len(),
    }
}

fn decode_assessment(
    _: &RelationalTransformEvaluationContext<'_>,
    _: &RelationalTransformCandidate,
    _: Option<&RelationalCandidateOutputs>,
    value: Value,
    _: &mut RelationalRestoreBudget,
) -> Result<usize, RelationalCursorError<serde_json::Error>> {
    serde_json::from_value(value).map_err(RelationalCursorError::Assessment)
}

fn encode_json_checkpoint<A: serde::Serialize>(
    session: &RelationalSearchSession<'_, '_>,
    cursor: &RelationalSearchCursor<A>,
    limit: usize,
    memory: &MemoryBudget,
) -> Result<(Vec<u8>, MemoryLease), RelationalCursorError<serde_json::Error>> {
    session.encode_checkpoint(cursor, limit, memory, |value, writer| {
        serde_json::to_writer(writer, value)
    })
}

fn pause_step(
    session: &mut RelationalSearchSession<'_, '_>,
    cursor: Option<RelationalSearchCursor<usize>>,
    budget: usize,
) -> TestResult<RelationalSearchCursor<usize>> {
    match session.step(cursor, budget, |_, candidate, _, _| {
        Ok::<_, Infallible>(evaluate(candidate))
    })? {
        RelationalSearchStep::Paused(saved) => Ok(saved),
        RelationalSearchStep::Complete(_) => {
            Err("fixture did not reach a checkpoint boundary".into())
        }
    }
}

fn restore_default(
    session: &mut RelationalSearchSession<'_, '_>,
    bytes: &[u8],
    memory: &MemoryBudget,
) -> Result<(RelationalSearchCursor<usize>, MemoryLease), RelationalCursorError<serde_json::Error>>
{
    session.restore_checkpoint(
        bytes,
        CHECKPOINT_LIMIT,
        memory,
        &mut unlimited_restore(),
        decode_assessment,
    )
}

fn rehash(mut envelope: Value) -> TestResult<Vec<u8>> {
    let payload = serde_json::to_vec(envelope.pointer("/payload").ok_or("missing payload")?)?;
    *envelope.pointer_mut("/digest").ok_or("missing digest")? =
        serde_json::to_value(<[u8; 32]>::from(Sha256::digest(&payload)))?;
    Ok(serde_json::to_vec(&envelope)?)
}

fn paused_checkpoint(
    plan: RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    steps: usize,
    check_small_limit: bool,
) -> TestResult<CheckpointFixture> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    let cursor = pause_step(&mut session, None, steps)?;
    let memory = ample_memory();
    if check_small_limit {
        assert!(encode_json_checkpoint(&session, &cursor, 8, &memory).is_err());
    }
    let (bytes, lease) = encode_json_checkpoint(&session, &cursor, CHECKPOINT_LIMIT, &memory)?;
    Ok((records, plan, options, bytes, lease))
}

fn checkpoint_fixture() -> TestResult<CheckpointFixture> {
    paused_checkpoint(
        across_plan(120, None),
        RelationalTransformEvaluationOptions::default(),
        7,
        true,
    )
}

fn output_checkpoint_fixture() -> TestResult<CheckpointFixture> {
    paused_checkpoint(
        across_plan(120, None),
        RelationalTransformEvaluationOptions {
            max_retained_output_bytes: 8 * 1024,
        },
        32,
        false,
    )
}

fn assert_resume_rejected(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    history: Option<&mut RelationalReplayHistory>,
    bytes: &[u8],
) -> TestResult<()> {
    let mut session = RelationalSearchSession::new(samples, plan, None, options, history)?;
    let memory = ample_memory();
    let mut calls = 0;
    let restored = session.restore_checkpoint(
        bytes,
        CHECKPOINT_LIMIT,
        &memory,
        &mut unlimited_restore(),
        |context, candidate, outputs, value, work| {
            calls += 1;
            decode_assessment(context, candidate, outputs, value, work)
        },
    );
    assert!(matches!(
        restored,
        Err(RelationalCursorError::InvalidCheckpoint | RelationalCursorError::Search(_))
    ));
    assert_eq!(calls, 0);
    Ok(())
}

fn assert_mutated_rejected(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    bytes: &[u8],
    mutate: impl FnOnce(&mut Value) -> TestResult<()>,
) -> TestResult<()> {
    let mut envelope: Value = serde_json::from_slice(bytes)?;
    mutate(&mut envelope)?;
    assert_resume_rejected(samples, plan, options, None, &rehash(envelope)?)
}

#[test]
fn rejects_corrupt_and_oversized_checkpoints() -> TestResult<()> {
    let (records, plan, options, bytes, _encoded_memory) = checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let memory = ample_memory();
    let mut session = RelationalSearchSession::new(&samples, &plan, None, options, None)?;
    assert!(
        session
            .restore_checkpoint(
                &bytes,
                8,
                &memory,
                &mut unlimited_restore(),
                decode_assessment
            )
            .is_err()
    );
    let mut damaged = bytes.clone();
    let index = damaged.len() / 2;
    *damaged.get_mut(index).ok_or("empty checkpoint")? ^= 1;
    assert!(restore_default(&mut session, &damaged, &memory).is_err());
    for version in [2, 999] {
        let mut incompatible: Value = serde_json::from_slice(&bytes)?;
        *incompatible.get_mut("version").ok_or("missing version")? = json!(version);
        assert!(
            restore_default(&mut session, &serde_json::to_vec(&incompatible)?, &memory).is_err()
        );
    }
    Ok(())
}

#[test]
fn oversized_assessment_stops_conversion_before_remaining_candidates() -> TestResult<()> {
    let records = synthetic_sessions(false)?;
    let samples = borrow_samples(&records)?;
    let plan = across_plan(200, Some(16));
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
    )?;
    let cursor = pause_step(&mut session, None, 32)?;
    let memory = ample_memory();
    let (normal, normal_lease) =
        encode_json_checkpoint(&session, &cursor, CHECKPOINT_LIMIT, &memory)?;
    let payload: Value = serde_json::from_slice(&normal)?;
    let count = payload
        .pointer("/payload/search/candidates")
        .and_then(Value::as_array)
        .ok_or("missing candidates")?
        .len();
    assert!(count > 1);
    drop((payload, normal, normal_lease));

    let mut converted = 0;
    let result = session.encode_checkpoint(&cursor, 1024, &memory, |_, writer| {
        converted += 1;
        writer.write_all(&[b'0'; 1025])
    });
    assert!(matches!(
        result,
        Err(RelationalCursorError::CheckpointTooLarge)
    ));
    assert_eq!(converted, 1);
    assert_eq!(memory.snapshot()?.used(MemoryClass::Executor), 0);
    Ok(())
}

type CheckpointMutation = Box<dyn FnOnce(&mut Value) -> TestResult<()>>;

#[test]
fn rejects_tampered_rehashed_checkpoint_invariants() -> TestResult<()> {
    let (records, plan, options, bytes, _encoded_memory) = checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let max_candidates = plan.limits.max_candidates;
    // Valid checksums must not admit impossible counts, positions, rules, or selectors
    let mutations: [CheckpointMutation; 6] = [
        Box::new(move |env| {
            *env.pointer_mut("/payload/search/candidates_examined")
                .ok_or("missing count")? = json!(max_candidates + 1);
            Ok(())
        }),
        Box::new(|env| {
            let field = env
                .pointer_mut("/payload/position/current/parameters/candidate_index")
                .ok_or("missing parameter index")?;
            *field = json!(field.as_u64().ok_or("invalid parameter index")? + 1);
            Ok(())
        }),
        Box::new(|env| {
            *env.pointer_mut("/payload/search/candidates/0/candidate/rule/parser_format")
                .ok_or("fixture has no retained rule")? = json!("png");
            Ok(())
        }),
        Box::new(|env| {
            let cand = env
                .pointer_mut("/payload/search/candidates/0/candidate")
                .ok_or("fixture has no retained rule")?;
            *cand.get_mut("discovery").ok_or("missing discovery")? = json!({
                "status": "not_evaluated", "supported_sessions": [], "contradicted_sessions": [],
                "unresolved_sessions": [], "checks": []
            });
            *cand.get_mut("status").ok_or("missing status")? = json!("discovery_contradicted");
            Ok(())
        }),
        Box::new(|env| {
            let field = env
                .pointer_mut("/payload/payload_locators/0/selector/marker/0")
                .ok_or("fixture has no payload marker")?;
            *field = json!(field.as_u64().ok_or("invalid payload marker")? ^ 1);
            Ok(())
        }),
        Box::new(|env| {
            let count = env
                .pointer("/payload/payload_locators")
                .and_then(Value::as_array)
                .ok_or("missing payload locators")?
                .len();
            assert!(count > 1);
            assert_eq!(
                env.pointer("/payload/position/stage/stage")
                    .and_then(Value::as_str),
                Some("initial")
            );
            let field = env
                .pointer_mut("/payload/position/current/payload")
                .ok_or("missing current pair")?;
            let index = usize::try_from(field.as_u64().ok_or("invalid current pair")?)?;
            *field = json!((index + 1) % count);
            Ok(())
        }),
    ];
    for mutate in mutations {
        assert_mutated_rejected(&samples, &plan, options, &bytes, mutate)?;
    }
    Ok(())
}

#[test]
fn rejects_changed_inputs_plan_options_and_history() -> TestResult<()> {
    let (records, plan, options, bytes, _encoded_memory) = checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    let mut wrong_history = RelationalReplayHistory::new(256 * 1024);
    assert_resume_rejected(&samples, &plan, options, Some(&mut wrong_history), &bytes)?;

    let mut changed_plan = plan.clone();
    changed_plan.limits.max_work_bytes -= 1;
    assert_resume_rejected(&samples, &changed_plan, options, None, &bytes)?;

    let mut changed_samples = samples.clone();
    changed_samples.first_mut().ok_or("missing sample")?.sample += 100_000;
    assert_resume_rejected(&changed_samples, &plan, options, None, &bytes)?;

    let mut changed_records = records.clone();
    *changed_records
        .first_mut()
        .and_then(|record| record.2.first_mut())
        .ok_or("missing input byte")? ^= 1;
    assert_resume_rejected(
        &borrow_samples(&changed_records)?,
        &plan,
        options,
        None,
        &bytes,
    )?;

    let changed_options = RelationalTransformEvaluationOptions {
        max_retained_output_bytes: 1,
    };
    assert_resume_rejected(&samples, &plan, changed_options, None, &bytes)?;

    let mut unsupported = plan;
    unsupported.parser_scope = RelationalParserScope::EachSession;
    assert!(RelationalSearchSession::new(&samples, &unsupported, None, options, None).is_err());
    Ok(())
}

fn shift_saved_range(envelope: &mut Value) -> TestResult<()> {
    let mapping = envelope
        .pointer_mut("/payload/search/candidates")
        .and_then(Value::as_array_mut)
        .ok_or("missing candidates")?
        .iter_mut()
        .filter_map(|c| {
            c.pointer_mut("/outputs/discovery")
                .and_then(Value::as_array_mut)
        })
        .flatten()
        .filter_map(|o| o.get_mut("payload_mappings").and_then(Value::as_array_mut))
        .flatten()
        .find(|m| {
            m.pointer("/source_range/start")
                .and_then(Value::as_u64)
                .is_some_and(|start| start > 0)
                && m.pointer("/source_range/end")
                    .and_then(Value::as_u64)
                    .is_some()
        })
        .ok_or("fixture has no in-range mapping to alter")?;
    for ptr in ["/source_range/start", "/source_range/end"] {
        let field = mapping.pointer_mut(ptr).ok_or("missing range bound")?;
        *field = json!(field.as_u64().ok_or("invalid range bound")? - 1);
    }
    Ok(())
}

#[test]
fn restored_output_provenance_must_reference_exact_input_ranges() -> TestResult<()> {
    let (records, plan, options, bytes, _encoded_memory) = output_checkpoint_fixture()?;
    let samples = borrow_samples(&records)?;
    assert_mutated_rejected(&samples, &plan, options, &bytes, |env| {
        let output = env
            .pointer_mut("/payload/search/candidates")
            .and_then(Value::as_array_mut)
            .ok_or("missing candidates")?
            .iter_mut()
            .find_map(|c| {
                c.pointer_mut("/outputs/discovery")
                    .and_then(Value::as_array_mut)
                    .and_then(|outputs| outputs.first_mut())
            })
            .ok_or("fixture has no retained discovery output")?;
        *output
            .pointer_mut("/payload_mappings/0/source_range/end")
            .ok_or("missing source range")? = json!(usize::MAX);
        Ok(())
    })?;
    // A range can fit the sample and still disagree with the frozen locator
    assert_mutated_rejected(&samples, &plan, options, &bytes, shift_saved_range)
}
