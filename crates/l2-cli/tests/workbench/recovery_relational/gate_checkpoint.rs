use super::{
    DecodedFrameOutput, StoredSample,
    materialization_tests::{
        ReplayMessage, frozen_session_relative_report, frozen_session_relative_rule,
        replay_frozen_frames, session_ids, session_relative_messages,
    },
    record_gate::{GateStatus, SchemaCacheRestoreContext, SchemaCandidateOptions, SchemaPlanCache},
};
use crate::workbench::recovery_executor::RecoveryExecutionError;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::MemoryBudget,
    protocol::{
        RecordSchemaProposalLimits, RelationalCursorError, RelationalOperationTemplate,
        RelationalRecordSample, RelationalRestoreBudget, RelationalSessionId,
        RelationalTransformLimits, RelationalTransformReport, RelationalTransformRule,
    },
    recovery::RecoveryError,
};
use serde_json::{Value, json};
use std::error::Error;

pub(super) const CHECKPOINT_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const PLAN_WORKSPACE_LIMIT: usize = 64 * 1024 * 1024;
const LEARNING_WORK: usize = 64 * 1024 * 1024;
const RESTORE_WORK: usize = 128 * 1024 * 1024;
const PROBE_WORK: usize = 16 * 1024;
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) struct Fixture {
    pub(super) messages: Vec<ReplayMessage>,
    pub(super) sessions: Vec<RelationalSessionId>,
    pub(super) report: RelationalTransformReport,
    pub(super) correct: RelationalTransformRule,
    decoy: RelationalTransformRule,
}

impl Fixture {
    pub(super) fn new() -> TestResult<Self> {
        let fixture = super::super::record_discovery_tests::build_session_relative_fixture()?;
        let messages = session_relative_messages(&fixture.case, &fixture.episode_nodes)?;
        let sessions = session_ids(&messages);
        let report = frozen_session_relative_report(&sessions, LEARNING_WORK)?;
        let correct = frozen_session_relative_rule();
        let mut decoy = correct.clone();
        let RelationalOperationTemplate::Sha256CounterXor(parameters) = &mut decoy.operation;
        parameters.initial_counter = 1;
        Ok(Self {
            messages,
            sessions,
            report,
            correct,
            decoy,
        })
    }

    pub(super) fn samples(&self) -> Vec<RelationalRecordSample<'_>> {
        self.messages
            .iter()
            .map(|s| RelationalRecordSample {
                sample: s.sample,
                context: s.context.clone(),
                session_order: s.session_order,
                bytes: &s.bytes,
            })
            .collect()
    }

    pub(super) fn stored(&self) -> Vec<StoredSample> {
        self.messages
            .iter()
            .map(|s| StoredSample {
                node_id: s.sample,
                context: s.context.clone(),
                session_order: s.session_order,
                direction_node_id: s.direction_node_id,
                episode_node_id: s.episode_node_id,
                stream_offset: s.stream_offset,
            })
            .collect()
    }

    pub(super) fn restore_context<'a>(
        &'a self,
        samples: &'a [RelationalRecordSample<'a>],
        stored_samples: &'a [StoredSample],
        schema_limits: RecordSchemaProposalLimits,
        memory: &'a MemoryBudget,
        work: &'a mut RelationalRestoreBudget,
    ) -> SchemaCacheRestoreContext<'a, 'a> {
        SchemaCacheRestoreContext {
            raw_directional_run: false,
            samples,
            stored_samples,
            report: &self.report,
            relational_limits: RelationalTransformLimits::default(),
            schema_limits,
            artifact_policy: ArtifactValidationPolicy::default(),
            maximum_checkpoint_bytes: CHECKPOINT_LIMIT,
            maximum_workspace_bytes: PLAN_WORKSPACE_LIMIT,
            memory,
            work,
            job: None,
        }
    }

    fn restore_gate(
        &self,
        bytes: &[u8],
        limits: RecordSchemaProposalLimits,
        memory: &MemoryBudget,
        work: &mut RelationalRestoreBudget,
    ) -> Result<SchemaPlanCache, RecoveryExecutionError> {
        let samples = self.samples();
        let stored = self.stored();
        let ctx = self.restore_context(&samples, &stored, limits, memory, work);
        SchemaPlanCache::restore_checkpoint(bytes, ctx)
    }
}

fn options(rule: &RelationalTransformRule, work_limit: usize) -> SchemaCandidateOptions<'_> {
    SchemaCandidateOptions {
        parser_format: ArtifactValidationFormat::Png,
        schema_limits: RecordSchemaProposalLimits::default(),
        artifact_policy: ArtifactValidationPolicy::default(),
        work_limit,
        job: None,
        producer_rule: Some(rule),
        structural_admission: None,
    }
}

fn learn_decoy(
    fixture: &Fixture,
    memory: &MemoryBudget,
) -> TestResult<(SchemaPlanCache, Vec<DecodedFrameOutput>)> {
    let samples = fixture.samples();
    let stored = fixture.stored();
    let frames = replay_frozen_frames(
        &samples,
        &stored,
        &fixture.sessions,
        &fixture.decoy,
        LEARNING_WORK,
    )?;
    let mut cache = SchemaPlanCache::default();
    let mut opts = options(&fixture.decoy, LEARNING_WORK);
    let admission = super::record_gate::StructuralAdmission {
        memory,
        maximum: CHECKPOINT_LIMIT,
    };
    opts.structural_admission = Some(&admission);
    let learned = cache.screen_candidate(&frames, &fixture.report, opts)?;
    assert_ne!(learned.status, GateStatus::ArtifactValidated);
    Ok((cache, frames))
}

fn encode_checkpoint(cache: &SchemaPlanCache) -> TestResult<Vec<u8>> {
    let limits = RecordSchemaProposalLimits::default()
        .discovery
        .record_limits;
    Ok(serde_json::to_vec(
        &cache.checkpoint_description(limits, CHECKPOINT_LIMIT)?,
    )?)
}

fn budget() -> MemoryBudget {
    MemoryBudget::new(256 * 1024 * 1024)
}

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
        super::super::checkpoint::unavailable_reason(&error),
        Some(super::super::checkpoint::CheckpointUnavailable::SizeLimit),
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

fn forge_cached_schema_receipt(encoded: &[u8]) -> TestResult<Vec<u8>> {
    let mut forged: Value = serde_json::from_slice(encoded)?;
    let mut changed = false;
    for plan in forged
        .get_mut("plans")
        .and_then(Value::as_array_mut)
        .ok_or("plans")?
    {
        for alt in plan
            .pointer_mut("/plan/alternatives")
            .and_then(Value::as_array_mut)
            .ok_or("alts")?
        {
            if let Some(d) =
                alt.pointer_mut("/observed/accepted_schema/artifact_receipt/output_sha256")
            {
                *d = Value::String("0".repeat(64));
                changed = true;
            }
        }
    }
    assert!(
        changed,
        "checkpoint did not retain positive schema evidence"
    );
    Ok(serde_json::to_vec(&forged)?)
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
    assert!(super::record_gate::checkpoint::replay::replay(&fixture.correct, &mut ctx).is_err());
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
    super::record_gate::checkpoint::replay::replay(&fixture.correct, &mut ctx)?;
    assert!(work.verification_work_bytes() >= required);
    Ok(())
}

fn decoy_header_only_desc(
    fixture: &Fixture,
    memory: &MemoryBudget,
    limits: RecordSchemaProposalLimits,
) -> TestResult<Value> {
    let (cache, _) = learn_decoy(fixture, memory)?;
    let mut desc = serde_json::to_value(
        cache.checkpoint_description(limits.discovery.record_limits, CHECKPOINT_LIMIT)?,
    )?;
    assert_eq!(
        desc.get("headers").and_then(Value::as_array).map(Vec::len),
        Some(1)
    );
    assert_eq!(
        desc.get("producers")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    *desc.get_mut("plans").ok_or("plans")? = json!([]);
    Ok(desc)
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
    super::record_gate::checkpoint::replay::replay(&fixture.decoy, &mut replay_ctx)?;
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

fn assert_invalid_header(
    fixture: &Fixture,
    memory: &MemoryBudget,
    limits: RecordSchemaProposalLimits,
    desc: &Value,
) -> TestResult {
    let mut work = RelationalRestoreBudget::new(RESTORE_WORK, 100_000);
    match fixture.restore_gate(&serde_json::to_vec(desc)?, limits, memory, &mut work) {
        Err(RecoveryExecutionError::Coordinator(RecoveryError::InvalidCheckpoint)) => Ok(()),
        Ok(_) => Err("restored header cache silently discarded a saved entry".into()),
        Err(e) => Err(format!("unexpected header restore failure: {e:?}").into()),
    }
}
