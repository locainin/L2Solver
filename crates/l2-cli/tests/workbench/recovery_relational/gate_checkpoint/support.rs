use super::*;

pub(in super::super) const CHECKPOINT_LIMIT: usize = 4 * 1024 * 1024;
pub(in super::super) const PLAN_WORKSPACE_LIMIT: usize = 64 * 1024 * 1024;
pub(super) const LEARNING_WORK: usize = 64 * 1024 * 1024;
pub(super) const RESTORE_WORK: usize = 128 * 1024 * 1024;
pub(super) const PROBE_WORK: usize = 16 * 1024;
pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(in super::super) struct Fixture {
    pub(in super::super) messages: Vec<ReplayMessage>,
    pub(in super::super) sessions: Vec<RelationalSessionId>,
    pub(in super::super) report: RelationalTransformReport,
    pub(in super::super) correct: RelationalTransformRule,
    pub(super) decoy: RelationalTransformRule,
}

impl Fixture {
    pub(in super::super) fn new() -> TestResult<Self> {
        let fixture =
            super::super::super::record_discovery_tests::build_session_relative_fixture()?;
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

    pub(in super::super) fn samples(&self) -> Vec<RelationalRecordSample<'_>> {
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

    pub(in super::super) fn stored(&self) -> Vec<StoredSample> {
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

    pub(in super::super) fn restore_context<'a>(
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

    pub(super) fn restore_gate(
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

pub(super) fn options(
    rule: &RelationalTransformRule,
    work_limit: usize,
) -> SchemaCandidateOptions<'_> {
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

pub(super) fn learn_decoy(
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
    let admission = super::super::record_gate::StructuralAdmission {
        memory,
        maximum: CHECKPOINT_LIMIT,
    };
    opts.structural_admission = Some(&admission);
    let learned = cache.screen_candidate(&frames, &fixture.report, opts)?;
    assert_ne!(learned.status, GateStatus::ArtifactValidated);
    Ok((cache, frames))
}

pub(super) fn encode_checkpoint(cache: &SchemaPlanCache) -> TestResult<Vec<u8>> {
    let limits = RecordSchemaProposalLimits::default()
        .discovery
        .record_limits;
    Ok(serde_json::to_vec(
        &cache.checkpoint_description(limits, CHECKPOINT_LIMIT)?,
    )?)
}

pub(super) fn budget() -> MemoryBudget {
    MemoryBudget::new(256 * 1024 * 1024)
}

pub(super) fn forge_cached_schema_receipt(encoded: &[u8]) -> TestResult<Vec<u8>> {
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

pub(super) fn decoy_header_only_desc(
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

pub(super) fn assert_invalid_header(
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
