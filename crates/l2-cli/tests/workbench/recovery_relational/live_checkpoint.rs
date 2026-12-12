use super::super::super::{
    GateAssessment, PreparedRelationalCohort, RelationalCohortKey, RelationalDiscoveryContext,
    RelationalLane, StoredSample,
    history::RelationalReplayHistories,
    record_gate::GateStatus,
    scheduler_tests::{add_cohort_views, simple_cohort},
};
use super::{admit_prepared, decode_history, prepare, take_history, validate_saved_assessment};
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{
        RecoveryPlan, execution_state::SchedulerCursor, normal_policy, resume::RecoveryResume,
        test_support,
    },
};
use l2_workbench::{
    job::cache::{Cache, SourceIdentity, StageKey},
    job::{MemoryBudget, MemoryClass},
    protocol::{Direction, MessageContext, RelationalReplayHistory},
};

#[test]
fn forged_history_capacity() -> Result<(), Box<dyn std::error::Error>> {
    let memory = MemoryBudget::new(2 * 1024 * 1024);
    let mut saved = serde_json::to_value(RelationalReplayHistory::new(1024))?;
    *saved.get_mut("max_bytes").ok_or("missing history limit")? = serde_json::json!(u64::MAX);
    *saved
        .get_mut("entry_capacity")
        .ok_or("missing history capacity")? = serde_json::json!(u64::MAX / 128);
    let encoded = serde_json::to_vec(&saved)?;
    assert!(decode_history(&encoded, 1024, &memory).is_err());
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    assert_eq!(memory.snapshot()?.rejected, 0);
    Ok(())
}

#[test]
fn history_decode_releases_charge() -> Result<(), Box<dyn std::error::Error>> {
    let memory = MemoryBudget::new(2 * 1024 * 1024);
    let maximum = 512 * 1024;
    let encoded = serde_json::to_vec(&RelationalReplayHistory::new(maximum))?;
    let history = decode_history(&encoded, maximum, &memory)?;
    assert_eq!(history.maximum_bytes(), maximum);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    drop(history);
    Ok(())
}

#[test]
fn restored_positive_receipt() {
    let assessment = GateAssessment {
        status: GateStatus::ArtifactValidated,
        details: serde_json::json!({}),
        accepted_schema: None,
        structural_evidence: None,
        assessment_scope: None,
        work_limited_at: None,
    };
    assert!(validate_saved_assessment(None, &assessment).is_err());
}

#[test]
fn restored_structural_witness() {
    let assessment = GateAssessment {
        status: GateStatus::StructurallySupported,
        details: serde_json::json!({}),
        accepted_schema: None,
        structural_evidence: None,
        assessment_scope: None,
        work_limited_at: None,
    };
    assert!(validate_saved_assessment(None, &assessment).is_err());
}

#[test]
fn cohort_charges() -> Result<(), Box<dyn std::error::Error>> {
    let memory = MemoryBudget::new(4 * 1024 * 1024);
    let mut first = prepared_cohort(4096);
    let mut second = prepared_cohort(8192);
    admit_prepared(&mut first, &memory)?;
    let first_used = memory.snapshot()?.used_bytes;
    assert!(first_used >= 4096);
    admit_prepared(&mut second, &memory)?;
    let both_used = memory.snapshot()?.used_bytes;
    assert!(both_used > first_used);
    drop(first);
    assert!(memory.snapshot()?.used_bytes > 0 && memory.snapshot()?.used_bytes < both_used);
    drop(second);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn preflight_skips_history() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = tempfile::tempdir()?;
    let options = RecoveryOptions {
        memory_limit: 96 * 1024,
        cache_max_bytes: 1024 * 1024,
        ..RecoveryOptions::default()
    };
    let cache = Cache::open_at(
        temporary.path().join("cache"),
        temporary.path().join("state"),
        options.cache_max_bytes,
    )?;
    let source = SourceIdentity::from_sha256("e".repeat(64))?;
    let key = StageKey::new(
        "preflight",
        1,
        "preflight",
        &serde_json::json!({}),
        &source,
        &[],
    )?;
    let mut lease = cache.lease(&key)?;
    let memory = MemoryBudget::new(options.memory_limit);
    let mut resume = RecoveryResume::new(&mut lease, &options, Some(&memory));

    let mut case = l2_workbench::evidence::Case::new();
    let (cohort_key, samples) = simple_cohort(&mut case, 1)?;
    let one = samples.get(..1).ok_or("missing single-session sample")?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    policy.relational_transform_plan.limits.max_total_bytes = 64 * 1024;
    policy.relational_incremental_plan = Some(policy.relational_transform_plan.clone());
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    add_cohort_views(&mut executor, cohort_key, one, one);
    assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
    let candidate = executor
        .coordinator
        .peek_next_id()
        .ok_or("candidate was not queued")?;
    resume.prepare(executor.case)?;

    let (prepared, _) = prepare(
        &mut executor,
        candidate,
        &mut SchedulerCursor::default(),
        &mut resume,
    )?;
    assert_eq!(prepared.len(), 1);
    assert_eq!(
        prepared.first().and_then(|cohort| cohort.reason.as_deref()),
        Some("insufficient_independent_sessions")
    );
    Ok(())
}

#[test]
fn missing_history_skips_charge() -> Result<(), Box<dyn std::error::Error>> {
    let memory = MemoryBudget::new(64 * 1024);
    let mut histories = RelationalReplayHistories::default();
    let mut context = prepared_cohort(0).context;
    context.lane = RelationalLane::Incremental;
    context.sessions_available = 2;

    let history = take_history(&mut histories, 8, 16 * 1024, true, &context, None, &memory)?;
    assert!(history.is_none());
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn history_oversize_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let maximum = 16 * 1024;
    for oversized_signature in [false, true] {
        let memory = MemoryBudget::new(u64::try_from(maximum * 2)?);
        let held = memory.try_reserve(MemoryClass::Executor, 1)?;
        let before = memory.snapshot()?;
        let mut histories = RelationalReplayHistories::default();
        let mut context = prepared_cohort(0).context;
        context.sessions_available = 2;
        if oversized_signature {
            context.samples = vec![history_sample(&context); maximum];
        } else {
            context.key.source_id = "x".repeat(maximum);
        }

        let history = take_history(&mut histories, 8, maximum, true, &context, None, &memory)?;
        assert!(history.is_none());
        let after = memory.snapshot()?;
        assert_eq!(after.used_bytes, before.used_bytes);
        assert_eq!(after.peak_bytes, before.peak_bytes);
        assert_eq!(after.rejected, before.rejected);
        drop(held);
    }
    Ok(())
}

#[test]
fn history_capacity_enforced() -> Result<(), Box<dyn std::error::Error>> {
    let maximum = 16 * 1024;
    let memory = MemoryBudget::new(u64::try_from(maximum * 2 - 1)?);
    let mut histories = RelationalReplayHistories::default();
    let context = prepared_cohort(0).context;

    assert!(take_history(&mut histories, 8, maximum, true, &context, None, &memory).is_err());
    assert_eq!(memory.snapshot()?.rejected, 1);
    Ok(())
}

#[test]
fn unavailable_history_is_free() -> Result<(), Box<dyn std::error::Error>> {
    let maximum = 16 * 1024;
    for wrong_identity in [false, true] {
        let memory = MemoryBudget::new(1);
        let mut histories = RelationalReplayHistories::default();
        let mut context = prepared_cohort(0).context;
        let maximum_slots = if wrong_identity { 8 } else { 0 };
        if wrong_identity {
            let mut sample = history_sample(&context);
            sample.context.scope = "other".to_owned();
            context.samples.push(sample);
        }

        assert!(
            take_history(
                &mut histories,
                maximum_slots,
                maximum,
                true,
                &context,
                None,
                &memory,
            )?
            .is_none()
        );
        let snapshot = memory.snapshot()?;
        assert_eq!(snapshot.peak_bytes, 0);
        assert_eq!(snapshot.rejected, 0);
    }
    Ok(())
}

#[test]
fn history_replacement_evicts() -> Result<(), Box<dyn std::error::Error>> {
    let maximum = 16 * 1024;
    let memory = MemoryBudget::new(u64::try_from(maximum * 2)?);
    let mut histories = RelationalReplayHistories::default();
    let mut context = prepared_cohort(0).context;
    let history = take_history(&mut histories, 8, maximum, true, &context, None, &memory)?
        .ok_or("missing initial history")?;
    histories.return_context(&context, history)?;
    context.samples = vec![history_sample(&context); maximum];

    assert!(take_history(&mut histories, 8, maximum, true, &context, None, &memory)?.is_none());
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    context.samples.clear();
    context.lane = RelationalLane::Incremental;
    assert!(take_history(&mut histories, 8, maximum, true, &context, None, &memory)?.is_none());
    Ok(())
}

fn history_sample(context: &RelationalDiscoveryContext) -> StoredSample {
    StoredSample {
        node_id: 1,
        context: MessageContext {
            source: context.key.source_id.clone(),
            scope: context.key.scope_json.clone(),
            session: 1,
            direction: context.key.direction,
        },
        session_order: 1,
        direction_node_id: 1,
        episode_node_id: 1,
        stream_offset: 0,
    }
}

fn prepared_cohort(report_bytes: usize) -> PreparedRelationalCohort {
    PreparedRelationalCohort {
        context: RelationalDiscoveryContext {
            lane: RelationalLane::Normal,
            key: RelationalCohortKey {
                source_id: "source".into(),
                scope_json: "scope".into(),
                endpoints_json: "{}".into(),
                direction: Direction::FirstToSecond,
                framing_rule_json: "framed".into(),
                schema_json: "{}".into(),
            },
            sample_node_ids: Vec::new(),
            samples: Vec::new(),
            sessions_available: 0,
            omitted_sessions: 0,
            omitted_samples: 0,
            source_eligibility_omissions: 0,
            input_coverage_complete: true,
        },
        report_bytes: vec![0x5a; report_bytes],
        outputs: Vec::new(),
        decoded_frames: Vec::new(),
        accepted_schemas: Vec::new(),
        structural_evidence: Vec::new(),
        producer_rules: Vec::new(),
        producer_memory: None,
        published_rules: Vec::new(),
        history_used: false,
        report_details_complete: true,
        search_exhaustive_within_plan: false,
        candidate_limit_remaining: 0,
        locator_candidate_limit_remaining: 0,
        work_bytes_remaining: 0,
        reason: None,
        retained_memory: None,
    }
}
