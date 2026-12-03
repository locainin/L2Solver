use super::super::super::{
    GateAssessment, PreparedRelationalCohort, RelationalCohortKey, RelationalDiscoveryContext,
    RelationalLane,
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
    job::MemoryBudget,
    job::cache::{Cache, SourceIdentity, StageKey},
    protocol::{Direction, RelationalReplayHistory},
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
