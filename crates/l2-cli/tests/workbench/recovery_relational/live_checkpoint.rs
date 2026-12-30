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
    job::{
        MemoryBudget, MemoryClass,
        cache::{Cache, SourceIdentity, StageKey},
    },
    protocol::{Direction, MessageContext, RelationalReplayHistory},
};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn history_decode_capacity_and_charge_release() -> TestResult {
    let memory = MemoryBudget::new(2 * 1024 * 1024);
    let mut saved = serde_json::to_value(RelationalReplayHistory::new(1024))?;
    *saved.get_mut("max_bytes").ok_or("limit")? = serde_json::json!(u64::MAX);
    *saved.get_mut("entry_capacity").ok_or("capacity")? = serde_json::json!(u64::MAX / 128);
    assert!(decode_history(&serde_json::to_vec(&saved)?, 1024, &memory).is_err());
    assert_eq!(
        (memory.snapshot()?.used_bytes, memory.snapshot()?.rejected),
        (0, 0)
    );

    let maximum = 512 * 1024;
    let encoded = serde_json::to_vec(&RelationalReplayHistory::new(maximum))?;
    let history = decode_history(&encoded, maximum, &memory)?;
    assert_eq!(history.maximum_bytes(), maximum);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    drop(history);
    Ok(())
}

#[test]
fn restored_positive_and_structural_assessments_require_evidence() {
    for status in [
        GateStatus::ArtifactValidated,
        GateStatus::StructurallySupported,
    ] {
        let assessment = GateAssessment {
            status,
            details: serde_json::json!({}),
            accepted_schema: None,
            structural_evidence: None,
            assessment_scope: None,
            work_limited_at: None,
        };
        assert!(validate_saved_assessment(None, &assessment).is_err());
    }
}

#[test]
fn cohort_charges() -> TestResult {
    let memory = MemoryBudget::new(4 * 1024 * 1024);
    let (mut first, mut second) = (prepared_cohort(4096), prepared_cohort(8192));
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
fn preflight_skips_history() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let options = RecoveryOptions {
        memory_limit: 96 * 1024,
        cache_max_bytes: 1024 * 1024,
        ..RecoveryOptions::default()
    };
    let cache = Cache::open_at(
        tmp.path().join("cache"),
        tmp.path().join("state"),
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
    let one = samples.get(..1).ok_or("single sample")?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    policy.relational_transform_plan.limits.max_total_bytes = 64 * 1024;
    policy.relational_incremental_plan = Some(policy.relational_transform_plan.clone());
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    add_cohort_views(&mut executor, cohort_key, one, one);
    assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
    let candidate = executor.coordinator.peek_next_id().ok_or("candidate")?;
    resume.prepare(executor.case)?;

    let (prepared, _) = prepare(
        &mut executor,
        candidate,
        &mut SchedulerCursor::default(),
        &mut resume,
    )?;
    assert_eq!(prepared.len(), 1);
    assert_eq!(
        prepared.first().and_then(|c| c.reason.as_deref()),
        Some("insufficient_independent_sessions")
    );
    Ok(())
}

#[test]
fn history_take_skip_oversize_capacity_and_eviction() -> TestResult {
    let maximum = 16 * 1024;

    // Missing history skips charge
    let memory = MemoryBudget::new(64 * 1024);
    let mut histories = RelationalReplayHistories::default();
    let mut ctx = prepared_cohort(0).context;
    ctx.lane = RelationalLane::Incremental;
    ctx.sessions_available = 2;
    assert!(take_history(&mut histories, 8, maximum, true, &ctx, None, &memory)?.is_none());
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    // Oversized signature or source_id rejected without charging
    for oversized_sig in [false, true] {
        let mem = MemoryBudget::new(u64::try_from(maximum * 2)?);
        let held = mem.try_reserve(MemoryClass::Executor, 1)?;
        let before = mem.snapshot()?;
        let mut h = RelationalReplayHistories::default();
        let mut c = prepared_cohort(0).context;
        c.sessions_available = 2;
        if oversized_sig {
            c.samples = vec![history_sample(&c); maximum];
        } else {
            c.key.source_id = "x".repeat(maximum);
        }
        assert!(take_history(&mut h, 8, maximum, true, &c, None, &mem)?.is_none());
        let after = mem.snapshot()?;
        assert_eq!(
            (after.used_bytes, after.peak_bytes, after.rejected),
            (before.used_bytes, before.peak_bytes, before.rejected)
        );
        drop(held);
    }

    // Capacity enforced
    let mem = MemoryBudget::new(u64::try_from(maximum * 2 - 1)?);
    let mut h = RelationalReplayHistories::default();
    assert!(
        take_history(
            &mut h,
            8,
            maximum,
            true,
            &prepared_cohort(0).context,
            None,
            &mem
        )
        .is_err()
    );
    assert_eq!(mem.snapshot()?.rejected, 1);

    // Unavailable history (0 slots or mismatched scope) is free
    for wrong_identity in [false, true] {
        let mem = MemoryBudget::new(1);
        let mut h = RelationalReplayHistories::default();
        let mut c = prepared_cohort(0).context;
        let slots = if wrong_identity { 8 } else { 0 };
        if wrong_identity {
            let mut s = history_sample(&c);
            s.context.scope = "other".to_owned();
            c.samples.push(s);
        }
        assert!(take_history(&mut h, slots, maximum, true, &c, None, &mem)?.is_none());
        assert_eq!(
            (mem.snapshot()?.peak_bytes, mem.snapshot()?.rejected),
            (0, 0)
        );
    }

    // Replacement evicts previous entry
    let mem = MemoryBudget::new(u64::try_from(maximum * 2)?);
    let mut h = RelationalReplayHistories::default();
    let mut c = prepared_cohort(0).context;
    let initial = take_history(&mut h, 8, maximum, true, &c, None, &mem)?.ok_or("initial")?;
    h.return_context(&c, initial)?;
    c.samples = vec![history_sample(&c); maximum];
    assert!(take_history(&mut h, 8, maximum, true, &c, None, &mem)?.is_none());
    assert_eq!(mem.snapshot()?.used_bytes, 0);
    c.samples.clear();
    c.lane = RelationalLane::Incremental;
    assert!(take_history(&mut h, 8, maximum, true, &c, None, &mem)?.is_none());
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
        application_coverage: None,
        report_details_complete: true,
        search_exhaustive_within_plan: false,
        candidate_limit_remaining: 0,
        locator_candidate_limit_remaining: 0,
        work_bytes_remaining: 0,
        reason: None,
        retained_memory: None,
    }
}
