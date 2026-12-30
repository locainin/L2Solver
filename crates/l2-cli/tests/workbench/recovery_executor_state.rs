use super::execution_state::{SchedulerCursor, SchedulerPhase, step};
use super::{
    CaseIndex, CaseIndexScanLedger, JobProgress, RecoveryPlan, normal_policy, test_support,
};
use l2_workbench::{evidence::Case, job::Job};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn saved_control_cursor_continues_live_executor_without_reseeding() -> TestResult {
    let mut case = Case::new();
    case.add_bytes_node("http_body", b"4142", Vec::new(), serde_json::json!({}))?;
    case.add_bytes_node("udp_payload", b"4344", Vec::new(), serde_json::json!({}))?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let policy = normal_policy(&case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let mut cursor = SchedulerCursor::default();
    // Pause after actual candidate work rather than just source enumeration
    for _ in 0..100 {
        assert!(step(&mut executor, &mut cursor)?);
        if executor.coordinator.work_bytes_charged() > 0 {
            break;
        }
    }
    let charged = executor.coordinator.work_bytes_charged();
    assert!(charged > 0);
    assert!(matches!(cursor.phase, SchedulerPhase::Running));
    let index_charged = executor.case_index.scan_ledger.charged();
    let mut restored: SchedulerCursor = serde_json::from_slice(&serde_json::to_vec(&cursor)?)?;
    while step(&mut executor, &mut restored)? {}

    assert!(executor.case.blobs().iter().any(|blob| blob.bytes == b"AB"));
    assert!(executor.case.blobs().iter().any(|blob| blob.bytes == b"CD"));
    assert!(executor.coordinator.work_bytes_charged() >= charged);
    assert!(executor.case_index.scan_ledger.charged() >= index_charged);
    assert!(matches!(restored.phase, SchedulerPhase::Finished));
    Ok(())
}

#[test]
fn cancellation_during_seeding_keeps_the_cursor_and_frontier_unchanged() -> TestResult {
    let mut case = Case::new();
    case.add_bytes_node("http_body", b"4142", Vec::new(), serde_json::json!({}))?;
    case.add_bytes_node("udp_payload", b"4344", Vec::new(), serde_json::json!({}))?;
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let mut cursor = SchedulerCursor::default();
    assert!(step(&mut executor, &mut cursor)?);
    assert!(step(&mut executor, &mut cursor)?);
    assert!(matches!(
        cursor.phase,
        SchedulerPhase::Seeding { next: 1, .. }
    ));
    let saved = serde_json::to_vec(&cursor)?;
    let next_candidate = executor.coordinator.peek_next_id();
    let candidates = executor.coordinator.candidate_count();
    let job = Job::new("cancel source admission");
    job.request_cancel();
    executor.job = Some(JobProgress::new(job));

    assert!(step(&mut executor, &mut cursor).is_err());
    assert_eq!(serde_json::to_vec(&cursor)?, saved);
    assert_eq!(executor.coordinator.peek_next_id(), next_candidate);
    assert_eq!(executor.coordinator.candidate_count(), candidates);
    Ok(())
}

#[test]
fn invalid_seed_position_or_predecessor_is_rejected_before_admitting_work() -> TestResult {
    for invalid_position in [false, true] {
        let mut case = Case::new();
        case.add_bytes_node("http_body", b"4142", Vec::new(), serde_json::json!({}))?;
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
        executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
        let mut cursor = SchedulerCursor::default();
        assert!(step(&mut executor, &mut cursor)?);
        let SchedulerPhase::Seeding {
            total,
            previous,
            next,
        } = &mut cursor.phase
        else {
            return Err("fixture has no source admission phase".into());
        };
        if invalid_position {
            *next = *total + 1;
        } else {
            *previous = Some(1);
        }
        let candidates = executor.coordinator.candidate_count();
        assert!(step(&mut executor, &mut cursor).is_err());
        assert_eq!(executor.coordinator.candidate_count(), candidates);
    }
    Ok(())
}

#[test]
fn finished_control_cursor_never_reopens_a_cancelled_job() -> TestResult {
    let mut case = Case::new();
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    executor.case_index = CaseIndex::with_ledger(CaseIndexScanLedger::new()?);
    let mut cursor = SchedulerCursor::default();
    while step(&mut executor, &mut cursor)? {}
    assert!(matches!(cursor.phase, SchedulerPhase::Finished));
    let job = Job::new("already completed scheduler");
    job.request_cancel();
    executor.job = Some(JobProgress::new(job));
    assert!(!step(&mut executor, &mut cursor)?);
    assert_eq!(executor.coordinator.candidate_count(), 0);
    Ok(())
}

#[test]
fn large_root_seeding_uses_a_compact_cursor() -> TestResult {
    let mut case = Case::new();
    for id in 0_u64..4_321 {
        let kind = if id.is_multiple_of(3) {
            "http_body"
        } else {
            "udp_payload"
        };
        case.add_bytes_node(
            kind,
            &(id % 43).to_be_bytes(),
            vec![],
            serde_json::json!({}),
        )?;
    }
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut executor = super::new_executor(&mut case, &plan, policy, true, None, None)?;
    let mut cursor = SchedulerCursor::default();
    assert!(step(&mut executor, &mut cursor)?);
    let saved = serde_json::to_vec(&cursor)?;
    assert!(
        saved.len() < 512,
        "seeding cursor used {} bytes",
        saved.len()
    );
    Ok(())
}

#[test]
fn spilled_seed_checkpoint_rebuilds_only_the_remaining_schedule() -> TestResult {
    use super::checkpoint;
    use l2_workbench::job::MemoryBudget;
    let mut case = Case::new();
    for n in 0_u64..1_151 {
        let kind = if n.is_multiple_of(5) {
            "udp_payload"
        } else {
            "http_body"
        };
        case.add_bytes_node(kind, &(n % 17).to_be_bytes(), vec![], serde_json::json!({}))?;
    }
    let plan = RecoveryPlan::default();
    let policy = normal_policy(&case)?;
    let mut executor = super::new_executor(&mut case, &plan, policy.clone(), true, None, None)?;
    let mut cursor = SchedulerCursor::default();
    // Cross the first page, then restart in the middle of a repeated digest
    for _ in 0..=149 {
        assert!(step(&mut executor, &mut cursor)?);
    }
    let before = executor.case_index.scan_ledger.charged();
    let mut bytes = Vec::new();
    checkpoint::write(&executor, &cursor, &mut bytes, 8 << 20)?;
    let mut expected = Vec::new();
    while matches!(cursor.phase, SchedulerPhase::Seeding { .. }) {
        assert!(step(&mut executor, &mut cursor)?);
        if let SchedulerPhase::Seeding { previous, .. } = cursor.phase {
            expected.push(previous);
        }
    }
    assert_eq!(expected.len(), 1_151 - 149);
    let candidates = executor.coordinator.candidate_count();
    drop(executor);

    let memory = MemoryBudget::new(64 << 20);
    let (mut resumed, mut saved) =
        checkpoint::read(&mut case, &plan, &policy, &bytes, 8 << 20, Some(&memory))?;
    assert_eq!(resumed.case_index.scan_ledger.charged(), before);
    let during_seeding = memory.snapshot()?.used_bytes;
    for expected_id in expected {
        assert!(step(&mut resumed, &mut saved)?);
        let SchedulerPhase::Seeding { previous, .. } = saved.phase else {
            return Err("source admission finished early".into());
        };
        assert_eq!(previous, expected_id);
    }
    assert!(step(&mut resumed, &mut saved)?);
    assert!(matches!(saved.phase, SchedulerPhase::Running));
    assert_eq!(resumed.coordinator.candidate_count(), candidates);
    assert_eq!(resumed.case_index.scan_ledger.charged(), before);
    assert!(during_seeding >= memory.snapshot()?.used_bytes + (512 << 10));
    drop(resumed);
    drop(saved);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}
