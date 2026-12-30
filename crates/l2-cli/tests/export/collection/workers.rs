use super::super::artifact_collection::ArtifactLimits;
use super::super::collection::collect_case_artifacts_with_context;
use super::super::processing::{PendingCase, process_case_batch};
use super::support::{
    TestResult, collect_jobs, collect_oom, four_http_flows, new_col, rec_ctx, recover_cases,
    recovered_test_context, two_udp_flows,
};
use crate::arguments::{RecoveryOptions, RecoveryProfile};
use crate::workbench::full_source::{
    AcquisitionOptions, IndexedAnalysisContext, IndexedAnalysisOptions, acquire_indexed_source,
    analyze_indexed_source_with_context,
};
use l2_workbench::{
    job::{Counter, Job, MemoryBudget, MemoryClass, MemoryError, Phase, PhaseState},
    reconstruction::Limits,
};
use serde_json::json;
use std::{fs, io};

#[test]
fn pool_size_respects_execution_memory_before_starting_threads() {
    use super::super::processing::recovery_worker_count;
    // The same frozen analysis plan can be retried with a different working budget
    for requested in [None, Some(20)] {
        assert_eq!(recovery_worker_count(requested, 20, 64 << 20), 1);
        assert_eq!(recovery_worker_count(requested, 20, 128 << 20), 2);
        assert_eq!(recovery_worker_count(requested, 20, 2 << 30), 20);
    }
    assert_eq!(recovery_worker_count(Some(1), 20, 2 << 30), 1);
    assert_eq!(recovery_worker_count(None, 20, 1), 1);
}

#[test]
fn worker_count_phases_and_parallel_collection_preserve_output() -> TestResult {
    for (req, avail, want) in [(Some(3), 8, 3), (None, 8, 8), (Some(8), 2, 2), (None, 0, 1)] {
        assert_eq!(
            super::super::processing::recovery_worker_count(req, avail, 1 << 30),
            want
        );
    }
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    fs::write(&cap, two_udp_flows()?)?;
    let job = Job::new("collection phase test");
    let single = collect_jobs(&cap, dir.path(), 1, Some(&job))?;
    assert_eq!(collect_jobs(&cap, dir.path(), 2, None)?, single);
    let snap = job.snapshot()?;
    for phase in [
        Phase::Ingestion,
        Phase::Reconstruction,
        Phase::NativeExtraction,
        Phase::FramingRecordDiscovery,
        Phase::TransformDiscovery,
        Phase::AssemblyValidation,
        Phase::Expansion,
    ] {
        assert_eq!(
            snap.phase(phase).map(|p| p.state),
            Some(PhaseState::Completed),
            "{phase:?}"
        );
    }
    assert_eq!(snap.counters.get(&Counter::Flows), Some(&2));
    Ok(())
}

#[test]
fn collection_memory_failure_preserves_and_escapes_capture_context() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    let (err, budget) = collect_oom(dir.path(), &cap, "s1")?;
    assert!(matches!(
        crate::memory_error::find(err.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert!(err.to_string().contains(&cap.display().to_string()));
    assert!(err.to_string().contains("--jobs 1"));
    assert!(err.to_string().contains("--memory-limit"));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    #[cfg(unix)]
    {
        let ctrl = dir.path().join("flow\n\u{1b}[31m.pcap");
        let (err, _) = collect_oom(dir.path(), &ctrl, "s2")?;
        let msg = err.to_string();
        assert!(msg.contains(&ctrl.display().to_string().escape_debug().to_string()));
        assert!(!msg.contains('\n') && !msg.contains('\u{1b}'));
    }
    Ok(())
}

#[test]
fn recovered_artifact_collection_uses_the_shared_selector_budget() -> TestResult {
    let (_dir, mut col) = new_col(ArtifactLimits::default())?;
    let mut case = l2_workbench::evidence::Case::new();
    case.add_bytes_node("record_object", b"recoverable", Vec::new(), json!({}))?;
    let budget = MemoryBudget::new(64 * 1024);
    let blocker = budget.try_reserve(MemoryClass::Cache, budget.snapshot()?.limit_bytes)?;
    let err = collect_case_artifacts_with_context(&mut col, &case, Some(&budget), |_, _| {
        Ok(recovered_test_context())
    })
    .err()
    .ok_or("recovered collection ignored the shared memory limit")?;
    assert!(matches!(
        crate::memory_error::find(err.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(col.coverage().references_selected, 0);
    drop(blocker);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    collect_case_artifacts_with_context(&mut col, &case, Some(&budget), |_, _| {
        Ok(recovered_test_context())
    })?;
    assert_eq!(col.coverage().references_selected, 1);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn real_recovery_worker_preserves_shared_memory_limit_failure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("http.pcap");
    fs::write(&cap, four_http_flows()?)?;
    let mut idx = acquire_indexed_source(&cap, dir.path(), &AcquisitionOptions::default())?;
    let budget = MemoryBudget::new(4 * 1024 * 1024);
    idx.store.set_memory_budget(budget.clone())?;
    let opts = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        ..RecoveryOptions::default()
    };
    let ctx = rec_ctx(Some(&budget), None, &opts);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let mut observed = None;
    let aopts = IndexedAnalysisOptions {
        limits: Limits::default(),
        include_cohorts: false,
    };
    let res = analyze_indexed_source_with_context(
        &idx.store,
        &idx.receipt,
        aopts,
        IndexedAnalysisContext::default(),
        |item| {
            let mut batch = vec![PendingCase::new(item)?];
            let s = budget.snapshot()?;
            let held = budget.try_reserve(MemoryClass::Base, s.limit_bytes - s.used_bytes)?;
            let err = process_case_batch(&mut batch, &pool, dir.path(), &ctx, |_| Ok(()))
                .err()
                .ok_or("recovery should fail when the shared budget is full")?;
            observed = crate::memory_error::find(err.as_ref());
            drop(held);
            Err(io::Error::other("stop after the first Case").into())
        },
    );
    assert!(res.is_err() && matches!(observed, Some(MemoryError::Limit { .. })));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn workers_memory_admission_and_oversized_batches_preserve_outputs() -> TestResult {
    const BIG: u64 = 256 * 1024 * 1024;
    const TIGHT: u64 = 48 * 1024 * 1024;
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("flows.pcap");
    fs::write(&cap, four_http_flows()?)?;

    let one = recover_cases(&cap, dir.path(), 1, 1, BIG, 0)?;
    assert!(one.core.3.len() == 4 && one.peak_case > 0 && one.live_bytes == 0);
    for jobs in [2, 4] {
        let par = recover_cases(&cap, dir.path(), jobs, jobs, BIG, 0)?;
        assert_eq!(par.core, one.core);
        assert_eq!((&par.source, &par.manifest), (&one.source, &one.manifest));
        assert!(par.peak_case > 0 && par.live_bytes == 0);
    }

    let queued = recover_cases(&cap, dir.path(), 2, 4, BIG, 0)?;
    assert_eq!(queued.core, one.core);
    assert!(queued.ws.peak_active_cases <= 2 && queued.live_bytes == 0);

    // Keep two startup reservations from fitting even with adaptive report sizing
    let occupied = TIGHT * 3 / 4;
    let tight_ref = recover_cases(&cap, dir.path(), 1, 1, TIGHT, occupied)?;
    let con = recover_cases(&cap, dir.path(), 4, 4, TIGHT, occupied)?;
    assert_eq!(con.core, tight_ref.core);
    let ws = con.ws;
    assert_eq!(ws.peak_active_cases, 1);
    assert_eq!(ws.admitted_cases, u64::try_from(con.core.1.len())?);
    assert!(ws.admission_denials > 0);
    assert_eq!(
        (ws.active_cases, ws.reserved_bytes, con.live_bytes),
        (0, 0, 0)
    );
    Ok(())
}
