use super::{
    Counter, Job, Limits, MemoryBudget, MemoryClass, PendingCase, RecoveryContext, RecoveryOptions,
    RecoveryProfile, process_case_batch, two_udp_flows,
};
use crate::workbench::full_source::{
    AcquisitionOptions, FullSourceItem, IndexedAnalysisContext, IndexedAnalysisOptions,
    acquire_indexed_source, analyze_indexed_source_with_context,
};
use l2_workbench::{
    evidence::Case,
    job::{MemoryLease, cache::Cache},
    protocol::ProtocolLimits,
};
use std::{error::Error, fs};

const HEADROOM: u64 = 16 * 1024;

fn item_case(item: &FullSourceItem) -> &Case {
    match item {
        FullSourceItem::Flow(flow) => &flow.result.case,
        FullSourceItem::FlowPage(page) => &page.result.case,
        FullSourceItem::Cohort(cohort) => &cohort.result.case,
    }
}

fn hold_unassigned_root_memory(
    native: &Case,
    budget: &MemoryBudget,
) -> Result<MemoryLease, Box<dyn Error>> {
    let usage = native.resource_usage();
    let retained = native
        .charged_memory_bytes()
        .unwrap_or(u64::try_from(usage.blob_bytes)? + u64::try_from(usage.details_bytes)?);
    let reports = u64::try_from(ProtocolLimits::default().max_report_bytes)? * 2;
    let snapshot = budget.snapshot()?;
    let remaining = snapshot.limit_bytes - snapshot.used_bytes;
    // Keep room for one worker and only a small unreserved root balance
    Ok(budget.try_reserve(
        MemoryClass::Base,
        remaining
            .checked_sub(retained + reports + HEADROOM)
            .ok_or("fixture exceeded the budget")?,
    )?)
}

#[test]
fn cached_collection_uses_each_workers_reserved_credit() -> Result<(), Box<dyn Error>> {
    const LIMIT: u64 = 64 * 1024 * 1024;
    let directory = tempfile::tempdir()?;
    let capture = directory.path().join("flows.pcap");
    fs::write(&capture, two_udp_flows()?)?;
    let budget = MemoryBudget::new(LIMIT);
    let cache = Cache::open_at_with_memory_budget(
        directory.path().join("cache"),
        directory.path().join("state"),
        64 * 1024 * 1024,
        budget.clone(),
    )?;
    let options = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        memory_limit: LIMIT,
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let mut indexed =
        acquire_indexed_source(&capture, directory.path(), &AcquisitionOptions::default())?;
    indexed.store.set_memory_budget(budget.clone())?;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let job = Job::new("scoped cached collection");
    let mut expected = Vec::new();
    let mut restored = Vec::new();

    for warm in [false, true] {
        let context = RecoveryContext {
            cache: Some(&cache),
            job: warm.then_some(&job),
            memory: Some(&budget),
            options: &options,
        };
        analyze_indexed_source_with_context(
            &indexed.store,
            &indexed.receipt,
            IndexedAnalysisOptions {
                limits: Limits::default(),
                include_cohorts: false,
            },
            IndexedAnalysisContext::default(),
            |item| {
                let held = if warm {
                    Some(hold_unassigned_root_memory(item_case(&item), &budget)?)
                } else {
                    None
                };
                let mut batch = vec![PendingCase::new(item)?];
                process_case_batch(&mut batch, &pool, directory.path(), &context, |recovered| {
                    let mut bytes = Vec::new();
                    item_case(&recovered.item).write_json(&mut bytes)?;
                    if warm {
                        restored.push(bytes);
                    } else {
                        expected.push(bytes);
                    }
                    Ok(())
                })?;
                drop(held);
                Ok(())
            },
        )?;
    }
    assert_ne!(expected.len(), 0);
    assert_eq!(restored, expected);
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CacheHits).copied(),
        Some(u64::try_from(expected.len())?)
    );
    Ok(())
}

#[test]
fn sealed_workspace_replays_pages_and_cohort_packet_maps() -> Result<(), Box<dyn Error>> {
    // Each pair of HTTP packets fits one flow. Force supplementary pages,
    // split cohorts and then a single unsplit cohort under separate frozen plans
    for (frames, pages, chunks) in [(1, 4, 0), (4, 0, 2), (8, 0, 1)] {
        verify_workspace_selection(frames, pages, chunks)?;
    }
    Ok(())
}

fn verify_workspace_selection(frames: u64, pages: u64, chunks: u64) -> Result<(), Box<dyn Error>> {
    use crate::workbench::full_source::analyze_indexed_source_with_replay;

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let capture = root.join("flows.pcap");
    fs::write(&capture, super::support::four_http_flows()?)?;
    let job_dir = tempfile::tempdir_in(root)?;
    let budget = MemoryBudget::new(512 << 20);
    let cache = Cache::open_job(job_dir.path(), budget.clone())?;
    let options = RecoveryOptions {
        profile: RecoveryProfile::Fast,
        memory_limit: 512 << 20,
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let context = RecoveryContext {
        cache: Some(&cache),
        job: None,
        memory: Some(&budget),
        options: &options,
    };
    let indexed = acquire_indexed_source(&capture, root, &AcquisitionOptions::default())?;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let policy = IndexedAnalysisOptions {
        limits: Limits {
            frames,
            ..Limits::default()
        },
        include_cohorts: true,
    };
    let mut original = Vec::new();
    let cold = analyze_indexed_source_with_context(
        &indexed.store,
        &indexed.receipt,
        policy,
        IndexedAnalysisContext::default(),
        |item| {
            let mut batch = vec![PendingCase::new(item)?];
            process_case_batch(&mut batch, &pool, root, &context, |case| {
                assert!(case.recovery.graph.is_some());
                original.push((case.scope, packet_map(&case.item)));
                Ok(())
            })
        },
    )?;
    assert_eq!(cold.analysis.supplementary_pages.pages, pages);
    assert_eq!(
        cold.cohort_analysis
            .ok_or("no cohort pass")?
            .analysis_chunks,
        chunks
    );
    let mut restored = Vec::new();
    let warm = analyze_indexed_source_with_replay(
        &indexed.store,
        &indexed.receipt,
        policy,
        IndexedAnalysisContext::default(),
        |selection| crate::export::recovery_cache::replay_selection(selection, &context),
        |item, hit| {
            let (scope, recovery) = hit.ok_or("sealed selection was reconstructed")?;
            assert!(recovery.graph.is_some());
            assert!(
                item_case(&item).nodes().is_empty(),
                "sealed selection retained a native Case"
            );
            restored.push((scope, packet_map(&item)));
            Ok(())
        },
    )?;
    assert_eq!(original, restored);
    assert_eq!(serde_json::to_value(cold)?, serde_json::to_value(warm)?);
    Ok(())
}

fn packet_map(item: &FullSourceItem) -> Vec<(u32, i64)> {
    match item {
        FullSourceItem::Cohort(cohort) => cohort.packet_flow_ids.clone(),
        _ => Vec::new(),
    }
}
