use super::support::{
    assert_cases_equal, assert_snapshot_metadata, case_and_scope, count_case_json_bytes,
    large_case_and_scope, open_cache, open_cache_with_limit, recover_flow,
    snapshot_graph_decoded_bytes,
};
use super::{RecoveryCaseKind, RecoveryContext, recover, recovery_key};
use crate::arguments::RecoveryOptions;
use l2_workbench::{
    evidence::MAX_EDGES,
    job::{Counter, Job, cache::CacheReadPolicy},
};
use std::error::Error;

#[test]
fn warm_cache_restores_the_case_and_local_coverage() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut first_case, scope) = case_and_scope(b"4142", 7)?;
    let first = recover_flow(&mut first_case, &scope, &options, Some(&cache), None)?;
    let expected_case = first_case.to_json()?;
    let entry_key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let entry = cache
        .lookup(&entry_key, CacheReadPolicy::AllowPartial)?
        .ok_or("the first recovery did not publish its cache entry")?;
    let graph_path = entry.directory().join("case.graph.gz");
    let blob_pack_path = entry.directory().join("case.blobs");
    assert!(
        graph_path.is_file(),
        "the exact graph stream should be stored"
    );
    assert!(
        blob_pack_path.is_file(),
        "the exact blob pack should be stored"
    );
    assert!(
        !entry.directory().join("case.json").exists(),
        "new entries should use the normalized snapshot pair"
    );
    assert_snapshot_metadata(entry.metadata())?;

    let job = Job::new("cached flow recovery");
    job.increment(Counter::CandidatesExamined, 7)?;
    let (mut second_case, second_scope) = case_and_scope(b"4142", 7)?;
    let second = recover_flow(
        &mut second_case,
        &second_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;
    let snapshot = job.snapshot()?;

    assert_eq!(second_case.to_json()?, expected_case);
    assert_eq!(
        serde_json::to_value(second.coverage)?,
        serde_json::to_value(first.coverage)?
    );
    assert_eq!(second.omissions, first.omissions);
    assert_eq!(second.task_dispositions, first.task_dispositions);
    assert_eq!(snapshot.counters.get(&Counter::CacheHits), Some(&1));
    assert_eq!(
        snapshot
            .counters
            .get(&Counter::CacheMisses)
            .copied()
            .unwrap_or(0),
        0
    );
    assert!(first.coverage.candidates > 0);
    assert_eq!(
        snapshot.counters.get(&Counter::CandidatesExamined),
        Some(&7),
        "a cache hit must not count cached candidates as newly examined"
    );
    Ok(())
}

#[test]
fn large_case_snapshot_commits_and_replays_above_the_legacy_json_limit()
-> Result<(), Box<dyn Error>> {
    const EDGE_COUNT: usize = MAX_EDGES - 10_000;
    const CACHE_LIMIT_BYTES: u64 = 96 * 1024 * 1024;

    let temporary = tempfile::tempdir()?;
    let cache = open_cache_with_limit(temporary.path(), CACHE_LIMIT_BYTES)?;
    let options = RecoveryOptions {
        cache_max_bytes: CACHE_LIMIT_BYTES,
        ..RecoveryOptions::default()
    };
    let (mut first_case, scope) = large_case_and_scope(EDGE_COUNT)?;
    assert!(
        count_case_json_bytes(&first_case)?
            > u64::try_from(l2_workbench::evidence::MAX_CASE_JSON_BYTES)?,
        "the test Case should exceed the legacy JSON cache ceiling"
    );

    let first_job = Job::new("large recovery snapshot commit");
    let first_result = recover_flow(
        &mut first_case,
        &scope,
        &options,
        Some(&cache),
        Some(&first_job),
    )?;
    assert_eq!(
        first_job.snapshot()?.counters.get(&Counter::CacheMisses),
        Some(&1)
    );
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let entry = cache
        .lookup(&key, CacheReadPolicy::AllowPartial)?
        .ok_or("the large Case recovery did not publish a cache entry")?;
    assert!(
        snapshot_graph_decoded_bytes(entry.metadata())?
            > u64::try_from(l2_workbench::evidence::MAX_CASE_JSON_BYTES)?
    );

    let (mut second_case, second_scope) = case_and_scope(b"4142", 101)?;
    let job = Job::new("large recovery snapshot replay");
    let second_result = recover_flow(
        &mut second_case,
        &second_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert_cases_equal(&second_case, &first_case)?;
    assert_eq!(
        serde_json::to_value(second_result.coverage)?,
        serde_json::to_value(first_result.coverage)?
    );
    assert_eq!(second_result.omissions, first_result.omissions);
    assert_eq!(job.snapshot()?.counters.get(&Counter::CacheHits), Some(&1));
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CacheMisses),
        Some(&0)
    );
    Ok(())
}

#[test]
fn refresh_recomputes_and_atomically_replaces_the_cached_recovery() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut initial_case, scope) = case_and_scope(b"4142", 9)?;
    recover_flow(&mut initial_case, &scope, &options, Some(&cache), None)?;

    let mut refresh = options.clone();
    refresh.refresh = true;
    let job = Job::new("refresh cached flow recovery");
    let (mut refreshed_case, refreshed_scope) = case_and_scope(b"4142", 9)?;
    let result = recover_flow(
        &mut refreshed_case,
        &refreshed_scope,
        &refresh,
        Some(&cache),
        Some(&job),
    )?;

    assert_eq!(result.coverage.flow_cases, 1);
    let snapshot = job.snapshot()?;
    assert_eq!(
        snapshot
            .counters
            .get(&Counter::CacheHits)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(snapshot.counters.get(&Counter::CacheMisses), Some(&1));
    assert_eq!(snapshot.cache_fallbacks.records().len(), 0);
    assert_eq!(cache.stats()?.entries, 1);
    Ok(())
}

#[test]
fn valid_cache_miss_and_no_cache_do_not_record_fallback_diagnostics() -> Result<(), Box<dyn Error>>
{
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let job = Job::new("cold cache recovery");
    let (mut case, scope) = case_and_scope(b"4142", 41)?;
    recover_flow(&mut case, &scope, &options, Some(&cache), Some(&job))?;

    let cold_snapshot = job.snapshot()?;
    assert_eq!(cold_snapshot.cache_fallbacks.records().len(), 0);
    assert_eq!(cold_snapshot.counters.get(&Counter::CacheMisses), Some(&1));

    let mut no_cache = options.clone();
    no_cache.no_cache = true;
    let no_cache_job = Job::new("cache disabled recovery");
    let (mut uncached_case, uncached_scope) = case_and_scope(b"4142", 41)?;
    recover_flow(
        &mut uncached_case,
        &uncached_scope,
        &no_cache,
        Some(&cache),
        Some(&no_cache_job),
    )?;

    let no_cache_snapshot = no_cache_job.snapshot()?;
    assert_eq!(no_cache_snapshot.cache_fallbacks.records().len(), 0);
    assert_eq!(
        no_cache_snapshot.counters.get(&Counter::CacheHits),
        Some(&0)
    );
    assert_eq!(
        no_cache_snapshot.counters.get(&Counter::CacheMisses),
        Some(&0)
    );
    Ok(())
}

#[test]
fn partial_recovery_is_reused_as_partial_for_the_same_policy() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut first_case, scope) = case_and_scope(b"4142", 11)?;
    first_case.mark_incomplete("fixture collection stopped early")?;

    let first = recover_flow(&mut first_case, &scope, &options, Some(&cache), None)?;

    assert!(!first.coverage.is_complete());
    assert_eq!(
        first
            .coverage
            .flow_cases_with_incomplete_case_evidence_collection,
        1
    );

    let job = Job::new("partial cache reuse");
    let (mut second_case, second_scope) = case_and_scope(b"4142", 11)?;
    second_case.mark_incomplete("fixture collection stopped early")?;
    let second = recover_flow(
        &mut second_case,
        &second_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert!(!second.coverage.is_complete());
    assert_eq!(
        second
            .coverage
            .flow_cases_with_incomplete_case_evidence_collection,
        1
    );
    assert_eq!(job.snapshot()?.counters.get(&Counter::CacheHits), Some(&1));
    Ok(())
}

#[test]
fn blocked_frame_intervals_survive_cache_replay() -> Result<(), Box<dyn Error>> {
    use crate::workbench::RecoveryOmission;
    let temp = tempfile::tempdir()?;
    let cache = open_cache(temp.path())?;
    let options = RecoveryOptions::default();
    let (mut case, scope) = case_and_scope(b"4142", 18)?;
    let mut result = recover_flow(&mut case, &scope, &options, None, None)?;
    let omission = RecoveryOmission::PagedFrameAnalysis {
        input_node: 1,
        receipt_node: 2,
        analyzed_prefix: 1024,
        deferred: 8,
    };
    result.omissions.push(omission.to_string());
    result.coverage.omissions += 1;
    result.coverage.unexamined_frame_occurrences = 8;
    result.blocked_frames = super::super::blocked::capture(&[omission], &mut None)?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    super::super::store_result(cache.lease(&key)?, &case, &result, &options, None)?;
    let entry = cache
        .lookup(&key, CacheReadPolicy::AllowPartial)?
        .ok_or("entry")?;
    let source = scope
        .get("source_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("source")?;
    let (_, mut restored) =
        super::super::cached_result(&entry, source, RecoveryCaseKind::Flow, &options, None)?;
    assert_eq!(
        serde_json::to_value(&restored.blocked_frames)?,
        serde_json::json!([{
            "receipt_node":2,"analyzed_prefix":1024,"deferred":8
        }])
    );
    restored.coverage.unexamined_frame_occurrences += 1;
    assert!(
        super::super::blocked::check(
            &mut restored.blocked_frames,
            restored.coverage.unexamined_frame_occurrences
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn sealed_workspace_reopens_without_admitting_the_entire_graph() -> Result<(), Box<dyn Error>> {
    use l2_workbench::job::{MemoryBudget, cache::Cache};

    let root = tempfile::tempdir()?;
    let memory = MemoryBudget::new(12 << 20);
    let cache = Cache::open_job(root.path(), memory.clone())?;
    let options = RecoveryOptions {
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let kind = RecoveryCaseKind::Flow;
    let (mut initial, scope) = case_and_scope(b"4142", 10)?;
    let result = recover(
        &mut initial,
        kind,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    // The stored graph contains a large non-artifact. A completed stage must
    // still be readable when its total contents exceed the reader budget
    initial.add_bytes_node(
        "unrelated",
        &vec![7; 14 << 20],
        Vec::new(),
        serde_json::json!({}),
    )?;
    let key = recovery_key(kind, &scope, &options)?;
    let expected =
        super::super::store_result(cache.lease(&key)?, &initial, &result, &options, None)?
            .ok_or("workspace graph not committed")?
            .metadata()?;
    drop(initial);
    let (mut native, _) = case_and_scope(b"4142", 10)?;
    let hit = recover(
        &mut native,
        kind,
        &scope,
        &RecoveryContext {
            memory: Some(&memory),
            cache: Some(&cache),
            job: None,
            options: &options,
        },
    )?;
    assert_eq!(hit.graph.ok_or("missing graph")?.metadata()?, expected);
    assert!(native.nodes().is_empty(), "native Case still retained");
    Ok(())
}

#[test]
fn sealed_workspace_releases_cold_case_before_publication() -> Result<(), Box<dyn Error>> {
    use l2_workbench::job::{MemoryBudget, cache::Cache};
    let root = tempfile::tempdir()?;
    let cache = Cache::open_job(root.path(), MemoryBudget::new(128 << 20))?;
    let options = RecoveryOptions {
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let (mut native, scope) = case_and_scope(b"4142", 11)?;
    let result = recover_flow(&mut native, &scope, &options, Some(&cache), None)?;
    assert!(result.graph.ok_or("missing graph")?.metadata()?.nodes > 0);
    assert!(
        native.nodes().is_empty(),
        "published graph still held in memory"
    );
    Ok(())
}

#[test]
#[cfg(target_pointer_width = "64")]
fn shared_cache_pages_oversized_recovery_and_replays_all_links() -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::{Edge, EvidenceStatus, MAX_PAGED_EDGES};

    let temp = tempfile::tempdir()?;
    let options = RecoveryOptions {
        cache_max_bytes: 256 << 20,
        strict_cache: true,
        ..RecoveryOptions::default()
    };
    let cache = open_cache_with_limit(temp.path(), options.cache_max_bytes)?;
    let job = Job::new("paged relationships");
    let context = RecoveryContext {
        cache: Some(&cache),
        memory: None,
        job: Some(&job),
        options: &options,
    };
    let (mut case, scope) = case_and_scope(b"4142", 93)?;
    case.enable_paged_relationships();
    let to = case.add_node("witness", None, vec![], serde_json::json!({}))?;
    let link = Edge {
        from: 1,
        to,
        relation: "witness".into(),
        status: EvidenceStatus::Observed,
        reason: "repeat".into(),
    };
    for _ in 0..=MAX_EDGES {
        case.add_edge(link.clone())?;
    }
    let cold = recover(&mut case, RecoveryCaseKind::Flow, &scope, &context)?;
    let graph = cold.graph.ok_or("oversized Case missing pinned graph")?;
    let receipt = graph.metadata()?;
    assert!(receipt.edges > u64::try_from(MAX_EDGES)?);
    let (mut fresh, _) = case_and_scope(b"4142", 93)?;
    let warm = recover(&mut fresh, RecoveryCaseKind::Flow, &scope, &context)?;
    assert_eq!(warm.graph.ok_or("cache miss")?.metadata()?, receipt);
    assert_eq!(job.snapshot()?.counters.get(&Counter::CacheHits), Some(&1));

    // An unprivileged fresh export should receive the same admission policy
    let (mut small, other) = case_and_scope(b"41", 94)?;
    recover(&mut small, RecoveryCaseKind::Flow, &other, &context)?;
    assert_eq!(small.relationship_limit(), MAX_PAGED_EDGES);
    Ok(())
}
