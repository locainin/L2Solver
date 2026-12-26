use super::super::{RecoveryCaseKind, RecoveryContext, recover, recovery_key};
use super::support::{
    assert_cases_equal, assert_snapshot_metadata, case_and_scope, count_case_json_bytes,
    large_case_and_scope, open_cache, open_cache_with_limit, snapshot_graph_decoded_bytes,
};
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
    let first = recover(
        &mut first_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: None,
            options: &options,
        },
    )?;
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
    let second = recover(
        &mut second_case,
        RecoveryCaseKind::Flow,
        &second_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
    )?;
    let snapshot = job.snapshot()?;

    assert_eq!(second_case.to_json()?, expected_case);
    assert_eq!(
        serde_json::to_value(second.coverage)?,
        serde_json::to_value(first.coverage)?
    );
    assert_eq!(second.omissions, first.omissions);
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
    let first_result = recover(
        &mut first_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&first_job),
            options: &options,
        },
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
    let second_result = recover(
        &mut second_case,
        RecoveryCaseKind::Flow,
        &second_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
    )?;

    assert_cases_equal(&second_case, &first_case);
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
    recover(
        &mut initial_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: None,
            options: &options,
        },
    )?;

    let mut refresh = options.clone();
    refresh.refresh = true;
    let job = Job::new("refresh cached flow recovery");
    let (mut refreshed_case, refreshed_scope) = case_and_scope(b"4142", 9)?;
    let result = recover(
        &mut refreshed_case,
        RecoveryCaseKind::Flow,
        &refreshed_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &refresh,
        },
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
    recover(
        &mut case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
    )?;

    let cold_snapshot = job.snapshot()?;
    assert_eq!(cold_snapshot.cache_fallbacks.records().len(), 0);
    assert_eq!(cold_snapshot.counters.get(&Counter::CacheMisses), Some(&1));

    let mut no_cache = options.clone();
    no_cache.no_cache = true;
    let no_cache_job = Job::new("cache disabled recovery");
    let (mut uncached_case, uncached_scope) = case_and_scope(b"4142", 41)?;
    recover(
        &mut uncached_case,
        RecoveryCaseKind::Flow,
        &uncached_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&no_cache_job),
            options: &no_cache,
        },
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

    let first = recover(
        &mut first_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: None,
            options: &options,
        },
    )?;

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
    let second = recover(
        &mut second_case,
        RecoveryCaseKind::Flow,
        &second_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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
