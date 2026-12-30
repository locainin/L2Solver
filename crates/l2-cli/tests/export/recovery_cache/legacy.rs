use super::super::CachedRecovery;
use super::support::{
    case_and_scope, open_cache, recover_flow, store_case_with_inaccurate_snapshot_usage,
};
use super::{RecoveryCaseKind, recovery_key};
use crate::arguments::RecoveryOptions;
use l2_workbench::evidence::Case;
use l2_workbench::job::{
    CacheFallbackKind, CacheStage, Counter, Job,
    cache::{Cache, CacheReadPolicy, Lease, StageStatus},
};
use serde_json::{Value, json};
use std::{error::Error, fs};

// Write the historical single-file layout. Each test commits its own
// metadata so absent fields and explicit nulls remain distinct inputs
fn legacy_json_fixture(
    cache: &Cache,
    options: &RecoveryOptions,
    flow_id: u64,
) -> Result<(Case, CachedRecovery, Lease), Box<dyn Error>> {
    let (mut case, scope) = case_and_scope(b"4142", flow_id)?;
    let result = recover_flow(&mut case, &scope, options, None, None)?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, options)?;
    let lease = cache.lease(&key)?;
    fs::write(lease.directory().join("case.json"), case.to_json()?)?;
    Ok((case, result, lease))
}

fn legacy_metadata(result: &CachedRecovery) -> Value {
    json!({
        "coverage": &result.coverage,
        "omissions": &result.omissions,
        "task_dispositions": &result.task_dispositions,
    })
}

#[test]
fn legacy_json_cache_entries_remain_readable_without_snapshot_metadata()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (expected_case, expected_result, lease) = legacy_json_fixture(&cache, &options, 13)?;
    let metadata = legacy_metadata(&expected_result);
    drop(lease.commit(StageStatus::Complete, metadata)?);

    let (mut restored_case, restored_scope) = case_and_scope(b"4142", 13)?;
    let job = Job::new("legacy recovery cache replay");
    let restored_result = recover_flow(
        &mut restored_case,
        &restored_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert_eq!(restored_case.sources(), expected_case.sources());
    assert_eq!(restored_case.nodes(), expected_case.nodes());
    assert_eq!(restored_result.omissions, expected_result.omissions);
    assert_eq!(
        serde_json::to_value(restored_result.coverage)?,
        serde_json::to_value(expected_result.coverage)?
    );
    assert_eq!(job.snapshot()?.counters.get(&Counter::CacheHits), Some(&1));
    Ok(())
}

#[test]
fn legacy_json_replay_obeys_the_current_physical_storage_limit() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let mut options = RecoveryOptions::default();
    let (_case, expected_result, lease) = legacy_json_fixture(&cache, &options, 14)?;
    let metadata = legacy_metadata(&expected_result);
    let status = if expected_result.coverage.is_complete() {
        StageStatus::Complete
    } else {
        StageStatus::Partial
    };
    drop(lease.commit(status, metadata)?);

    options.cache_max_bytes = 1;
    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 14)?;
    let job = Job::new("legacy cache physical limit");
    let fresh = recover_flow(
        &mut fresh_case,
        &fresh_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert!(fresh.coverage.is_complete());
    let snapshot = job.snapshot()?;
    assert_eq!(snapshot.counters.get(&Counter::CacheHits), Some(&0));
    assert_eq!(snapshot.counters.get(&Counter::CacheMisses), Some(&1));
    assert!(snapshot.cache_fallbacks.records().iter().any(|fallback| {
        fallback.stage() == CacheStage::CaseRecovery
            && fallback.kind() == CacheFallbackKind::InvalidEntry
    }));
    Ok(())
}

#[test]
fn null_snapshot_metadata_is_not_treated_as_a_legacy_entry() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (_case, previous_result, lease) = legacy_json_fixture(&cache, &options, 15)?;
    let metadata = json!({
        "coverage": &previous_result.coverage,
        "omissions": &previous_result.omissions,
        "task_dispositions": &previous_result.task_dispositions,
        "case_storage_format": null,
        "case_snapshot_usage": null,
    });
    drop(lease.commit(StageStatus::Complete, metadata)?);

    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 15)?;
    let job = Job::new("null snapshot format metadata");
    let _fresh = recover_flow(
        &mut fresh_case,
        &fresh_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;
    let snapshot = job.snapshot()?;
    assert_eq!(snapshot.counters.get(&Counter::CacheHits), Some(&0));
    assert_eq!(snapshot.counters.get(&Counter::CacheMisses), Some(&1));
    assert!(snapshot.cache_fallbacks.records().iter().any(|fallback| {
        fallback.stage() == CacheStage::CaseRecovery
            && fallback.kind() == CacheFallbackKind::InvalidEntry
    }));
    Ok(())
}

#[test]
fn cached_case_with_inaccurate_snapshot_usage_is_rejected_and_recomputed()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut first_case, scope) = case_and_scope(b"4142", 19)?;
    let first = recover_flow(&mut first_case, &scope, &options, Some(&cache), None)?;

    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    store_case_with_inaccurate_snapshot_usage(&cache, &key, &first_case, &first, &options)?;

    let mut strict = options.clone();
    strict.strict_cache = true;
    let (mut strict_case, strict_scope) = case_and_scope(b"4142", 19)?;
    let strict_job = Job::new("strict corrupt cache check");
    assert!(
        recover_flow(
            &mut strict_case,
            &strict_scope,
            &strict,
            Some(&cache),
            Some(&strict_job)
        )
        .is_err()
    );
    assert_eq!(strict_job.snapshot()?.cache_fallbacks.records().len(), 0);

    let job = Job::new("repair corrupt cache entry");
    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 19)?;
    let recomputed = recover_flow(
        &mut fresh_case,
        &fresh_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert_eq!(recomputed.coverage.flow_cases, 1);
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CacheMisses),
        Some(&1)
    );
    let snapshot = job.snapshot()?;
    let fallback = snapshot
        .cache_fallbacks
        .records()
        .iter()
        .find(|record| {
            record.stage() == CacheStage::CaseRecovery
                && record.kind() == CacheFallbackKind::InvalidEntry
        })
        .ok_or("normal mode did not record the rejected cached Case")?;
    assert_eq!(fallback.count(), 1);
    assert_eq!(
        fallback.sample_detail(),
        Some("cached Case could not be restored")
    );
    assert_eq!(cache.stats()?.entries, 1);
    assert!(cache.lookup(&key, CacheReadPolicy::AllowPartial)?.is_some());
    Ok(())
}

#[test]
fn unknown_snapshot_format_is_rejected_instead_of_counted_as_a_hit() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut source_case, scope) = case_and_scope(b"4142", 21)?;
    let result = recover_flow(&mut source_case, &scope, &options, None, None)?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let metadata = json!({
        "coverage": result.coverage,
        "omissions": result.omissions,
        "task_dispositions": result.task_dispositions,
        "case_storage_format": 77,
        "case_snapshot_usage": {
            "graph_bytes": 0,
            "graph_decoded_bytes": 0,
            "blob_pack_bytes": 0,
        },
    });
    drop(cache.lease(&key)?.commit(StageStatus::Complete, metadata)?);

    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 21)?;
    let job = Job::new("unsupported recovery snapshot format");
    let fresh = recover_flow(
        &mut fresh_case,
        &fresh_scope,
        &options,
        Some(&cache),
        Some(&job),
    )?;

    assert!(fresh.coverage.is_complete());
    assert_eq!(job.snapshot()?.counters.get(&Counter::CacheHits), Some(&0));
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CacheMisses),
        Some(&1)
    );
    assert!(
        job.snapshot()?
            .cache_fallbacks
            .records()
            .iter()
            .any(|fallback| {
                fallback.stage() == CacheStage::CaseRecovery
                    && fallback.kind() == CacheFallbackKind::InvalidEntry
            })
    );
    Ok(())
}
