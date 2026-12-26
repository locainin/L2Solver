use super::super::{RecoveryCaseKind, RecoveryContext, recover, recovery_key};
use super::support::{case_and_scope, open_cache, store_case_with_inaccurate_snapshot_usage};
use crate::arguments::RecoveryOptions;
use l2_workbench::job::{
    CacheFallbackKind, CacheStage, Counter, Job,
    cache::{CacheReadPolicy, StageStatus},
};
use serde_json::json;
use std::{error::Error, fs};

#[test]
fn legacy_json_cache_entries_remain_readable_without_snapshot_metadata()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut expected_case, scope) = case_and_scope(b"4142", 13)?;
    let expected_result = recover(
        &mut expected_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let lease = cache.lease(&key)?;
    fs::write(
        lease.directory().join("case.json"),
        expected_case.to_json()?,
    )?;
    let metadata = json!({
        "coverage": &expected_result.coverage,
        "omissions": &expected_result.omissions,
    });
    drop(lease.commit(StageStatus::Complete, metadata)?);

    let (mut restored_case, restored_scope) = case_and_scope(b"4142", 13)?;
    let job = Job::new("legacy recovery cache replay");
    let restored_result = recover(
        &mut restored_case,
        RecoveryCaseKind::Flow,
        &restored_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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
    let (mut expected_case, scope) = case_and_scope(b"4142", 14)?;
    let expected_result = recover(
        &mut expected_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let lease = cache.lease(&key)?;
    fs::write(
        lease.directory().join("case.json"),
        expected_case.to_json()?,
    )?;
    let metadata = json!({
        "coverage": &expected_result.coverage,
        "omissions": &expected_result.omissions,
    });
    let status = if expected_result.coverage.is_complete() {
        StageStatus::Complete
    } else {
        StageStatus::Partial
    };
    drop(lease.commit(status, metadata)?);

    options.cache_max_bytes = 1;
    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 14)?;
    let job = Job::new("legacy cache physical limit");
    let fresh = recover(
        &mut fresh_case,
        RecoveryCaseKind::Flow,
        &fresh_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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
    let (mut previous_case, scope) = case_and_scope(b"4142", 15)?;
    let previous_result = recover(
        &mut previous_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let lease = cache.lease(&key)?;
    fs::write(
        lease.directory().join("case.json"),
        previous_case.to_json()?,
    )?;
    let metadata = json!({
        "coverage": &previous_result.coverage,
        "omissions": &previous_result.omissions,
        "case_storage_format": null,
        "case_snapshot_usage": null,
    });
    drop(lease.commit(StageStatus::Complete, metadata)?);

    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 15)?;
    let job = Job::new("null snapshot format metadata");
    let _fresh = recover(
        &mut fresh_case,
        RecoveryCaseKind::Flow,
        &fresh_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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

    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    store_case_with_inaccurate_snapshot_usage(&cache, &key, &first_case, &first, &options)?;

    let mut strict = options.clone();
    strict.strict_cache = true;
    let (mut strict_case, strict_scope) = case_and_scope(b"4142", 19)?;
    let strict_job = Job::new("strict corrupt cache check");
    assert!(
        recover(
            &mut strict_case,
            RecoveryCaseKind::Flow,
            &strict_scope,
            &RecoveryContext {
                memory: None,
                cache: Some(&cache),
                job: Some(&strict_job),
                options: &strict,
            },
        )
        .is_err()
    );
    assert_eq!(strict_job.snapshot()?.cache_fallbacks.records().len(), 0);

    let job = Job::new("repair corrupt cache entry");
    let (mut fresh_case, fresh_scope) = case_and_scope(b"4142", 19)?;
    let recomputed = recover(
        &mut fresh_case,
        RecoveryCaseKind::Flow,
        &fresh_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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
    let result = recover(
        &mut source_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    let key = recovery_key(RecoveryCaseKind::Flow, &scope, &options)?;
    let metadata = json!({
        "coverage": result.coverage,
        "omissions": result.omissions,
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
    let fresh = recover(
        &mut fresh_case,
        RecoveryCaseKind::Flow,
        &fresh_scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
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
