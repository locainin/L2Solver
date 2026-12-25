use std::{error::Error, fs};

use l2_workbench::job::cache::{
    Cache, CacheError, CacheReadPolicy, SourceFingerprint, SourceIdentity, StageKey, StageStatus,
};
use serde_json::{Value, json};

use super::{
    cache_at, missing, open_db, set_access_order, source_identity, stage_key, write_entry,
};

#[test]
fn source_fingerprints_hints_and_stage_key_invalidation() -> crate::support::TestResult {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("source.bin");
    fs::write(&source, b"first-content")?;
    let before = SourceFingerprint::fast(&source)?;
    let strong_before = SourceIdentity::sha256_file(&source)?;

    // Equal lengths keep the size field constant, so sampled bytes must distinguish versions
    fs::write(&source, b"other-content")?;
    assert_ne!(before, SourceFingerprint::fast(&source)?);
    assert_ne!(strong_before, SourceIdentity::sha256_file(&source)?);

    // Sample hints match across copied files while stripping inode/mtime metadata
    let copy = temporary.path().join("copy.bin");
    fs::copy(&source, &copy)?;
    let orig_fp = SourceFingerprint::fast(&source)?;
    let copy_fp = SourceFingerprint::fast(&copy)?;
    let hint = orig_fp.sample_hint();
    assert_ne!(orig_fp, copy_fp);
    assert_eq!(hint, copy_fp.sample_hint());
    assert_eq!(
        (hint.device_id, hint.file_id, hint.modified, hint.changed),
        (None, None, None, None)
    );

    // Stage keys vary with algorithm, policy, and dependencies, and reject malformed digests
    let src_id = source_identity()?;
    let dep = stage_key("source-ingestion")?;
    let first = StageKey::new(
        "flow-analysis",
        1,
        "algorithm-a",
        &json!({"strict": true}),
        &src_id,
        std::slice::from_ref(&dep),
    )?;
    assert_ne!(
        first,
        StageKey::new(
            "flow-analysis",
            1,
            "algorithm-b",
            &json!({"strict": true}),
            &src_id,
            std::slice::from_ref(&dep)
        )?
    );
    assert_ne!(
        first,
        StageKey::new(
            "flow-analysis",
            1,
            "algorithm-a",
            &json!({"strict": false}),
            &src_id,
            std::slice::from_ref(&dep)
        )?
    );
    assert_ne!(
        first,
        StageKey::new(
            "flow-analysis",
            1,
            "algorithm-a",
            &json!({"strict": true}),
            &src_id,
            &[stage_key("different-source-ingestion")?]
        )?
    );
    assert!(matches!(
        StageKey::new(
            "stage",
            1,
            "algorithm",
            &json!({}),
            &SourceIdentity::Sha256("not-a-digest".to_owned()),
            &[]
        ),
        Err(CacheError::InvalidInput(_))
    ));
    Ok(())
}

#[test]
fn entry_lookup_policies_round_trip_empty_and_corruption() -> crate::support::TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;

    // Partial entries are only visible under AllowPartial
    let partial_key = stage_key("candidate-search")?;
    let lease = cache.lease(&partial_key)?;
    fs::write(lease.directory().join("partial.json"), b"[]")?;
    drop(lease.commit(StageStatus::Partial, json!({"found": 0}))?);
    assert!(
        cache
            .lookup(&partial_key, CacheReadPolicy::CompleteOnly)?
            .is_none()
    );
    let partial = cache
        .lookup(&partial_key, CacheReadPolicy::AllowPartial)?
        .ok_or_else(|| missing("partial entry should remain available for resume"))?;
    assert_eq!(partial.status(), StageStatus::Partial);
    drop(partial);

    // Empty complete entries remain terminal cache hits
    let empty_key = stage_key("empty-result")?;
    drop(
        cache
            .lease(&empty_key)?
            .commit(StageStatus::Complete, json!({"matches": 0}))?,
    );
    let cached = cache
        .lookup(&empty_key, CacheReadPolicy::CompleteOnly)?
        .ok_or_else(|| missing("complete empty result should be a cache hit"))?;
    assert_eq!(
        (cached.status(), cached.metadata().get("matches")),
        (StageStatus::Complete, Some(&Value::from(0)))
    );
    drop(cached);

    // Completed entries round-trip metadata/files and report on-disk corruption
    let temp2 = tempfile::tempdir()?;
    let fresh = cache_at(temp2.path(), 1024)?;
    let key = stage_key("validated-result")?;
    let directory = write_entry(&fresh, &key, b"stable-result")?;
    let entry = fresh
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or_else(|| missing("complete entry should be reusable"))?;
    assert_eq!(
        (entry.status(), entry.metadata().get("items")),
        (StageStatus::Complete, Some(&Value::from(1)))
    );
    assert_eq!(fs::read(directory.join("result.bin"))?, b"stable-result");
    let stats = fresh.stats()?;
    assert_eq!(
        (stats.entries, stats.entry_bytes),
        (1, u64::try_from(b"stable-result".len())?)
    );
    drop(entry);

    fs::write(directory.join("result.bin"), b"short")?;
    assert!(matches!(
        fresh.lookup(&key, CacheReadPolicy::CompleteOnly),
        Err(CacheError::CorruptEntry(_))
    ));
    Ok(())
}

#[test]
fn quota_eviction_oversized_and_pinned_commit_rules() -> crate::support::TestResult {
    // 1. Committing a new entry evicts the oldest unpinned entry automatically
    let temp = tempfile::tempdir()?;
    let cache = cache_at(temp.path(), 3)?;
    let oldest_key = stage_key("automatic-lru-oldest")?;
    let newest_key = stage_key("automatic-lru-newest")?;
    let oldest_dir = write_entry(&cache, &oldest_key, b"old")?;
    open_db(temp.path())?.execute(
        "UPDATE entries SET accessed_ns = 1 WHERE key = ?1",
        [oldest_key.as_str()],
    )?;
    let newest_dir = write_entry(&cache, &newest_key, b"new")?;
    assert!(!oldest_dir.exists() && newest_dir.is_dir());
    let stats = cache.stats()?;
    assert_eq!(
        (stats.entries, stats.entry_bytes, stats.over_limit_bytes),
        (1, cache.max_bytes(), 0)
    );

    // 2. Oversized stage is rejected and staging directory cleaned up
    let temp2 = tempfile::tempdir()?;
    let small = cache_at(temp2.path(), 2)?;
    let lease = small.lease(&stage_key("oversized-stage")?)?;
    let staging_path = lease.directory().to_path_buf();
    fs::write(staging_path.join("result.bin"), b"three")?;
    assert!(matches!(
        lease.commit(StageStatus::Complete, json!({})),
        Err(CacheError::QuotaExceeded {
            limit_bytes: 2,
            required_bytes: 5
        })
    ));
    assert!(!staging_path.exists());
    assert_eq!(small.stats()?.entry_bytes, 0);

    // 3. Pinned entry blocks incoming commit exceeding quota
    let temp3 = tempfile::tempdir()?;
    let pinned_cache = cache_at(temp3.path(), 3)?;
    let pinned_key = stage_key("pinned-entry")?;
    let incoming_key = stage_key("quota-blocked-entry")?;
    let pinned = {
        let lease = pinned_cache.lease(&pinned_key)?;
        fs::write(lease.directory().join("result.bin"), b"old")?;
        lease.commit(StageStatus::Complete, json!({}))?
    };
    let incoming = pinned_cache.lease(&incoming_key)?;
    fs::write(incoming.directory().join("result.bin"), b"new")?;
    assert!(matches!(
        incoming.commit(StageStatus::Complete, json!({})),
        Err(CacheError::QuotaExceeded { .. })
    ));
    assert!(pinned.directory().join("result.bin").is_file());
    assert_eq!(pinned_cache.stats()?.entry_bytes, 3);
    assert!(
        pinned_cache
            .lookup(&incoming_key, CacheReadPolicy::CompleteOnly)?
            .is_none()
    );
    Ok(())
}

#[test]
fn cache_schema_rejects_incompatible_and_unrecognized_databases() -> crate::support::TestResult {
    let temp = tempfile::tempdir()?;
    drop(cache_at(temp.path(), 1024)?);
    open_db(temp.path())?.pragma_update(None, "user_version", 999_i64)?;
    assert!(matches!(
        cache_at(temp.path(), 1024),
        Err(CacheError::IncompatibleSchema(999))
    ));

    let temp2 = tempfile::tempdir()?;
    fs::create_dir_all(temp2.path().join("state"))?;
    open_db(temp2.path())?.execute("CREATE TABLE unrecognized_data (value TEXT)", [])?;
    let Err(error) = cache_at(temp2.path(), 1024) else {
        return Err("unversioned user tables must not be treated as a new cache".into());
    };
    assert!(matches!(&error, CacheError::IncompatibleDatabase));
    assert!(error.to_string().contains("unrecognized or incomplete"));
    let db = open_db(temp2.path())?;
    let table_count: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'unrecognized_data'",
        [],
        |row| row.get(0),
    )?;
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!((table_count, version), (1, 0));
    Ok(())
}

#[test]
fn leases_exclude_writers_while_shared_entry_readers_can_coexist() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let second_cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("concurrent-stage")?;

    let lease = cache.lease(&key)?;
    assert!(matches!(
        second_cache.lease(&key),
        Err(CacheError::LockBusy)
    ));
    drop(lease);

    let directory = write_entry(&cache, &key, b"complete")?;
    let first_reader = cache
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or_else(|| missing("first reader should see the complete entry"))?;
    let second_reader = second_cache
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or_else(|| missing("second reader should share the complete entry"))?;
    assert!(matches!(cache.lease(&key), Err(CacheError::LockBusy)));
    let report = second_cache.clear()?;
    assert_eq!(report.skipped_locked, 1);
    assert!(directory.is_dir());

    drop((first_reader, second_reader));
    let lease = second_cache.lease(&key)?;
    assert!(directory.is_dir());
    drop(lease);
    Ok(())
}

#[test]
fn pruning_skips_live_reader_pins_then_evicts_oldest_unpinned_entries() -> Result<(), Box<dyn Error>>
{
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 6)?;
    let oldest_key = stage_key("oldest-stage")?;
    let newest_key = stage_key("newest-stage")?;
    let oldest_directory = write_entry(&cache, &oldest_key, b"old")?;
    let newest_directory = write_entry(&cache, &newest_key, b"new")?;
    set_access_order(temporary.path(), &oldest_key, &newest_key)?;
    drop(cache.lookup(&newest_key, CacheReadPolicy::CompleteOnly)?);
    let oldest_pin = cache
        .lookup(&oldest_key, CacheReadPolicy::CompleteOnly)?
        .ok_or_else(|| missing("old entry should be pinned"))?;

    let tight_cache = cache_at(temporary.path(), 0)?;
    assert!(oldest_directory.is_dir());
    assert!(!newest_directory.exists());
    assert_eq!(tight_cache.stats()?.over_limit_bytes, 3);

    drop(oldest_pin);
    let report = tight_cache.prune()?;
    assert_eq!(report.removed_entries, 1);
    assert!(!oldest_directory.exists());
    Ok(())
}

#[test]
fn opening_cache_evicts_the_least_recently_used_unpinned_entry() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 6)?;
    let oldest_key = stage_key("least-recent-stage")?;
    let newest_key = stage_key("most-recent-stage")?;
    let oldest_directory = write_entry(&cache, &oldest_key, b"old")?;
    let newest_directory = write_entry(&cache, &newest_key, b"new")?;
    // Seed deterministic recency before lookup refreshes `oldest_key` to wall-clock time
    set_access_order(temporary.path(), &oldest_key, &newest_key)?;
    drop(cache.lookup(&oldest_key, CacheReadPolicy::CompleteOnly)?);

    let tight_cache = cache_at(temporary.path(), 3)?;
    assert!(oldest_directory.is_dir());
    assert!(!newest_directory.exists());
    assert_eq!(tight_cache.stats()?.over_limit_bytes, 0);
    Ok(())
}

#[test]
fn oversized_cache_metadata_has_a_typed_size_error() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("oversized-metadata")?;
    let lease = cache.lease(&key)?;
    let metadata_limit = 4 * 1024 * 1024;
    let oversized_metadata = Value::String("x".repeat(metadata_limit - 1));

    assert!(matches!(
        lease.commit(StageStatus::Complete, oversized_metadata),
        Err(CacheError::MetadataTooLarge {
            limit_bytes: 4_194_304,
            actual_bytes: 4_194_305,
        })
    ));
    assert_eq!(cache.stats()?.entries, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_roots_replaced_roots_and_key_locks_are_rejected() -> crate::support::TestResult {
    use std::os::unix::fs::symlink;

    let temporary = tempfile::tempdir()?;
    let actual_cache = temporary.path().join("actual-cache");
    let actual_state = temporary.path().join("actual-state");
    fs::create_dir(&actual_cache)?;
    fs::create_dir(&actual_state)?;
    let cache_link = temporary.path().join("cache-link");
    symlink(&actual_cache, &cache_link)?;
    assert!(matches!(
        Cache::open_at(cache_link, actual_state, 1024),
        Err(CacheError::UnsafePath(_))
    ));

    let cache_root = temporary.path().join("cache-root");
    let state_root = temporary.path().join("state-root");
    let cache = Cache::open_at(&cache_root, &state_root, 1024)?;
    let key = stage_key("path-replacement")?;
    fs::rename(&cache_root, temporary.path().join("moved-cache"))?;
    symlink(&actual_cache, &cache_root)?;
    assert!(matches!(cache.lease(&key), Err(CacheError::UnsafePath(_))));

    // Symlinked lock file is rejected without opening or modifying its target
    let temp2 = tempfile::tempdir()?;
    let lock_cache = cache_at(temp2.path(), 1024)?;
    let lock_key = stage_key("symlinked-lock")?;
    let outside = temp2.path().join("outside.lock");
    fs::write(&outside, b"outside-data")?;
    symlink(
        &outside,
        temp2
            .path()
            .join("state/locks")
            .join(format!("{}.lock", lock_key.as_str())),
    )?;
    assert!(matches!(
        lock_cache.lease(&lock_key),
        Err(CacheError::UnsafePath(_))
    ));
    assert_eq!(fs::read(outside)?, b"outside-data");
    Ok(())
}
