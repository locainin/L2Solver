use std::fs;

use super::{cache_at, stage_key, write_entry};
use crate::support::TestResult;
use l2_workbench::job::cache::{Cache, CacheEntry, StageKey, StageStatus};
use serde_json::json;

const BODY: &[u8] = b"same-size";

fn commit_entry(cache: &Cache, key: &StageKey) -> TestResult<CacheEntry> {
    let lease = cache.lease(key)?;
    fs::write(lease.directory().join("result.bin"), BODY)?;
    Ok(lease.commit(StageStatus::Complete, json!({"complete": true}))?)
}

#[test]
fn exact_quota_fit_keeps_all_entries() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let initial_cache = cache_at(temporary.path(), u64::MAX)?;
    let first_directory = write_entry(&initial_cache, &stage_key("first-stage")?, BODY)?;
    let entry_bytes = initial_cache.stats()?.entry_bytes;
    assert_eq!(entry_bytes, u64::try_from(BODY.len())?);
    drop(initial_cache);

    // The two identical entries exactly fill the configured quota
    let exact_limit = entry_bytes.checked_mul(2).ok_or("cache quota overflow")?;
    let cache = cache_at(temporary.path(), exact_limit)?;
    let second_directory = write_entry(&cache, &stage_key("second-stage")?, BODY)?;

    assert!(first_directory.is_dir());
    assert!(second_directory.is_dir());
    let stats = cache.stats()?;
    assert_eq!(stats.entries, 2);
    assert_eq!(stats.entry_bytes, exact_limit);
    Ok(())
}

#[test]
fn eviction_accepts_an_underfilled_final_quota() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let initial_cache = cache_at(temporary.path(), u64::MAX)?;
    let first_directory = write_entry(&initial_cache, &stage_key("old-stage")?, BODY)?;
    drop(initial_cache);

    let cache = cache_at(temporary.path(), 10)?;
    let second_directory = write_entry(&cache, &stage_key("new-stage")?, BODY)?;

    assert!(!first_directory.exists());
    assert!(second_directory.is_dir());
    let stats = cache.stats()?;
    assert_eq!(stats.entries, 1);
    assert_eq!(stats.entry_bytes, u64::try_from(BODY.len())?);
    assert_eq!(stats.over_limit_bytes, 0);
    Ok(())
}

#[test]
fn eviction_plans_multiple_entries_after_reader_pins_are_released() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let initial_cache = cache_at(temporary.path(), u64::MAX)?;
    let first = commit_entry(&initial_cache, &stage_key("first-stage")?)?;
    let second = commit_entry(&initial_cache, &stage_key("second-stage")?)?;
    let first_directory = first.directory().to_path_buf();
    let second_directory = second.directory().to_path_buf();
    let entry_bytes = initial_cache.stats()?.entry_bytes / 2;
    assert_eq!(entry_bytes, u64::try_from(BODY.len())?);
    drop(initial_cache);

    // Reader pins keep both entries present while a stricter quota is opened
    let cache = cache_at(temporary.path(), entry_bytes)?;
    let pinned_stats = cache.stats()?;
    assert_eq!(pinned_stats.entries, 2);
    assert_eq!(pinned_stats.over_limit_bytes, entry_bytes);
    drop(first);
    drop(second);

    let newest = commit_entry(&cache, &stage_key("third-stage")?)?;

    assert!(!first_directory.exists());
    assert!(!second_directory.exists());
    assert!(newest.directory().is_dir());
    let stats = cache.stats()?;
    assert_eq!(stats.entries, 1);
    assert_eq!(stats.entry_bytes, entry_bytes);
    Ok(())
}
