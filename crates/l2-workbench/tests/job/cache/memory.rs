use std::{cell::Cell, error::Error, fs};

use l2_workbench::job::{
    Job, MemoryBudget, MemoryClass, MemoryError,
    cache::{
        Cache, CacheError, CacheReadPolicy, CheckpointStatus, ExecutionCheckpointLimits, StageKey,
        StageStatus,
    },
};
use serde_json::json;

#[cfg(target_os = "linux")]
use super::thread_read_bytes;
use super::{cache_at, open_db, stage_key};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[cfg(target_os = "linux")]
const LARGE_METADATA_BYTES: usize = 1024 * 1024;

const fn execution_limits() -> ExecutionCheckpointLimits {
    ExecutionCheckpointLimits {
        max_encoded_bytes: 4_096,
        max_executor_bytes: 4_096,
        max_metadata_bytes: 8_192,
    }
}

fn save_fixture_status(
    cache: &Cache,
    key: &StageKey,
    status: StageStatus,
    size: usize,
) -> TestResult {
    let lease = cache.lease(key)?;
    fs::write(lease.directory().join("result"), b"result")?;
    drop(lease.commit(status, json!({"payload": "x".repeat(size)}))?);
    Ok(())
}

fn save_fixture(cache: &Cache, key: &StageKey, size: usize) -> TestResult {
    save_fixture_status(cache, key, StageStatus::Complete, size)
}

fn budgeted_cache(
    path: &std::path::Path,
    disk_bytes: u64,
    mem_bytes: u64,
) -> TestResult<(Cache, MemoryBudget)> {
    let cache = cache_at(path, disk_bytes)?;
    let budget = MemoryBudget::new(mem_bytes);
    cache.attach_memory_budget(budget.clone())?;
    Ok((cache, budget))
}

#[cfg(target_os = "linux")]
fn assert_bounded_denial_io(
    label: &str,
    op: impl FnOnce() -> Result<(), CacheError>,
) -> TestResult {
    let before = thread_read_bytes()?;
    assert!(matches!(
        op(),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    let delta = thread_read_bytes()?
        .checked_sub(before)
        .ok_or("thread I/O counter moved backwards")?;
    assert!(
        delta < u64::try_from(LARGE_METADATA_BYTES / 4)?,
        "{label} read {delta} bytes"
    );
    Ok(())
}

#[test]
fn lookup_retains_charge_clones_share_budget_and_late_attachment_is_rejected() -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-live-entry")?;
    save_fixture(&cache_at(temp.path(), 64 * 1024)?, &key, 4_096)?;

    // 1. Retained charge until entry drop + peak exceeds live
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 8 * 1024 * 1024)?;
    let entry = cache
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or("entry is missing")?;
    let while_live = budget.snapshot()?;
    assert!(
        while_live.used(MemoryClass::Cache) > 0 && while_live.peak_bytes > while_live.used_bytes
    );
    assert_eq!(
        entry.metadata()["payload"].as_str().map(str::len),
        Some(4_096)
    );
    drop(entry);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Cache), 0);

    // 2. Clones share one budget and cannot rebind it
    let clone_temp = tempfile::tempdir()?;
    let clone_key = stage_key("memory-shared-clones")?;
    save_fixture(&cache_at(clone_temp.path(), 64 * 1024)?, &clone_key, 5_000)?;
    let primary = cache_at(clone_temp.path(), 64 * 1024)?;
    let other = primary.clone();
    let shared = MemoryBudget::new(1_000_000);
    other.attach_memory_budget(shared.clone())?;
    assert!(primary.attach_memory_budget(shared.clone()).is_err());
    let held = primary
        .lookup(&clone_key, CacheReadPolicy::CompleteOnly)?
        .ok_or("entry is missing")?;
    let live = shared.snapshot()?.used(MemoryClass::Cache);
    assert!(live > 0);
    assert!(matches!(
        other.lookup(&clone_key, CacheReadPolicy::CompleteOnly),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(shared.snapshot()?.used(MemoryClass::Cache), live);
    drop(held);
    assert_eq!(shared.snapshot()?.used(MemoryClass::Cache), 0);

    // 3. First unbudgeted lookup prevents late budget attachment
    let late = cache_at(temp.path(), 64 * 1024)?;
    let unbudgeted_entry = late
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or("entry is missing")?;
    assert!(
        late.attach_memory_budget(MemoryBudget::new(1_000_000))
            .is_err()
    );
    assert_eq!(
        unbudgeted_entry.metadata()["payload"]
            .as_str()
            .map(str::len),
        Some(4_096)
    );
    Ok(())
}

#[test]
fn pressure_denies_lookup_commit_partial_filter_and_tree_growth_cleanly() -> TestResult {
    // 1. Pressure denies lookup without removing entry
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-denied-entry")?;
    save_fixture(&cache_at(temp.path(), 64 * 1024)?, &key, 4_096)?;
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 1)?;
    assert!(matches!(
        cache.lookup(&key, CacheReadPolicy::CompleteOnly),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (budget.snapshot()?.used_bytes, cache.stats()?.entries),
        (0, 1)
    );
    drop(cache);
    let reopened = cache_at(temp.path(), 64 * 1024)?;
    assert_eq!(
        reopened
            .lookup(&key, CacheReadPolicy::CompleteOnly)?
            .ok_or("lost")?
            .metadata()["payload"]
            .as_str()
            .map(str::len),
        Some(4_096)
    );

    // 2. Partial entry is filtered before memory admission
    let p_temp = tempfile::tempdir()?;
    let p_key = stage_key("memory-partial-filter")?;
    save_fixture_status(
        &cache_at(p_temp.path(), 64 * 1024)?,
        &p_key,
        StageStatus::Partial,
        5_000,
    )?;
    let (p_cache, p_budget) = budgeted_cache(p_temp.path(), 64 * 1024, 1)?;
    assert!(
        p_cache
            .lookup(&p_key, CacheReadPolicy::CompleteOnly)?
            .is_none()
    );
    assert_eq!(p_budget.snapshot()?.rejected, 0);
    assert!(matches!(
        p_cache.lookup(&p_key, CacheReadPolicy::AllowPartial),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));

    // 3. Denied commit and manifest growth do not publish entries or leak charges
    for (mem_limit, file_count) in [(1_u64, 1_usize), (160 * 1024, 256)] {
        let c_temp = tempfile::tempdir()?;
        let c_key = stage_key("memory-denied-commit")?;
        let c_cache = cache_at(c_temp.path(), 64 * 1024)?;
        let c_budget = MemoryBudget::new(mem_limit);
        let lease = c_cache.lease(&c_key)?;
        c_cache.attach_memory_budget(c_budget.clone())?;
        for i in 0..file_count {
            fs::write(lease.directory().join(format!("item-{i:04}")), b"x")?;
        }
        assert!(matches!(
            lease.commit(StageStatus::Complete, json!({"data": "new"})),
            Err(CacheError::Memory(MemoryError::Limit { .. }))
        ));
        assert_eq!(
            (c_cache.stats()?.entries, c_budget.snapshot()?.used_bytes),
            (0, 0)
        );
    }

    // 4. Unexpected tree growth is rejected as corrupt and releases charge
    let g_temp = tempfile::tempdir()?;
    let g_key = stage_key("memory-tree-growth")?;
    let producer = cache_at(g_temp.path(), 64 * 1024)?;
    save_fixture(&producer, &g_key, 32)?;
    let entry = producer
        .lookup(&g_key, CacheReadPolicy::CompleteOnly)?
        .ok_or("entry is missing")?;
    fs::write(entry.directory().join("extra"), b"new")?;
    drop((entry, producer));
    let (g_cache, g_budget) = budgeted_cache(g_temp.path(), 64 * 1024, 2 * 1024 * 1024)?;
    assert!(matches!(
        g_cache.lookup(&g_key, CacheReadPolicy::CompleteOnly),
        Err(CacheError::CorruptEntry(_))
    ));
    assert_eq!(g_budget.snapshot()?.used_bytes, 0);
    Ok(())
}

fn commit_adopted_metadata_with_headroom(headroom: u64) -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-adopted-transient-credit")?;
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 4 * 1024 * 1024)?;
    let lease = cache.lease(&key)?;
    fs::write(lease.directory().join("result"), b"result")?;
    let worker = budget.try_working_set(4 * 1024 * 1024 - headroom)?;
    let reservation = worker.budget().try_reserve(MemoryClass::Cache, 1024)?;
    let entry = lease.commit_with_reserved_metadata(
        StageStatus::Complete,
        json!({"payload": "x".repeat(4096)}),
        reservation,
    )?;
    drop(worker);
    assert!(budget.snapshot()?.used(MemoryClass::Cache) > 0);
    drop(entry);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn committed_and_adopted_metadata_charges_stay_live_and_validate_ledger() -> TestResult {
    // 1. Committed entry holds and releases its metadata charge
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-committed-entry")?;
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 4 * 1024 * 1024)?;
    let lease = cache.lease(&key)?;
    fs::write(lease.directory().join("result"), b"result")?;
    let entry = lease.commit(StageStatus::Complete, json!({"payload": "x".repeat(1_024)}))?;
    assert!(budget.snapshot()?.used(MemoryClass::Cache) > 0);
    drop(entry);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Cache), 0);

    // 2. Adopted metadata charge stays live after worker drop
    let worker = budget.try_working_set(64 * 1024)?;
    let res = worker.budget().try_reserve(MemoryClass::Cache, 8 * 1024)?;
    let lease = cache.lease(&stage_key("memory-adopted-metadata")?)?;
    fs::write(lease.directory().join("result"), b"result")?;
    let adopted = lease.commit_with_reserved_metadata(
        StageStatus::Complete,
        json!({"payload": "x".repeat(1024)}),
        res,
    )?;
    drop(worker);
    assert!(budget.snapshot()?.used(MemoryClass::Cache) >= 8 * 1024);
    assert_eq!(
        adopted.metadata()["payload"].as_str().map(str::len),
        Some(1024)
    );
    drop(adopted);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // 3. Adopted metadata uses remaining worker credit for transient buffer & manifest/quota checks
    commit_adopted_metadata_with_headroom(70 * 1024)?;
    commit_adopted_metadata_with_headroom(16 * 1024)?;

    // 4. Rejects other ledgers and non-cache charges
    let other = MemoryBudget::new(4 * 1024 * 1024);
    let invalid_key = stage_key("memory-invalid-adoption")?;
    for bad_res in [
        other.try_reserve(MemoryClass::Cache, 1024)?,
        budget.try_reserve(MemoryClass::Executor, 1024)?,
    ] {
        let l = cache.lease(&invalid_key)?;
        fs::write(l.directory().join("result"), b"result")?;
        assert!(matches!(
            l.commit_with_reserved_metadata(
                StageStatus::Complete,
                json!({"payload": "v"}),
                bad_res
            ),
            Err(CacheError::InvalidInput(_))
        ));
    }
    assert_eq!(
        (budget.snapshot()?.used_bytes, other.snapshot()?.used_bytes),
        (0, 0)
    );
    assert!(
        cache
            .lookup(&invalid_key, CacheReadPolicy::CompleteOnly)?
            .is_none()
    );
    Ok(())
}

#[test]
fn unattached_cache_adopts_charge_and_denied_growth_preserves_previous_entry() -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-adopted-unattached")?;
    let cache = cache_at(temp.path(), 64 * 1024)?;
    let budget = MemoryBudget::new(4 * 1024 * 1024);
    let lease = cache.lease(&key)?;
    fs::write(lease.directory().join("result"), b"result")?;
    let entry = lease.commit_with_reserved_metadata(
        StageStatus::Complete,
        json!({"payload": "value"}),
        budget.try_reserve(MemoryClass::Cache, 1024)?,
    )?;
    assert!(budget.snapshot()?.used(MemoryClass::Cache) >= 1024);
    drop(entry);
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    // Rejected metadata growth preserves prior entry
    let d_key = stage_key("memory-adoption-denied")?;
    save_fixture(&cache, &d_key, 10)?;
    let tight = MemoryBudget::new(64 * 1024);
    let d_lease = cache.lease(&d_key)?;
    fs::write(d_lease.directory().join("result"), b"replacement")?;
    assert!(matches!(
        d_lease.commit_with_reserved_metadata(
            StageStatus::Complete,
            json!({"payload": "x".repeat(4096)}),
            tight.try_reserve(MemoryClass::Cache, 1024)?,
        ),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(tight.snapshot()?.used_bytes, 0);
    let prior = cache
        .lookup(&d_key, CacheReadPolicy::CompleteOnly)?
        .ok_or("previous entry lost")?;
    assert_eq!(
        prior.metadata().get("payload").and_then(|v| v.as_str()),
        Some("xxxxxxxxxx")
    );
    Ok(())
}

#[test]
fn checkpoint_read_and_write_admission_fails_before_decoding_or_mutating() -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-checkpoint-read")?;
    let snap = Job::new("snapshot").snapshot()?;
    cache_at(temp.path(), 64 * 1024)?.write_checkpoint(&key, &snap, CheckpointStatus::Active)?;
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 1)?;
    assert!(matches!(
        cache.read_checkpoint(&key),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(budget.snapshot()?.used_bytes, 0);

    let w_temp = tempfile::tempdir()?;
    let (w_cache, w_budget) = budgeted_cache(w_temp.path(), 64 * 1024, 1)?;
    assert!(matches!(
        w_cache.write_checkpoint(
            &stage_key("memory-checkpoint-write")?,
            &snap,
            CheckpointStatus::Active
        ),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(
        (
            w_budget.snapshot()?.used_bytes,
            w_cache.stats()?.checkpoints
        ),
        (0, 0)
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_large_checkpoint_denial_is_bounded(hold_idle: bool) -> TestResult {
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-large-write-small-wal")?;
    let producer = cache_at(temp.path(), 64 * 1024)?;
    let (consumer, _) = budgeted_cache(temp.path(), 64 * 1024, 1)?;

    let db = open_db(temp.path())?;
    let _: i64 = db.query_row("SELECT count(*) FROM checkpoints", [], |r| r.get(0))?;
    drop(db);
    assert!(!temp.path().join("state/cache.sqlite3-wal").exists());
    let idle = if hold_idle {
        let conn = open_db(temp.path())?;
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )?;
        let _: i64 = conn.query_row("SELECT count(*) FROM checkpoints", [], |r| r.get(0))?;
        Some(conn)
    } else {
        None
    };
    let snap = Job::new("x".repeat(LARGE_METADATA_BYTES)).snapshot()?;
    producer.write_checkpoint(&key, &snap, CheckpointStatus::Active)?;
    drop(idle);
    assert_bounded_denial_io("denied checkpoint read after large write", || {
        consumer.read_checkpoint(&key).map(|_| ())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn denied_reads_do_not_scan_large_metadata_snapshots_envelopes_or_wal() -> TestResult {
    // 1. Large metadata column
    let t1 = tempfile::tempdir()?;
    let k1 = stage_key("memory-denied-io")?;
    save_fixture(&cache_at(t1.path(), 64 * 1024)?, &k1, LARGE_METADATA_BYTES)?;
    let (c1, _) = budgeted_cache(t1.path(), 64 * 1024, 1)?;
    assert_bounded_denial_io("denied lookup", || {
        c1.lookup(&k1, CacheReadPolicy::CompleteOnly).map(|_| ())
    })?;

    // 2. Large checkpoint snapshot column
    let t2 = tempfile::tempdir()?;
    let k2 = stage_key("memory-denied-checkpoint-io")?;
    let snap = Job::new("x".repeat(LARGE_METADATA_BYTES)).snapshot()?;
    cache_at(t2.path(), 64 * 1024)?.write_checkpoint(&k2, &snap, CheckpointStatus::Active)?;
    let (c2, _) = budgeted_cache(t2.path(), 64 * 1024, 1)?;
    assert_bounded_denial_io("denied checkpoint", || c2.read_checkpoint(&k2).map(|_| ()))?;

    // 3. Large checkpoint WAL without and with idle connection
    assert_large_checkpoint_denial_is_bounded(false)?;
    assert_large_checkpoint_denial_is_bounded(true)?;

    // 4. Large active envelope column
    let t4 = tempfile::tempdir()?;
    let k4 = stage_key("memory-active-envelope-io")?;
    let caps = ExecutionCheckpointLimits {
        max_metadata_bytes: 2 * 1024 * 1024,
        ..execution_limits()
    };
    let producer = cache_at(t4.path(), 4 * 1024 * 1024)?;
    producer
        .lease(&k4)?
        .save_active(&Job::new("large envelope").snapshot()?, caps, |_| {
            Ok(json!({"payload": "x".repeat(LARGE_METADATA_BYTES)}))
        })?;
    drop(producer);
    let c4 = cache_at(t4.path(), 4 * 1024 * 1024)?;
    let lease = c4.lease(&k4)?;
    c4.attach_memory_budget(MemoryBudget::new(1))?;
    assert_bounded_denial_io("denied active load", || lease.load_active(caps).map(|_| ()))
}

#[test]
fn active_generation_writer_reader_and_pressure_accounting() -> TestResult {
    // 1. Writer buffers charged during write and released after publication
    let temp = tempfile::tempdir()?;
    let key = stage_key("memory-active-writer")?;
    let (cache, budget) = budgeted_cache(temp.path(), 64 * 1024, 8 * 1024 * 1024)?;
    let mut lease = cache.lease(&key)?;
    let snap = Job::new("writer").snapshot()?;
    lease.save_active(&snap, execution_limits(), |writer| {
        assert!(budget.snapshot()?.used(MemoryClass::Cache) >= 3 * 8 * 1024);
        writer.streams().2.write_all(b"cursor")?;
        Ok(json!({"payload": "x".repeat(1_024), "generation": 1}))
    })?;
    assert_eq!(budget.snapshot()?.used(MemoryClass::Cache), 0);

    // 2. Reader keeps envelope charge until drop
    let active = lease
        .load_active(execution_limits())?
        .ok_or("active generation is missing")?;
    let cur = budget.snapshot()?;
    assert!(cur.used(MemoryClass::Cache) > 0 && cur.peak_bytes > cur.used_bytes);
    assert_eq!(
        active.metadata()["payload"].as_str().map(str::len),
        Some(1_024)
    );
    assert_eq!(active.executor_bytes(), 6);
    drop(active);
    drop(lease);
    drop(cache);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Cache), 0);

    // 3. Active save pressure keeps prior generation
    let p_cache = cache_at(temp.path(), 64 * 1024)?;
    let mut p_lease = p_cache.lease(&key)?;
    let p_budget = MemoryBudget::new(100 * 1024);
    p_cache.attach_memory_budget(p_budget.clone())?;
    assert!(matches!(
        p_lease.save_active(&snap, execution_limits(), |_| Ok(json!({"generation": 2}))),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(p_budget.snapshot()?.used_bytes, 0);
    drop(p_lease);
    drop(p_cache);
    let reopened_cache = cache_at(temp.path(), 64 * 1024)?;
    let reopened_lease = reopened_cache.lease(&key)?;
    let retained = reopened_lease
        .load_active(execution_limits())?
        .ok_or("prior generation was lost")?;
    assert_eq!(retained.metadata()["generation"], json!(1));
    drop(retained);
    drop(reopened_lease);
    drop(reopened_cache);

    // 4. Denied writer admission does not invoke callback or create execution row
    let d_temp = tempfile::tempdir()?;
    let d_key = stage_key("memory-denied-active-writer")?;
    let d_cache = cache_at(d_temp.path(), 64 * 1024)?;
    let mut d_lease = d_cache.lease(&d_key)?;
    d_cache.attach_memory_budget(MemoryBudget::new(1))?;
    let called = Cell::new(false);
    assert!(matches!(
        d_lease.save_active(&snap, execution_limits(), |_| {
            called.set(true);
            Ok(json!({}))
        }),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert!(!called.get());
    let count: i64 =
        open_db(d_temp.path())?.query_row("SELECT count(*) FROM executions", [], |r| r.get(0))?;
    assert_eq!(count, 0);
    Ok(())
}
