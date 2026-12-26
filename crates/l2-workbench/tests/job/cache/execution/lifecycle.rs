use super::{ExecFixture, active_staging_directory, assert_active_state, limits, save_cursor};
use crate::job::cache::{cache_at, write_entry};
use crate::support::TestResult;
use l2_workbench::job::{
    Counter, Job,
    cache::{CacheReadPolicy, CheckpointStatus, StageStatus},
};
use serde_json::json;
use std::fs;

#[test]
fn active_execution_lifecycle_protection_pinning_and_terminal_retirement() -> TestResult {
    // Protected from cache clear, stays pinned even if legacy checkpoint is Complete
    let fx = ExecFixture::new("execution-pins-stage", 64 * 1024)?;
    write_entry(&fx.cache, &fx.key, b"prior stage")?;
    let snapshot = Job::new("pinned").snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(&mut lease, &snapshot, b"pending", json!({"generation": 1}))?;
    drop(lease);
    fx.cache
        .write_checkpoint(&fx.key, &snapshot, CheckpointStatus::Complete)?;
    fx.cache.clear()?;
    assert!(fx.lookup_complete(&fx.key)?.is_some());
    assert!(fx.lease()?.load_active(limits())?.is_some());

    // Terminal commit retires active execution and removes its retired files
    let retired = fx.active_dir()?;
    let lease = fx.lease()?;
    fs::write(lease.directory().join("result.bin"), b"final")?;
    drop(lease.commit(StageStatus::Complete, json!({"complete": true}))?);
    assert!(!retired.exists());
    assert_eq!(fx.cache.stats()?.entry_bytes, 5);
    assert!(fx.lease()?.load_active(limits())?.is_none());

    // Active bytes survive prune & reopen even when over limit
    let usage = ExecFixture::new("active-usage", 64 * 1024)?;
    let mut u_lease = usage.lease()?;
    u_lease.save_active(&Job::new("usage").snapshot()?, limits(), |writer| {
        writer.streams().0.write_all(b"graph")?;
        Ok(json!({}))
    })?;
    assert!(usage.cache.stats()?.entry_bytes >= 5);
    drop(u_lease);
    let reopened = cache_at(usage.root(), 0)?;
    assert!(reopened.stats()?.over_limit_bytes > 0);
    reopened.prune()?;
    assert!(reopened.lease(&usage.key)?.load_active(limits())?.is_some());
    Ok(())
}

#[test]
fn database_failures_keep_committed_generation_on_save_and_terminal_rollback() -> TestResult {
    let fx = ExecFixture::new("database-rollback", 64 * 1024)?;
    let job = Job::new("rollback");
    let first = job.snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(&mut lease, &first, b"first", json!({"generation": 1}))?;
    job.increment(Counter::CandidatesExamined, 1)?;
    let later = job.snapshot()?;
    let db = fx.db()?;
    db.execute_batch("CREATE TRIGGER reject_execution_update BEFORE UPDATE ON executions BEGIN SELECT RAISE(ABORT, 'injected failure'); END;")?;
    assert!(save_cursor(&mut lease, &later, b"second", json!({"generation": 2})).is_err());
    assert_active_state(
        &lease,
        Some(&first),
        Some(&json!({"generation": 1})),
        Some(b"first"),
    )?;
    assert_eq!(
        fx.cache
            .read_checkpoint(&fx.key)?
            .ok_or("checkpoint disappeared")?
            .snapshot,
        first
    );
    db.execute_batch("DROP TRIGGER reject_execution_update;")?;
    save_cursor(&mut lease, &later, b"second", json!({"generation": 2}))?;
    assert_active_state(&lease, Some(&later), None, None)?;

    // Failed terminal retirement keeps active generation
    db.execute_batch("CREATE TRIGGER reject_retirement BEFORE DELETE ON executions BEGIN SELECT RAISE(ABORT, 'injected failure'); END;")?;
    fs::write(lease.directory().join("result"), b"final")?;
    assert!(lease.commit(StageStatus::Complete, json!({})).is_err());
    drop(db);
    assert_active_state(&fx.lease()?, Some(&later), None, Some(b"second"))
}

#[test]
fn component_tampering_and_replacement_are_rejected() -> TestResult {
    // 1. Same-length corruption
    let corrupt = ExecFixture::new("component-corruption", 64 * 1024)?;
    let mut c_lease = corrupt.lease()?;
    save_cursor(
        &mut c_lease,
        &Job::new("corruption").snapshot()?,
        b"original",
        json!({}),
    )?;
    fs::write(corrupt.active_dir()?.join("executor"), b"modified")?;
    assert!(c_lease.load_active(limits()).is_err());

    // 2. Replacing a written component in staging even with identical bytes
    let rep = ExecFixture::new("component-replacement", 64 * 1024)?;
    let snap = Job::new("replacement").snapshot()?;
    let mut r_lease = rep.lease()?;
    save_cursor(&mut r_lease, &snap, b"", json!({"generation": 1}))?;
    let staging_key = r_lease
        .directory()
        .parent()
        .ok_or("staging parent is missing")?
        .to_path_buf();
    let res = r_lease.save_active(&snap, limits(), |writer| {
        writer.streams().0.write_all(b"same")?;
        let graph = active_staging_directory(&staging_key)?.join("graph");
        fs::remove_file(&graph)?;
        fs::write(graph, b"same")?;
        Ok(json!({"generation": 2}))
    });
    assert!(res.is_err());
    assert_active_state(&r_lease, None, Some(&json!({"generation": 1})), None)?;

    // 3. Hard-linked and symlinked components rejected without touching targets
    #[cfg(unix)]
    {
        for use_symlink in [false, true] {
            let fx = ExecFixture::new("unix-component-link", 64 * 1024)?;
            let mut lease = fx.lease()?;
            save_cursor(
                &mut lease,
                &Job::new("link").snapshot()?,
                b"original",
                json!({}),
            )?;
            let component = fx.active_dir()?.join("executor");
            let target = fx.root().join("outside");
            if use_symlink {
                fs::write(&target, b"original")?;
                fs::remove_file(&component)?;
                std::os::unix::fs::symlink(&target, &component)?;
            } else {
                fs::hard_link(&component, &target)?;
            }
            assert!(lease.load_active(limits()).is_err());
            if use_symlink {
                assert_eq!(fs::read(target)?, b"original");
            }
        }
    }
    Ok(())
}

#[test]
fn cache_migrations_from_v1_and_v2_preserve_state_and_reject_corrupt_v1() -> TestResult {
    // 1. Version 1 migrates to 3 preserving stage and checkpoint
    let v1 = ExecFixture::new("migration", 64 * 1024)?;
    let snap = Job::new("migrated").snapshot()?;
    write_entry(&v1.cache, &v1.key, b"existing result")?;
    v1.cache
        .write_checkpoint(&v1.key, &snap, CheckpointStatus::Active)?;
    v1.db()?.execute_batch(
        "DROP TABLE retired_generations; DROP TABLE execution_reservations; DROP TABLE executions; PRAGMA user_version = 1;",
    )?;
    let migrated = cache_at(v1.root(), 64 * 1024)?;
    assert_eq!(
        migrated
            .read_checkpoint(&v1.key)?
            .ok_or("checkpoint lost")?
            .snapshot,
        snap
    );
    assert!(
        migrated
            .lookup(&v1.key, CacheReadPolicy::CompleteOnly)?
            .is_some()
    );
    let ver: u32 = v1
        .db()?
        .pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 3);

    // 2. Failed v1 migration leaves schema and version unchanged
    let bad = ExecFixture::new("bad-v1", 64 * 1024)?;
    bad.db()?.execute_batch(
        "DROP TABLE retired_generations; DROP TABLE execution_reservations; DROP TABLE executions; CREATE TABLE executions (key TEXT); PRAGMA user_version = 1;",
    )?;
    assert!(cache_at(bad.root(), 64 * 1024).is_err());
    let bad_ver: u32 = bad
        .db()?
        .pragma_query_value(None, "user_version", |r| r.get(0))?;
    let res_cnt: i64 = bad.db()?.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'execution_reservations'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!((bad_ver, res_cnt), (1, 0));

    // 3. Version 2 migrates without losing active generation
    let v2 = ExecFixture::new("version-two-active-migration", 64 * 1024)?;
    let v2_snap = Job::new("migrated active").snapshot()?;
    let mut lease = v2.lease()?;
    save_cursor(&mut lease, &v2_snap, b"cursor", json!({"version": 2}))?;
    drop(lease);
    v2.db()?
        .execute_batch("DROP TABLE retired_generations; PRAGMA user_version = 2;")?;
    let mig2 = cache_at(v2.root(), 64 * 1024)?;
    assert_active_state(
        &mig2.lease(&v2.key)?,
        Some(&v2_snap),
        Some(&json!({"version": 2})),
        Some(b"cursor"),
    )
}

#[test]
fn stale_reservation_and_orphan_are_reclaimed_without_deleting_committed_data() -> TestResult {
    let fx = ExecFixture::new("stale-reservation", 64 * 1024)?;
    let mut lease = fx.lease()?;
    save_cursor(
        &mut lease,
        &Job::new("committed").snapshot()?,
        b"current",
        json!({}),
    )?;
    drop(lease);
    let staged = fx
        .root()
        .join("cache/staging")
        .join(fx.key.as_str())
        .join("active-crashed");
    let orphan = fx
        .root()
        .join("cache/entries")
        .join(fx.key.as_str())
        .join("active-crashed");
    for (dir, body) in [
        (&staged, b"partial".as_slice()),
        (&orphan, b"orphan".as_slice()),
    ] {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("part"), body)?;
    }
    fx.db()?.execute(
        "INSERT INTO execution_reservations(token, key, bytes) VALUES (?1, ?2, 4096)",
        rusqlite::params![
            format!("{}/active-crashed", fx.key.as_str()),
            fx.key.as_str()
        ],
    )?;
    let before = fx.cache.stats()?.entry_bytes;
    fx.cache.prune()?;
    assert!(!staged.exists() && !orphan.exists());
    assert_eq!(fx.cache.stats()?.entry_bytes + 4096, before);
    assert_active_state(&fx.lease()?, None, None, Some(b"current"))
}
