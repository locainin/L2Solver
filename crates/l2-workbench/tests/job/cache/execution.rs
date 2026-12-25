use super::{
    active_rel_path, cache_at, isolated_child, open_db, read_stream, stage_key, write_entry,
};
#[cfg(target_os = "linux")]
use super::{thread_read_bytes, wait_for_ready};
use l2_workbench::job::{
    Counter, Job, JobSnapshot, Phase,
    cache::{
        Cache, CacheError, CacheReadPolicy, CheckpointStatus, ExecutionCheckpointLimits, Lease,
        StageKey, StageStatus,
    },
};
use serde_json::{Value, json};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use crate::support::TestResult;
pub(super) const fn limits() -> ExecutionCheckpointLimits {
    ExecutionCheckpointLimits {
        max_encoded_bytes: 4_096,
        max_executor_bytes: 1_024,
        max_metadata_bytes: 8_192,
    }
}

pub(super) struct OwnedCrashChild(pub(super) std::process::Child);

impl Drop for OwnedCrashChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct ExecFixture {
    temp: tempfile::TempDir,
    cache: Cache,
    key: StageKey,
}

impl ExecFixture {
    fn new(stage: &str, max_bytes: u64) -> TestResult<Self> {
        let temp = tempfile::tempdir()?;
        let cache = cache_at(temp.path(), max_bytes)?;
        let key = stage_key(stage)?;
        Ok(Self { temp, cache, key })
    }

    fn root(&self) -> &Path {
        self.temp.path()
    }

    fn db(&self) -> rusqlite::Result<rusqlite::Connection> {
        open_db(self.root())
    }

    fn active_dir(&self) -> TestResult<PathBuf> {
        Ok(self
            .root()
            .join("cache/entries")
            .join(active_rel_path(self.root(), &self.key)?))
    }

    fn lease(&self) -> Result<Lease, CacheError> {
        self.cache.lease(&self.key)
    }

    fn lookup_complete(
        &self,
        key: &StageKey,
    ) -> Result<Option<l2_workbench::job::cache::CacheEntry>, CacheError> {
        self.cache.lookup(key, CacheReadPolicy::CompleteOnly)
    }
}

fn save_cursor(
    lease: &mut Lease,
    snapshot: &JobSnapshot,
    cursor: &[u8],
    metadata: Value,
) -> Result<(), CacheError> {
    lease.save_active(snapshot, limits(), |writer| {
        if !cursor.is_empty() {
            writer.streams().2.write_all(cursor)?;
        }
        Ok(metadata)
    })
}

fn assert_active_state(
    lease: &Lease,
    expected_snapshot: Option<&JobSnapshot>,
    expected_meta: Option<&Value>,
    expected_cursor: Option<&[u8]>,
) -> TestResult {
    let mut active = lease
        .load_active(limits())?
        .ok_or("committed generation is missing")?;
    if let Some(snap) = expected_snapshot {
        assert_eq!(active.snapshot(), snap);
    }
    if let Some(meta) = expected_meta {
        assert_eq!(active.metadata(), meta);
    }
    if let Some(cursor) = expected_cursor {
        assert_eq!(read_stream(active.streams().2)?, cursor);
    }
    Ok(())
}

fn active_staging_directory(parent: &Path) -> io::Result<PathBuf> {
    let mut active = None;
    for item in fs::read_dir(parent)? {
        let item = item?;
        if item
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("active-"))
            && active.replace(item.path()).is_some()
        {
            return Err(io::Error::other("multiple active staging directories"));
        }
    }
    active.ok_or_else(|| io::Error::other("active staging directory is missing"))
}

#[test]
fn active_generations_restore_one_committed_snapshot_and_all_components() -> TestResult {
    let fx = ExecFixture::new("active-search", 64 * 1024)?;
    let job = Job::new("active search");
    job.start(Phase::TransformDiscovery, None)?;
    job.increment(Counter::CandidatesExamined, 17)?;
    let expected = job.snapshot()?;
    let mut lease = fx.lease()?;
    lease.save_active(&expected, limits(), |writer| {
        let (graph, blobs, executor) = writer.streams();
        graph.write_all(b"graph-one\n")?;
        blobs.write_all(b"exact-original-bytes")?;
        executor.write_all(br#"{"next_candidate":18,"work_charged":1234}"#)?;
        Ok(json!({"case_version":1,"work_charged":1234}))
    })?;
    drop(lease);

    let lease = fx.lease()?;
    let mut saved = lease
        .load_active(limits())?
        .ok_or("active generation is missing")?;
    assert_eq!(saved.snapshot(), &expected);
    assert_eq!(
        saved.metadata(),
        &json!({"case_version":1,"work_charged":1234})
    );
    let (graph, blobs, executor) = saved.streams();
    assert_eq!(read_stream(graph)?, b"graph-one\n");
    assert_eq!(read_stream(blobs)?, b"exact-original-bytes");
    assert_eq!(
        read_stream(executor)?,
        br#"{"next_candidate":18,"work_charged":1234}"#
    );
    Ok(())
}

#[test]
fn failed_and_oversized_generation_writes_keep_the_previous_committed_cursor() -> TestResult {
    let fx = ExecFixture::new("active-search", 64 * 1024)?;
    let snapshot = Job::new("active search").snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(
        &mut lease,
        &snapshot,
        b"old-cursor",
        json!({"generation": 1}),
    )?;

    let interrupted = lease.save_active(&snapshot, limits(), |writer| {
        writer.streams().2.write_all(b"uncommitted-cursor")?;
        Err(io::Error::other("injected interrupted write").into())
    });
    assert!(interrupted.is_err());

    let oversized_state = lease.save_active(&snapshot, limits(), |writer| {
        let _ = writer.streams().2.write_all(&vec![0; 1_025]);
        Ok(json!({"generation": 2}))
    });
    assert!(matches!(
        oversized_state,
        Err(CacheError::QuotaExceeded { .. })
    ));

    let oversized_meta = lease.save_active(&snapshot, limits(), |_| {
        Ok(json!({"huge": "x".repeat(10_000)}))
    });
    assert!(matches!(
        oversized_meta,
        Err(CacheError::MetadataTooLarge { .. })
    ));

    assert_active_state(
        &lease,
        None,
        Some(&json!({"generation": 1})),
        Some(b"old-cursor"),
    )?;

    let low = ExecutionCheckpointLimits {
        max_metadata_bytes: 16,
        ..limits()
    };
    assert!(lease.load_active(low).is_err());
    assert!(lease.load_active(limits())?.is_some());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn real_full_filesystem_preserves_the_committed_execution_generation() -> TestResult {
    use std::io::Write;
    let Some(base) = std::env::var_os("L2_TEST_ENOSPC_ROOT") else {
        eprintln!("active-generation ENOSPC test needs an isolated small filesystem");
        return Ok(());
    };
    let temp = tempfile::tempdir_in(base)?;
    let cache = cache_at(temp.path(), 4 * 1024 * 1024)?;
    let key = stage_key("real-full-generation")?;
    let job = Job::new("active search");
    let first = job.snapshot()?;
    let mut lease = cache.lease(&key)?;
    save_cursor(
        &mut lease,
        &first,
        b"first-cursor",
        json!({"generation": 1}),
    )?;

    let filler_path = temp.path().join("space-filler");
    let mut filler = fs::File::create(&filler_path)?;
    let block = [0_u8; 8 * 1024];
    let mut full = false;
    for _ in 0..512 {
        if let Err(err) = filler.write_all(&block) {
            assert_eq!(err.kind(), io::ErrorKind::StorageFull);
            full = true;
            break;
        }
    }
    assert!(full, "the isolated filesystem did not report ENOSPC");
    job.increment(Counter::CandidatesExamined, 1)?;
    let error = save_cursor(
        &mut lease,
        &job.snapshot()?,
        b"second-cursor",
        json!({"generation": 2}),
    )
    .err()
    .ok_or("generation was saved on a full filesystem")?;
    let storage_failure = match &error {
        CacheError::Io(e) => e.kind() == io::ErrorKind::StorageFull,
        CacheError::Database(e) => matches!(
            e.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(code, _))
                if matches!(code.code, rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::SystemIoFailure)
        ),
        _ => false,
    };
    assert!(
        storage_failure,
        "generation failed for a different reason: {error}"
    );
    drop(filler);
    fs::remove_file(filler_path)?;
    drop(lease);

    let reopened = cache.lease(&key)?;
    assert_active_state(
        &reopened,
        Some(&first),
        Some(&json!({"generation": 1})),
        Some(b"first-cursor"),
    )
}

#[cfg(target_os = "linux")]
fn active_generation_count(path: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(path)? {
        if entry?.file_name().to_string_lossy().starts_with("active-") {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "spawned by killing_after_generation_rename_keeps_the_previous_database_pointer"]
fn active_generation_crash_child() -> TestResult {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    let Some(base) = std::env::var_os("L2_TEST_GENERATION_CRASH_ROOT") else {
        return Ok(());
    };
    let base = Path::new(&base);
    let cache = cache_at(base, 64 * 1024)?;
    let mut lease = cache.lease(&stage_key("pre-pointer-crash")?)?;
    lease.save_active(
        &Job::new("new generation").snapshot()?,
        limits(),
        |writer| {
            writer.streams().2.write_all(b"new-cursor")?;
            fs::write(base.join("ready"), b"ready")?;
            let deadline = Instant::now() + Duration::from_secs(15);
            while !base.join("release").exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if !base.join("release").exists() {
                return Err(io::Error::other("parent did not release the writer").into());
            }
            Ok(json!({"generation": 2}))
        },
    )?;
    Err("generation published before the parent interrupted it".into())
}

#[cfg(target_os = "linux")]
#[test]
fn killing_after_generation_rename_keeps_the_previous_database_pointer() -> TestResult {
    use std::{
        os::unix::process::ExitStatusExt,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    let fx = ExecFixture::new("pre-pointer-crash", 64 * 1024)?;
    let first = Job::new("committed generation").snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(
        &mut lease,
        &first,
        b"first-cursor",
        json!({"generation": 1}),
    )?;
    drop(lease);
    let entries = fx.root().join("cache/entries").join(fx.key.as_str());
    assert_eq!(active_generation_count(&entries)?, 1);

    let mut child = OwnedCrashChild(
        isolated_child::exact_ignored_command(
            "job::cache::execution::active_generation_crash_child",
        )?
        .env("L2_TEST_GENERATION_CRASH_ROOT", fx.root())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?,
    );
    wait_for_ready(
        &mut child.0,
        &fx.root().join("ready"),
        Duration::from_secs(10),
        "generation writer exited before the pause",
        "generation writer did not reach the pause",
    )?;

    let database = fx.db()?;
    database.execute_batch("BEGIN IMMEDIATE")?;
    fs::write(fx.root().join("release"), b"release")?;
    let deadline = Instant::now() + Duration::from_secs(4);
    while active_generation_count(&entries)? < 2 && Instant::now() < deadline {
        if child.0.try_wait()?.is_some() {
            return Err("generation writer exited before the rename".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    if active_generation_count(&entries)? < 2 {
        return Err("generation writer did not reach the pre-pointer rename".into());
    }
    child.0.kill()?;
    assert!(
        child.0.wait()?.signal().is_some(),
        "writer was not killed by a signal"
    );
    database.execute_batch("ROLLBACK")?;
    drop(database);

    let reopened = fx.lease()?;
    assert_active_state(
        &reopened,
        Some(&first),
        Some(&json!({"generation": 1})),
        Some(b"first-cursor"),
    )
}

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
fn pending_writes_share_the_global_quota() -> TestResult {
    let temp = tempfile::tempdir()?;
    let cache = cache_at(temp.path(), 20_000)?;
    let first_key = stage_key("concurrent-reservation-first")?;
    let second_key = stage_key("concurrent-reservation-second")?;
    let (written_tx, written_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 16_000,
        ..limits()
    };
    let first_cache = cache.clone();
    let writer = std::thread::spawn(move || -> Result<(), CacheError> {
        let mut lease = first_cache.lease(&first_key)?;
        let snap = Job::new("first")
            .snapshot()
            .map_err(|_| CacheError::InvalidInput("snapshot"))?;
        lease.save_active(&snap, caps, |streams| {
            streams.streams().0.write_all(&vec![7; 12_000])?;
            written_tx
                .send(())
                .map_err(|_| CacheError::InvalidInput("coord"))?;
            release_rx
                .recv()
                .map_err(|_| CacheError::InvalidInput("coord"))?;
            Ok(json!({}))
        })
    });
    written_rx.recv()?;
    assert!(cache.stats()?.entry_bytes >= 12_000);
    cache.prune()?;
    assert!(cache.stats()?.entry_bytes >= 12_000);
    let mut second = cache.lease(&second_key)?;
    let result = second.save_active(&Job::new("second").snapshot()?, caps, |streams| {
        streams.streams().0.write_all(&vec![9; 12_000])?;
        Ok(json!({}))
    });
    release_tx.send(())?;
    writer.join().map_err(|_| "writer thread panicked")??;
    assert!(matches!(result, Err(CacheError::QuotaExceeded { .. })));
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

#[test]
fn checkpoint_reservation_eviction_and_peak_replacement_quota() -> TestResult {
    // 1. Small checkpoint does not evict existing results for unused reservation space
    let small = ExecFixture::new("reservation-small", 8_000)?;
    let existing = stage_key("reservation-existing")?;
    write_entry(&small.cache, &existing, &vec![1; 5_000])?;
    let mut lease = small.lease()?;
    lease.save_active(&Job::new("small").snapshot()?, limits(), |w| {
        w.streams().0.write_all(b"x")?;
        Ok(json!({}))
    })?;
    assert!(small.lookup_complete(&existing)?.is_some());

    // 2. Large checkpoint evicts unpinned results when actual bytes need space
    let large = ExecFixture::new("large-reservation-incoming", 12_000)?;
    let l_existing = stage_key("large-reservation-existing")?;
    write_entry(&large.cache, &l_existing, &vec![1; 8_000])?;
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 8_000,
        ..limits()
    };
    let mut l_lease = large.lease()?;
    l_lease.save_active(&Job::new("large").snapshot()?, caps, |w| {
        w.streams().0.write_all(&vec![2; 5_000])?;
        Ok(json!({}))
    })?;
    assert!(large.lookup_complete(&l_existing)?.is_none());
    assert!(l_lease.load_active(caps)?.is_some());

    // 3. Stage replacement must fit while previous stage is still present
    let peak = ExecFixture::new("stage-replacement-peak-quota", 8)?;
    write_entry(&peak.cache, &peak.key, b"first")?;
    let p_lease = peak.lease()?;
    fs::write(p_lease.directory().join("result"), b"latest")?;
    assert!(matches!(
        p_lease.commit(StageStatus::Complete, json!({})),
        Err(CacheError::QuotaExceeded { .. })
    ));
    let prior = peak
        .lookup_complete(&peak.key)?
        .ok_or("prior stage was lost")?;
    assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"first");
    Ok(())
}

#[test]
fn four_simultaneous_writers_cannot_reserve_more_than_the_global_quota() -> TestResult {
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::Duration;
    let temp = tempfile::tempdir()?;
    let cache = cache_at(temp.path(), 20_000)?;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (events_tx, events_rx) = mpsc::channel();
    let mut threads = Vec::new();
    for number in 0_u8..4 {
        let (cache, key, gate, events) = (
            cache.clone(),
            stage_key(&format!("four-writers-{number}"))?,
            Arc::clone(&gate),
            events_tx.clone(),
        );
        threads.push(std::thread::spawn(move || -> Result<(), CacheError> {
            let mut lease = cache.lease(&key)?;
            let snap = Job::new("concurrent")
                .snapshot()
                .map_err(|_| CacheError::InvalidInput("snap"))?;
            let caps = ExecutionCheckpointLimits {
                max_encoded_bytes: 8_000,
                ..limits()
            };
            lease.save_active(&snap, caps, |writer| {
                let written = writer.streams().0.write_all(&vec![number; 6_000]);
                events
                    .send(written.is_ok())
                    .map_err(|_| CacheError::InvalidInput("coord"))?;
                written?;
                let (lock, wake) = &*gate;
                let mut rel = lock.lock().map_err(|_| CacheError::InvalidInput("coord"))?;
                while !*rel {
                    rel = wake
                        .wait(rel)
                        .map_err(|_| CacheError::InvalidInput("coord"))?;
                }
                drop(rel);
                Ok(json!({}))
            })
        }));
    }
    drop(events_tx);
    let mut accepted = 0;
    let mut event_error = None;
    for _ in 0..4 {
        match events_rx.recv_timeout(Duration::from_secs(20)) {
            Ok(true) => accepted += 1,
            Ok(false) => {}
            Err(err) => {
                event_error = Some(err);
                break;
            }
        }
    }
    let reserved = cache.stats()?.entry_bytes;
    let (lock, wake) = &*gate;
    *lock.lock().map_err(|_| "coordination lock poisoned")? = true;
    wake.notify_all();
    for t in threads {
        match t.join().map_err(|_| "writer thread panicked")? {
            Ok(()) | Err(CacheError::QuotaExceeded { .. }) => {}
            Err(err) => return Err(err.into()),
        }
    }
    if let Some(err) = event_error {
        return Err(err.into());
    }
    assert_eq!((accepted, reserved), (3, 18_000));
    assert!(cache.stats()?.entry_bytes <= 20_000);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn saving_a_large_component_does_not_read_back_its_contents() -> TestResult {
    let fx = ExecFixture::new("streaming-save-io", 32 * 1024 * 1024)?;
    let mut lease = fx.lease()?;
    let data = vec![0x5a; 8 * 1024 * 1024];
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 16 * 1024 * 1024,
        ..limits()
    };
    let before = thread_read_bytes()?;
    lease.save_active(
        &Job::new("large streaming save").snapshot()?,
        caps,
        |writer| {
            writer.streams().0.write_all(&data)?;
            Ok(json!({}))
        },
    )?;
    let read_bytes = thread_read_bytes()?
        .checked_sub(before)
        .ok_or("I/O counter moved backwards")?;
    assert!(
        read_bytes < u64::try_from(data.len() / 2)?,
        "saving read {read_bytes} bytes"
    );
    Ok(())
}

#[test]
fn failed_no_replace_rename_keeps_debris_reserved_until_exclusive_recovery() -> TestResult {
    let fx = ExecFixture::new("rename-collision", 64 * 1024)?;
    let snap = Job::new("rename collision").snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(&mut lease, &snap, b"committed", json!({"generation": 1}))?;
    let baseline = fx.cache.stats()?.entry_bytes;
    let staging_key = lease
        .directory()
        .parent()
        .ok_or("staging parent is missing")?
        .to_path_buf();
    let entry_root = fx.root().join("cache/entries").join(fx.key.as_str());
    let failed = lease.save_active(&snap, limits(), |writer| {
        writer.streams().2.write_all(b"uncommitted")?;
        let active = active_staging_directory(&staging_key)?;
        let name = active
            .file_name()
            .ok_or(CacheError::InvalidInput("active name is missing"))?;
        fs::create_dir(entry_root.join(name))?;
        Ok(json!({"generation": 2}))
    });
    assert!(failed.is_err());
    let with_debris = fx.cache.stats()?.entry_bytes;
    assert!(with_debris > baseline);
    fx.cache.prune()?;
    assert_eq!(fx.cache.stats()?.entry_bytes, with_debris);
    assert_active_state(&lease, None, Some(&json!({"generation": 1})), None)?;
    drop(lease);
    let lease = fx.lease()?;
    assert_eq!(fx.cache.stats()?.entry_bytes, baseline);
    assert_active_state(&lease, None, Some(&json!({"generation": 1})), None)
}

#[test]
fn retirement_cleanup_failures_keep_retired_bytes_counted_until_prune() -> TestResult {
    const REJECT_CLEANUP: &str = "CREATE TRIGGER reject_cleanup BEFORE DELETE ON retired_generations BEGIN SELECT RAISE(ABORT, 'injected failure'); END;";

    // 1. Terminal commit retirement cleanup failure
    let term = ExecFixture::new("terminal-retirement-usage", 64 * 1024)?;
    let mut t_lease = term.lease()?;
    save_cursor(
        &mut t_lease,
        &Job::new("terminal cleanup").snapshot()?,
        b"pending state",
        json!({}),
    )?;
    let active_bytes = term.cache.stats()?.entry_bytes;
    let t_db = term.db()?;
    t_db.execute_batch(REJECT_CLEANUP)?;
    fs::write(t_lease.directory().join("result"), b"final")?;
    drop(t_lease.commit(StageStatus::Complete, json!({}))?);
    assert!(term.cache.stats()?.entry_bytes >= active_bytes + 5);
    assert!(
        cache_at(term.root(), 64 * 1024)?
            .lookup(&term.key, CacheReadPolicy::CompleteOnly)?
            .is_some()
    );
    t_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    term.cache.prune()?;
    assert_eq!(term.cache.stats()?.entry_bytes, 5);
    assert!(term.lease()?.load_active(limits())?.is_none());

    // 2. Superseded active generation cleanup failure
    let act = ExecFixture::new("active-retirement-usage", 64 * 1024)?;
    let snap = Job::new("active retirement").snapshot()?;
    let mut a_lease = act.lease()?;
    save_cursor(&mut a_lease, &snap, b"first", json!({"generation": 1}))?;
    let prior_bytes = act.cache.stats()?.entry_bytes;
    let a_db = act.db()?;
    a_db.execute_batch(REJECT_CLEANUP)?;
    save_cursor(&mut a_lease, &snap, b"later", json!({"generation": 2}))?;
    assert_eq!(act.cache.stats()?.entry_bytes, prior_bytes * 2);
    assert_active_state(&a_lease, None, Some(&json!({"generation": 2})), None)?;
    drop(a_lease);
    a_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    act.cache.prune()?;
    assert_eq!(act.cache.stats()?.entry_bytes, prior_bytes);

    // 3. Superseded stage cleanup failure
    let stg = ExecFixture::new("stage-retirement-usage", 64 * 1024)?;
    write_entry(&stg.cache, &stg.key, b"first")?;
    let s_db = stg.db()?;
    s_db.execute_batch(REJECT_CLEANUP)?;
    write_entry(&stg.cache, &stg.key, b"latest")?;
    assert_eq!(stg.cache.stats()?.entry_bytes, 11);
    s_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    stg.cache.prune()?;
    assert_eq!(stg.cache.stats()?.entry_bytes, 6);
    Ok(())
}

#[test]
fn terminal_commit_nested_sync_hardlink_rejection_and_ambiguous_publication() -> TestResult {
    // 1. Nested stage directories sync cleanly
    let nested_fx = ExecFixture::new("nested-terminal", 64 * 1024)?;
    let n_lease = nested_fx.lease()?;
    let nested = n_lease.directory().join("nested/child");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join("result"), b"nested result")?;
    let entry = n_lease.commit(StageStatus::Complete, json!({}))?;
    assert_eq!(
        fs::read(entry.directory().join("nested/child/result"))?,
        b"nested result"
    );

    // 2. Hardlinked stage files rejected while preserving prior results & active gen
    #[cfg(unix)]
    {
        let hl = ExecFixture::new("terminal-hardlink", 64 * 1024)?;
        write_entry(&hl.cache, &hl.key, b"previous")?;
        let mut lease = hl.lease()?;
        save_cursor(
            &mut lease,
            &Job::new("hardlinked output").snapshot()?,
            b"cursor",
            json!({}),
        )?;
        let outside = hl.root().join("outside");
        fs::write(&outside, b"new")?;
        fs::hard_link(&outside, lease.directory().join("result"))?;
        assert!(lease.commit(StageStatus::Complete, json!({})).is_err());
        assert_eq!(fs::read(outside)?, b"new");
        let prior = hl.lookup_complete(&hl.key)?.ok_or("prior stage was lost")?;
        assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"previous");
        drop(prior);
        assert!(hl.lease()?.load_active(limits())?.is_some());
    }

    // 3. Ambiguous publication keeps renamed output counted until recovery
    let amb = ExecFixture::new("terminal-ambiguous-publication", 64 * 1024)?;
    write_entry(&amb.cache, &amb.key, b"previous")?;
    let mut lease = amb.lease()?;
    save_cursor(
        &mut lease,
        &Job::new("ambiguous publication").snapshot()?,
        b"cursor",
        json!({}),
    )?;
    let baseline = amb.cache.stats()?.entry_bytes;
    let generation = lease
        .directory()
        .file_name()
        .ok_or("stage generation is missing")?
        .to_owned();
    let dest = amb
        .root()
        .join("cache/entries")
        .join(amb.key.as_str())
        .join(generation);
    fs::write(lease.directory().join("result"), b"new")?;
    let db = amb.db()?;
    db.execute_batch("CREATE TRIGGER reject_result BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT, 'injected failure'); END;")?;
    assert!(lease.commit(StageStatus::Complete, json!({})).is_err());
    assert!(dest.exists());
    assert_eq!(amb.cache.stats()?.entry_bytes, baseline + 3);
    db.execute_batch("DROP TRIGGER reject_result;")?;
    let lease = amb.lease()?;
    assert!(!dest.exists());
    assert_eq!(amb.cache.stats()?.entry_bytes, baseline);
    assert!(lease.load_active(limits())?.is_some());
    drop(lease);
    let prior = amb
        .lookup_complete(&amb.key)?
        .ok_or("prior stage was lost")?;
    assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"previous");
    Ok(())
}
