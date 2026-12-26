mod sidecars;

use std::{
    error::Error,
    fs,
    io::{Read, Seek},
    path::Path,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use l2_workbench::job::{
    Job,
    cache::{CacheError, CacheReadPolicy, CheckpointStatus},
};
use rusqlite::Connection;

use super::{cache_at, stage_key, write_entry};

use crate::support::TestResult;

const CHILD_ROOT: &str = "L2_TEST_CACHE_WAL_ROOT";
const ROOT_MARKER: &str = "controlled-wal-test-root";
const ROOT_MARKER_CONTENT: &[u8] = b"controlled cache WAL test";
const REOPEN_TEST: &str = "job::cache::wal::committed_wal_survives_a_separate_process_reopen";
#[cfg(target_os = "linux")]
const LRU_FULL_TEST: &str = "job::cache::wal::full_lru_write_keeps_hit";
#[cfg(target_os = "linux")]
const CRASH_TEST: &str = "job::cache::wal::committed_wal_survives_a_killed_process";

fn check_child_root(root: &Path) -> TestResult {
    // A child must never open a directory without the test's marker
    if fs::read(root.join(ROOT_MARKER))? != ROOT_MARKER_CONTENT {
        return Err("controlled WAL test root marker does not match".into());
    }
    Ok(())
}

fn wal_path(root: &Path) -> std::path::PathBuf {
    root.join("state/cache.sqlite3-wal")
}

#[cfg(target_os = "linux")]
#[test]
fn full_lru_write_keeps_hit() -> TestResult {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = Path::new(&root);
        check_child_root(root)?;
        let cache = cache_at(root, 3)?;
        let key = stage_key("full-recency")?;
        let entry = cache
            .lookup(&key, CacheReadPolicy::CompleteOnly)?
            .ok_or("missing hit")?;
        assert_eq!(fs::read(entry.directory().join("result.bin"))?, b"old");
        return Ok(());
    }
    let temporary = tempfile::tempdir()?;
    if !super::terminal_fsync::strace_available(temporary.path()) {
        return Err("the recency write test needs usable strace".into());
    }
    fs::write(temporary.path().join(ROOT_MARKER), ROOT_MARKER_CONTENT)?;
    let cache = cache_at(temporary.path(), 3)?;
    let key = stage_key("full-recency")?;
    write_entry(&cache, &key, b"old")?;
    let database = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    database.execute(
        "UPDATE entries SET accessed_ns=1 WHERE key=?1",
        [key.as_str()],
    )?;
    let trace = temporary.path().join("recency-full.trace");
    let wal = wal_path(temporary.path());
    let mut command = super::strace_exact(
        &trace,
        Some(&wal),
        &[
            "--kill-on-exit",
            "-e",
            "trace=pwrite64",
            "-e",
            "inject=pwrite64:error=ENOSPC:when=1",
        ],
        LRU_FULL_TEST,
        super::ChildTestKind::Normal,
        CHILD_ROOT,
        temporary.path(),
    )?;
    let (status, output) = run_child(&mut command)?;
    let trace = fs::read_to_string(trace)?;
    assert!(status.success(), "lookup child failed: {output}\n{trace}");
    assert!(
        trace.contains("ENOSPC") && trace.contains("INJECTED"),
        "no WAL write was rejected: {trace}"
    );
    Ok(())
}

fn run_child(command: &mut Command) -> Result<(ExitStatus, String), Box<dyn Error>> {
    let mut log = tempfile::tempfile()?;
    let mut child = super::execution::OwnedCrashChild(
        command
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log.try_clone()?))
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.0.try_wait()? {
            log.rewind()?;
            let mut output = String::new();
            log.read_to_string(&mut output)?;
            return Ok((status, output));
        }
        if Instant::now() >= deadline {
            // The existing child guard kills and reaps a timed-out process
            return Err("WAL test child timed out".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn committed_wal_survives_a_separate_process_reopen() -> TestResult {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = Path::new(&root);
        check_child_root(root)?;
        let cache = cache_at(root, 1024)?;
        let key = stage_key("wal-reopen")?;
        let entry = cache
            .lookup(&key, CacheReadPolicy::CompleteOnly)?
            .ok_or("committed entry disappeared")?;
        assert_eq!(
            fs::read(entry.directory().join("result.bin"))?,
            b"persisted"
        );
        let saved = cache
            .read_checkpoint(&key)?
            .ok_or("checkpoint disappeared")?;
        assert_eq!(saved.snapshot.label, "WAL persistence");
        assert_eq!(saved.status, CheckpointStatus::Active);
        return Ok(());
    }

    let temporary = tempfile::tempdir()?;
    fs::write(temporary.path().join(ROOT_MARKER), ROOT_MARKER_CONTENT)?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("wal-reopen")?;
    write_entry(&cache, &key, b"persisted")?;
    let snapshot = Job::new("WAL persistence").snapshot()?;
    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
    // Small committed logs remain present when the last connection closes
    assert!(fs::metadata(wal_path(temporary.path()))?.len() > 32);
    drop(cache);

    let mut command = super::isolated_child::exact_command(REOPEN_TEST)?;
    command.env(CHILD_ROOT, temporary.path());
    let (status, output) = run_child(&mut command)?;
    assert!(
        status.success(),
        "separate process could not recover the cache: {output}"
    );
    let database = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    let integrity: String =
        database.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    Ok(())
}

#[test]
fn wal_reopen_child_rejects_an_unowned_root_without_changes() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::write(temporary.path().join("unrelated"), b"unchanged")?;
    let mut command = super::isolated_child::exact_command(REOPEN_TEST)?;
    command.env(CHILD_ROOT, temporary.path());
    let (status, _) = run_child(&mut command)?;
    assert!(!status.success(), "unowned child root was accepted");
    assert_eq!(fs::read(temporary.path().join("unrelated"))?, b"unchanged");
    assert_eq!(fs::read_dir(temporary.path())?.count(), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn committed_wal_survives_a_killed_process() -> TestResult {
    use std::os::unix::process::ExitStatusExt;

    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = Path::new(&root);
        check_child_root(root)?;
        let cache = cache_at(root, 1024)?;
        let key = stage_key("wal-killed-process")?;
        write_entry(&cache, &key, b"durable")?;
        let snapshot = Job::new("saved before SIGKILL").snapshot()?;
        cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
        // Notify the parent only after the committed WAL has been synced
        fs::write(root.join("ready"), b"ready")?;
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    let temporary = tempfile::tempdir()?;
    fs::write(temporary.path().join(ROOT_MARKER), ROOT_MARKER_CONTENT)?;
    let mut child = super::execution::OwnedCrashChild(
        super::isolated_child::exact_command(CRASH_TEST)?
            .env(CHILD_ROOT, temporary.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    super::wait_for_ready(
        &mut child.0,
        &temporary.path().join("ready"),
        Duration::from_secs(30),
        "WAL writer exited before committing",
        "WAL writer timed out",
    )?;
    assert!(fs::metadata(wal_path(temporary.path()))?.len() > 32);
    child.0.kill()?;
    let status = child.0.wait()?;
    assert!(status.signal().is_some(), "WAL writer was not killed");

    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("wal-killed-process")?;
    let entry = cache
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or("committed entry disappeared after SIGKILL")?;
    assert_eq!(fs::read(entry.directory().join("result.bin"))?, b"durable");
    let checkpoint = cache
        .read_checkpoint(&key)?
        .ok_or("checkpoint disappeared")?;
    assert_eq!(checkpoint.snapshot.label, "saved before SIGKILL");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn failed_lru_wal_sync_is_reported() -> TestResult {
    failed_sync_keeps_live_generation("lookup", "job::cache::wal::failed_lru_wal_sync_is_reported")
}

#[cfg(target_os = "linux")]
#[test]
fn failed_prune_wal_sync_keeps_the_live_generation() -> TestResult {
    failed_sync_keeps_live_generation(
        "prune",
        "job::cache::wal::failed_prune_wal_sync_keeps_the_live_generation",
    )
}

#[cfg(target_os = "linux")]
#[test]
fn failed_capacity_wal_sync_keeps_the_live_generation() -> TestResult {
    failed_sync_keeps_live_generation(
        "capacity",
        "job::cache::wal::failed_capacity_wal_sync_keeps_the_live_generation",
    )
}

#[cfg(target_os = "linux")]
#[test]
fn failed_drop_checkpoint_keeps_the_committed_wal_recoverable() -> TestResult {
    const TEST: &str =
        "job::cache::wal::failed_drop_checkpoint_keeps_the_committed_wal_recoverable";
    const LABEL_BYTES: usize = 128 * 1024;

    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = Path::new(&root);
        check_child_root(root)?;
        let cache = cache_at(root, 1024)?;
        let snapshot = Job::new("x".repeat(LABEL_BYTES)).snapshot()?;
        cache.write_checkpoint(
            &stage_key("drop-checkpoint-fsync")?,
            &snapshot,
            CheckpointStatus::Active,
        )?;
        return Ok(());
    }

    let temporary = tempfile::tempdir()?;
    if !super::terminal_fsync::strace_available(temporary.path()) {
        return Err("the checkpoint sync test needs usable strace".into());
    }
    fs::write(temporary.path().join(ROOT_MARKER), ROOT_MARKER_CONTENT)?;
    drop(cache_at(temporary.path(), 1024)?);
    let database_path = temporary.path().join("state/cache.sqlite3");
    let database = Connection::open(&database_path)?;
    database.query_row("SELECT count(*) FROM checkpoints", [], |row| {
        row.get::<_, i64>(0)
    })?;
    drop(database);

    // Fail every main-database sync while leaving the committed WAL sync intact
    let trace_path = temporary.path().join("checkpoint-fsync.trace");
    let mut command = super::strace_exact(
        &trace_path,
        Some(&database_path),
        &[
            "--kill-on-exit",
            "-e",
            "trace=fsync,fdatasync",
            "-e",
            "inject=fsync:error=EIO:when=1+1",
            "-e",
            "inject=fdatasync:error=EIO:when=1+1",
        ],
        TEST,
        super::ChildTestKind::Normal,
        CHILD_ROOT,
        temporary.path(),
    )?;
    let (status, output) = run_child(&mut command)?;
    let trace = fs::read_to_string(trace_path)?;
    assert!(
        status.success(),
        "checkpoint child failed: {output}\n{trace}"
    );
    let database_descriptor = format!("<{}>", database_path.display());
    assert!(
        trace.lines().any(|line| line.contains("EIO")
            && line.contains("INJECTED")
            && line.contains(&database_descriptor)),
        "main database sync was not faulted: {trace}"
    );

    let cache = cache_at(temporary.path(), 1024)?;
    let saved = cache
        .read_checkpoint(&stage_key("drop-checkpoint-fsync")?)?
        .ok_or("committed WAL was lost after the checkpoint failed")?;
    assert_eq!(saved.snapshot.label, "x".repeat(LABEL_BYTES));
    let database = Connection::open(database_path)?;
    let integrity: String =
        database.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    Ok(())
}

#[cfg(target_os = "linux")]
fn failed_sync_keeps_live_generation(action: &str, test: &str) -> TestResult {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        return failed_sync_child(Path::new(&root), action);
    }

    let temporary = tempfile::tempdir()?;
    if !super::terminal_fsync::strace_available(temporary.path()) {
        return Err("the WAL sync test needs usable strace".into());
    }
    fs::write(temporary.path().join(ROOT_MARKER), ROOT_MARKER_CONTENT)?;
    let cache = cache_at(temporary.path(), 3)?;
    let key = stage_key("wal-sync-original")?;
    let original = write_entry(&cache, &key, b"old")?;
    let database = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    database.pragma_update(None, "synchronous", "FULL")?;
    database.execute(
        "UPDATE entries SET accessed_ns = 1 WHERE key = ?1",
        [key.as_str()],
    )?;
    // Keep the WAL open so a NORMAL write cannot sync merely by creating its header
    let trace = temporary.path().join("wal-sync.trace");
    let wal = wal_path(temporary.path());
    let mut command = super::strace_exact(
        &trace,
        Some(&wal),
        &[
            "--kill-on-exit",
            "-e",
            "trace=fsync,fdatasync",
            "-e",
            "inject=fsync:error=EIO:when=1",
            "-e",
            "inject=fdatasync:error=EIO:when=1",
        ],
        test,
        super::ChildTestKind::Normal,
        CHILD_ROOT,
        temporary.path(),
    )?;
    let (status, output) = run_child(&mut command)?;
    let trace = fs::read_to_string(trace)?;
    assert!(status.success(), "{action} child failed: {output}\n{trace}");
    assert!(
        trace.lines().any(|line| line.contains("EIO")
            && line.contains("INJECTED")
            && line.contains(wal.to_string_lossy().as_ref())),
        "{action} did not reach the WAL sync: {trace}"
    );
    assert_eq!(
        fs::read(original.join("result.bin"))?,
        b"old",
        "{action} removed live files before the WAL sync"
    );
    let count: i64 = database.query_row(
        "SELECT count(*) FROM entries WHERE key = ?1",
        [key.as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(count, 1, "{action} lost the live entry after a failed sync");
    Ok(())
}

#[cfg(target_os = "linux")]
fn failed_sync_child(root: &Path, action: &str) -> TestResult {
    use serde_json::json;

    check_child_root(root)?;
    let key = stage_key("wal-sync-original")?;
    let result = match action {
        "lookup" => {
            let cache = cache_at(root, 3)?;
            cache
                .lookup(&key, CacheReadPolicy::CompleteOnly)
                .map(|_| ())
        }
        "prune" => cache_at(root, 0).map(|_| ()),
        "capacity" => {
            let cache = cache_at(root, 3)?;
            let lease = cache.lease(&stage_key("wal-sync-new")?)?;
            fs::write(lease.directory().join("result.bin"), b"new")?;
            lease
                .commit(l2_workbench::job::cache::StageStatus::Complete, json!({}))
                .map(|_| ())
        }
        _ => return Err("unknown child action".into()),
    };
    assert!(
        matches!(
            &result,
            Err(CacheError::Database(error)) if matches!(
                error.downcast_ref::<rusqlite::Error>(),
                Some(rusqlite::Error::SqliteFailure(code, _))
                    if code.code == rusqlite::ErrorCode::SystemIoFailure
                        && code.extended_code == rusqlite::ffi::SQLITE_IOERR_FSYNC
            )
        ),
        "WAL sync failure was not reported: {result:?}"
    );
    Ok(())
}
