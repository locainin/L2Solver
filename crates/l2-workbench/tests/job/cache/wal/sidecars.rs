use std::{
    fs,
    time::{Duration, Instant},
};

use l2_workbench::job::{
    Job,
    cache::{CacheError, CheckpointStatus},
};
use rusqlite::{Connection, config::DbConfig};

use super::wal_path;
use crate::job::cache::{cache_at, stage_key};
use crate::support::TestResult;

#[test]
fn repeated_short_lived_writes_recycle_the_wal_and_keep_the_checkpoint() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("wal-many-writes")?;
    let snapshot = Job::new("repeated WAL writes").snapshot()?;
    let mut largest = 0_u64;
    let mut previous = 0_u64;
    let mut recycled = false;

    for _ in 0..1_300 {
        cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
        let size = match fs::metadata(wal_path(temporary.path())) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        largest = largest.max(size);
        recycled |= previous > 32 * 1024 && size < previous;
        previous = size;
    }
    assert!(largest > 32 * 1024, "the WAL never accumulated writes");
    assert!(recycled, "the growing WAL was never recycled");
    assert!(largest < 256 * 1024, "the serial WAL grew excessively");

    drop(cache);
    let reopened = cache_at(temporary.path(), 1024)?;
    let saved = reopened
        .read_checkpoint(&key)?
        .ok_or("checkpoint disappeared")?;
    assert_eq!(saved.snapshot, snapshot);
    let database = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    let integrity: String =
        database.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    Ok(())
}

#[test]
fn explicit_wal_checkpoint_moves_committed_progress_to_the_database() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("explicit-wal-checkpoint")?;
    let snapshot = Job::new("explicit WAL checkpoint").snapshot()?;
    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
    cache.checkpoint_wal()?;

    // Read only the main database to verify SQLite copied the committed row
    let path = temporary.path().join("state/cache.sqlite3");
    let uri = format!("file:{}?immutable=1", path.display());
    let database = Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    let saved: String = database.query_row(
        "SELECT snapshot_json FROM checkpoints WHERE key = ?1",
        [key.as_str()],
        |row| row.get(0),
    )?;
    let value = serde_json::from_str::<serde_json::Value>(&saved)?;
    assert_eq!(
        value.get("label").and_then(serde_json::Value::as_str),
        Some("explicit WAL checkpoint")
    );
    Ok(())
}

#[test]
fn foreign_database_is_rejected_without_changing_its_rows() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let state = temporary.path().join("state");
    fs::create_dir(&state)?;
    let path = state.join("cache.sqlite3");
    let database = Connection::open(&path)?;
    database.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    database.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA application_id=1234; CREATE TABLE foreign_data(value TEXT); INSERT INTO foreign_data VALUES('unchanged');",
    )?;
    drop(database);
    assert!(matches!(
        cache_at(temporary.path(), 1024),
        Err(CacheError::IncompatibleDatabase)
    ));
    let database = Connection::open(path)?;
    assert_eq!(
        database.query_row("SELECT value FROM foreign_data", [], |row| row
            .get::<_, String>(0))?,
        "unchanged"
    );
    let application_id: i64 =
        database.pragma_query_value(None, "application_id", |row| row.get(0))?;
    assert_eq!(application_id, 1234);
    Ok(())
}

#[test]
fn missing_sidecars_are_recreated_without_touching_unrelated_files() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let unrelated = temporary.path().join("state/unrelated");
    fs::write(&unrelated, b"unchanged")?;

    // A normal SQLite close removes any existing WAL and shared-memory sidecars
    let database = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    database.query_row("SELECT count(*) FROM checkpoints", [], |row| {
        row.get::<_, i64>(0)
    })?;
    drop(database);
    assert!(!wal_path(temporary.path()).exists());
    assert!(!temporary.path().join("state/cache.sqlite3-shm").exists());

    let key = stage_key("missing-sidecars")?;
    let snapshot = Job::new("recreated sidecars").snapshot()?;
    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
    assert_eq!(
        cache
            .read_checkpoint(&key)?
            .ok_or("checkpoint disappeared")?
            .snapshot,
        snapshot
    );
    assert_eq!(fs::read(unrelated)?, b"unchanged");
    Ok(())
}

#[test]
fn large_wal_waits_for_a_reader_and_is_cleaned_after_the_reader_closes() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let database_path = temporary.path().join("state/cache.sqlite3");
    let unrelated = temporary.path().join("state/unrelated");
    fs::write(&unrelated, b"unchanged")?;
    let reader = Connection::open(&database_path)?;
    reader.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    reader.execute_batch("BEGIN")?;
    let before: i64 = reader.query_row("SELECT count(*) FROM entries", [], |row| row.get(0))?;

    // Keep a real reader snapshot while another connection fills the WAL
    let writer = Connection::open(&database_path)?;
    writer.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    writer.execute_batch(
        "CREATE TABLE wal_test_data(data BLOB NOT NULL); INSERT INTO wal_test_data VALUES(zeroblob(4500000));",
    )?;
    drop(writer);
    assert!(fs::metadata(wal_path(temporary.path()))?.len() > 4 * 1024 * 1024);
    let started = Instant::now();
    assert_eq!(cache.stats()?.entries, 0);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "reader blocked cache stats"
    );
    assert_eq!(
        reader.query_row("SELECT count(*) FROM entries", [], |row| row
            .get::<_, i64>(0))?,
        before
    );
    assert!(
        wal_path(temporary.path()).exists(),
        "live reader lost its WAL"
    );
    reader.execute_batch("ROLLBACK")?;
    drop(reader);

    // A later cache connection can use SQLite's ordinary last-close cleanup
    assert_eq!(cache.stats()?.entries, 0);
    assert!(
        !wal_path(temporary.path()).exists(),
        "large WAL was not cleaned"
    );
    assert_eq!(fs::read(unrelated)?, b"unchanged");
    let database = Connection::open(database_path)?;
    assert_eq!(
        database.query_row("SELECT length(data) FROM wal_test_data", [], |row| row
            .get::<_, i64>(0))?,
        4_500_000
    );
    let integrity: String =
        database.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    Ok(())
}

#[test]
fn large_committed_write_does_not_wait_for_an_active_wal_reader() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("wal-active-reader")?;
    let reader = Connection::open(temporary.path().join("state/cache.sqlite3"))?;
    reader.execute_batch("BEGIN")?;
    let before: i64 = reader.query_row("SELECT count(*) FROM checkpoints", [], |row| row.get(0))?;

    // The large commit must not wait for a reader's older snapshot
    let snapshot = Job::new("x".repeat(128 * 1024)).snapshot()?;
    let started = Instant::now();
    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "checkpoint cleanup waited for a reader"
    );
    assert!(fs::metadata(wal_path(temporary.path()))?.len() > 64 * 1024);
    assert_eq!(
        reader.query_row("SELECT count(*) FROM checkpoints", [], |row| row
            .get::<_, i64>(0))?,
        before
    );
    reader.execute_batch("ROLLBACK")?;
    drop(reader);

    let saved = cache
        .read_checkpoint(&key)?
        .ok_or("committed checkpoint disappeared")?;
    assert_eq!(saved.snapshot, snapshot);
    Ok(())
}

#[cfg(unix)]
#[test]
fn sqlite_sidecar_links_are_rejected_without_touching_the_target() -> TestResult {
    use std::os::unix::fs::symlink;

    for suffix in ["-wal", "-shm"] {
        let temporary = tempfile::tempdir()?;
        let cache = cache_at(temporary.path(), 1024)?;
        let outside = temporary.path().join("outside");
        fs::write(&outside, b"unchanged")?;
        let sidecar = temporary
            .path()
            .join("state")
            .join(format!("cache.sqlite3{suffix}"));
        if sidecar.exists() {
            fs::rename(&sidecar, sidecar.with_extension("saved"))?;
        }
        symlink(&outside, &sidecar)?;
        assert!(matches!(cache.stats(), Err(CacheError::UnsafePath(_))));
        assert_eq!(fs::read(outside)?, b"unchanged");
    }
    Ok(())
}

#[test]
fn sqlite_sidecar_directories_are_rejected_without_removing_them() -> TestResult {
    for suffix in ["-wal", "-shm"] {
        let temporary = tempfile::tempdir()?;
        let cache = cache_at(temporary.path(), 1024)?;
        let sidecar = temporary
            .path()
            .join("state")
            .join(format!("cache.sqlite3{suffix}"));
        if sidecar.exists() {
            fs::rename(&sidecar, sidecar.with_extension("saved"))?;
        }
        fs::create_dir(&sidecar)?;
        fs::write(sidecar.join("keep"), b"unchanged")?;
        assert!(matches!(cache.stats(), Err(CacheError::UnsafePath(_))));
        assert_eq!(fs::read(sidecar.join("keep"))?, b"unchanged");
    }
    Ok(())
}
