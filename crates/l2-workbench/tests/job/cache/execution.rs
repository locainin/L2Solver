mod lifecycle;
mod quota_and_retirement;

#[cfg(target_os = "linux")]
use super::wait_for_ready;
use super::{active_rel_path, cache_at, isolated_child, open_db, read_stream, stage_key};
use l2_workbench::job::{
    Counter, Job, JobSnapshot, Phase,
    cache::{Cache, CacheError, CacheReadPolicy, ExecutionCheckpointLimits, Lease, StageKey},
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
