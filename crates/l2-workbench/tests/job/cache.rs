use std::{
    error::Error,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use l2_workbench::job::{
    CacheFallbackKind, CacheStage, Counter, Job,
    cache::{
        Cache, CacheError, CacheReadPolicy, CheckpointStatus, SourceIdentity, StageKey, StageStatus,
    },
};
use serde_json::{Value, json};

use crate::support::isolated_child;

#[path = "cache/capacity.rs"]
mod capacity;

#[path = "cache/checkpoints.rs"]
mod checkpoints;

#[path = "cache/core.rs"]
mod core;

#[path = "cache/fingerprint.rs"]
mod fingerprint;

mod execution;

#[path = "cache/execution_metadata.rs"]
mod execution_metadata;

#[path = "cache/execution_update.rs"]
mod execution_update;

#[path = "cache/memory.rs"]
mod memory;

#[path = "cache/commit.rs"]
mod commit;

#[path = "cache/scoped_memory.rs"]
mod scoped_memory;

#[path = "cache/lookup.rs"]
mod lookup;
#[path = "cache/maintenance.rs"]
mod maintenance;
#[path = "cache/pairing.rs"]
mod pairing;
#[path = "cache/snapshot_version.rs"]
mod snapshot_version;
#[path = "cache/state_quota.rs"]
mod state_quota;
#[cfg(target_os = "linux")]
#[path = "cache/terminal_fsync.rs"]
mod terminal_fsync;
mod wal;

#[cfg(target_os = "linux")]
#[path = "cache/terminal_retirement.rs"]
mod terminal_retirement;

#[cfg(target_os = "linux")]
#[path = "cache/manifest_io.rs"]
mod manifest_io;

fn cache_at(directory: &Path, max_bytes: u64) -> Result<Cache, CacheError> {
    Cache::open_at(directory.join("cache"), directory.join("state"), max_bytes)
}

fn source_identity() -> Result<SourceIdentity, CacheError> {
    SourceIdentity::from_sha256("a".repeat(64))
}

fn stage_key(stage: &str) -> Result<StageKey, CacheError> {
    StageKey::new(
        stage,
        1,
        "test-algorithm-v1",
        &json!({"candidate_limit": 32, "strict": true}),
        &source_identity()?,
        &[],
    )
}

fn missing(message: &'static str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::NotFound, message).into()
}

fn write_entry(cache: &Cache, key: &StageKey, body: &[u8]) -> Result<PathBuf, CacheError> {
    let lease = cache.lease(key)?;
    fs::write(lease.directory().join("result.bin"), body)?;
    let entry = lease.commit(StageStatus::Complete, json!({"items": 1}))?;
    Ok(entry.directory().to_path_buf())
}

fn set_access_order(root: &Path, older: &StageKey, newer: &StageKey) -> rusqlite::Result<()> {
    let db = open_db(root)?;
    db.execute(
        "UPDATE entries SET accessed_ns = 1 WHERE key = ?1",
        [older.as_str()],
    )?;
    db.execute(
        "UPDATE entries SET accessed_ns = 2 WHERE key = ?1",
        [newer.as_str()],
    )?;
    Ok(())
}

fn open_db(root: &Path) -> rusqlite::Result<rusqlite::Connection> {
    rusqlite::Connection::open(root.join("state/cache.sqlite3"))
}

fn active_rel_path(root: &Path, key: &StageKey) -> rusqlite::Result<String> {
    open_db(root)?.query_row(
        "SELECT relative_path FROM executions WHERE key = ?1",
        [key.as_str()],
        |row| row.get(0),
    )
}

fn read_stream(reader: &mut dyn io::Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(target_os = "linux")]
fn thread_read_bytes() -> Result<u64, Box<dyn Error>> {
    let contents = fs::read_to_string("/proc/thread-self/io")?;
    let value = contents
        .lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .ok_or("rchar is missing")?;
    Ok(value.trim().parse()?)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum ChildTestKind {
    Normal,
    Ignored,
}

#[cfg(target_os = "linux")]
fn strace_exact(
    trace: &Path,
    path_filter: Option<&Path>,
    extra_args: &[&str],
    test: &str,
    kind: ChildTestKind,
    env_key: &str,
    env_val: &Path,
) -> io::Result<Command> {
    let mut command = Command::new("strace");
    command.args(["-f", "-qq", "-yy"]);
    if let Some(path) = path_filter {
        command.arg("-P").arg(path);
    }
    command
        .args(extra_args)
        .arg("-o")
        .arg(trace)
        .arg(std::env::current_exe()?)
        .args(["--exact", test]);
    if matches!(kind, ChildTestKind::Ignored) {
        command.arg("--ignored");
    }
    command.arg("--nocapture").env(env_key, env_val);
    Ok(command)
}

#[cfg(target_os = "linux")]
fn wait_for_ready(
    child: &mut std::process::Child,
    ready: &Path,
    timeout: Duration,
    exit_msg: &str,
    timeout_msg: &str,
) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + timeout;
    while !ready.exists() && Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            return Err(exit_msg.into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !ready.exists() {
        return Err(timeout_msg.into());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn concurrent_processes_can_initialize_the_same_cache() -> Result<(), Box<dyn Error>> {
    const PROCESS_COUNT: usize = 4;

    let temporary = tempfile::tempdir()?;
    let cache_root = temporary.path().join("cache");
    let state_root = temporary.path().join("state");
    let release = temporary.path().join("release-open");
    let mut children = Vec::with_capacity(PROCESS_COUNT);
    for index in 0..PROCESS_COUNT {
        let ready = temporary.path().join(format!("ready-{index}"));
        let child =
            isolated_child::exact_ignored_command("job::cache::concurrent_cache_open_child")?
                .env("L2_CACHE_OPEN_CACHE_ROOT", &cache_root)
                .env("L2_CACHE_OPEN_STATE_ROOT", &state_root)
                .env("L2_CACHE_OPEN_READY", &ready)
                .env("L2_CACHE_OPEN_RELEASE", &release)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
        children.push((ready, child));
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while children.iter().any(|(ready, _)| !ready.exists()) {
        if Instant::now() >= deadline {
            fs::write(&release, b"open")?;
            for (_, child) in &mut children {
                let _ = child.kill();
            }
            return Err("cache-open children did not reach the start barrier".into());
        }
        thread::sleep(Duration::from_millis(5));
    }
    fs::write(&release, b"open")?;

    for (_, child) in children {
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "cache-open child failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    let cache = Cache::open_at(cache_root, state_root, 1024)?;
    assert_eq!(cache.stats()?.entries, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
#[ignore = "spawned by concurrent_processes_can_initialize_the_same_cache"]
fn concurrent_cache_open_child() -> Result<(), Box<dyn Error>> {
    let child_configuration = (
        std::env::var_os("L2_CACHE_OPEN_CACHE_ROOT"),
        std::env::var_os("L2_CACHE_OPEN_STATE_ROOT"),
        std::env::var_os("L2_CACHE_OPEN_READY"),
        std::env::var_os("L2_CACHE_OPEN_RELEASE"),
    );
    if child_configuration.0.is_none()
        && child_configuration.1.is_none()
        && child_configuration.2.is_none()
        && child_configuration.3.is_none()
    {
        return Ok(());
    }
    let (Some(cache_root), Some(state_root), Some(ready), Some(release)) = child_configuration
    else {
        return Err("cache-open child environment is incomplete".into());
    };
    let release = PathBuf::from(release);
    fs::write(ready, b"ready")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !release.exists() {
        if Instant::now() >= deadline {
            return Err("cache-open child timed out at the start barrier".into());
        }
        thread::sleep(Duration::from_millis(5));
    }

    let cache = Cache::open_at(cache_root, state_root, 1024)?;
    assert_eq!(cache.stats()?.entries, 0);
    Ok(())
}
