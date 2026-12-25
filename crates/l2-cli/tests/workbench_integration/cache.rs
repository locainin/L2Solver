use l2_workbench::job::{
    Job,
    cache::{Cache, CheckpointStatus, SourceIdentity, StageKey, StageStatus},
};
use serde_json::json;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn cache_command(root: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("cache")
        .args(args)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

const LARGE_ENTRY: u64 = (2 << 30) + 1;
const PINNED_BYTES: u64 = 2048;

fn seed_cache(root: &Path, bytes: u64) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let cache = Cache::open_at(
        root.join("cache/l2solver"),
        root.join("state/l2solver"),
        4 << 30,
    )?;
    let source = SourceIdentity::from_sha256("a".repeat(64))?;
    let commit = |name, size| -> Result<_, Box<dyn Error>> {
        let key = StageKey::new(name, 1, "test", &json!({}), &source, &[])?;
        let lease = cache.lease(&key)?;
        // Sparse files exercise the default quota without writing gigabytes
        fs::File::create(lease.directory().join("result"))?.set_len(size)?;
        let entry = lease.commit(StageStatus::Complete, json!({}))?;
        Ok((key, entry.directory().join("result")))
    };
    let (key, pinned) = commit("pinned", PINNED_BYTES)?;
    cache.write_checkpoint(
        &key,
        &Job::new("pending").snapshot()?,
        CheckpointStatus::Active,
    )?;
    let (_, removable) = commit("removable", bytes)?;
    Ok((pinned, removable))
}

#[test]
fn stats_preserves_entries_above_default_limit() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let (pinned, removable) = seed_cache(temporary.path(), LARGE_ENTRY)?;
    let text = cache_command(temporary.path(), &["stats"])?;
    assert!(text.contains("Cache entries: 2"), "{text}");
    assert!(
        text.contains(&format!(
            "Cached stage bytes: {} ",
            LARGE_ENTRY + PINNED_BYTES
        )),
        "{text}"
    );
    assert!(pinned.is_file() && removable.is_file());
    Ok(())
}

#[test]
fn prune_counts_evictions_and_retains_pins() -> Result<(), Box<dyn Error>> {
    // The pin alone exceeds the limit, so it must be visited in either LRU order
    check_eviction(&["prune", "--max-bytes", "1KiB"], 4096)
}

#[test]
fn clear_counts_evictions_above_default_limit() -> Result<(), Box<dyn Error>> {
    check_eviction(&["clear"], LARGE_ENTRY)
}

fn check_eviction(args: &[&str], bytes: u64) -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let (pinned, removable) = seed_cache(temporary.path(), bytes)?;
    let text = cache_command(temporary.path(), args)?;
    assert!(
        text.contains(&format!("Removed 1 cache entries ({bytes} bytes)")),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "Retained {PINNED_BYTES} bytes; 0 active leases and 1 checkpoint pins skipped"
        )),
        "{text}"
    );
    assert!(pinned.is_file());
    assert!(!removable.try_exists()?);
    Ok(())
}

#[test]
fn cache_commands_manage_only_the_selected_xdg_roots() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache_home = temporary.path().join("cache");
    let state_home = temporary.path().join("state");
    let sentinel = temporary.path().join("keep");
    fs::write(&sentinel, b"unrelated")?;
    for command in ["stats", "prune", "clear", "stats"] {
        let text = cache_command(temporary.path(), &[command])?;
        if command == "stats" {
            assert!(text.contains("Cache entries: 0"), "{text}");
            assert!(text.contains("SQLite state bytes:"), "{text}");
            assert!(text.contains("SQLite state limit:"), "{text}");
        } else {
            assert!(text.contains("Removed 0 cache entries (0 bytes)"), "{text}");
        }
        assert_eq!(fs::read(&sentinel)?, b"unrelated");
    }
    assert!(cache_home.join("l2solver").is_dir());
    assert!(state_home.join("l2solver").is_dir());
    Ok(())
}
