//! End-to-end restart tests use the installed CLI with a deliberately unusable shared cache

use super::support::{BODY, TestResult, artifact_paths, capture_with_http_body};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Output},
};

fn extract(root: &Path, arguments: &[&str]) -> TestResult<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(root)
        .env("PATH", "")
        .env("XDG_CACHE_HOME", root.join("disabled"))
        .env("XDG_STATE_HOME", root.join("disabled"))
        .args(["extract", "--no-cache", "--progress", "never"])
        .args(arguments)
        .output()?)
}

fn fresh(root: &Path) -> TestResult<Output> {
    fresh_capture(root, &capture_with_http_body(BODY)?)
}

fn fresh_capture(root: &Path, capture: &[u8]) -> TestResult<Output> {
    fs::write(root.join("disabled"), b"shared storage must stay untouched")?;
    fs::write(root.join("capture.pcap"), capture)?;
    extract(
        root,
        &[
            "--workspace",
            "job",
            "--jobs",
            "1",
            "--profile",
            "normal",
            "--memory-limit",
            "2GiB",
            "-o",
            "out",
            "capture.pcap",
        ],
    )
}

fn rejected(output: &Output, expected: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "{output:?}"
    );
}

#[test]
fn no_cache_workspace_preserves_plan_across_resource_changes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    let output = root.join("out");
    fs::rename(&output, root.join("original"))?;
    let plan = fs::read(root.join("job/plan.json"))?;
    let resume = extract(
        root,
        &[
            "--resume",
            "job",
            "--jobs",
            "3",
            "--execution-memory-limit",
            "128MiB",
        ],
    )?;
    assert!(resume.status.success(), "{resume:?}");
    assert_eq!(
        fs::read(root.join("original/evidence.jsonl.gz"))?,
        fs::read(output.join("evidence.jsonl.gz"))?
    );
    assert_eq!(fs::read(root.join("job/plan.json"))?, plan);
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json"))?)?;
    assert_eq!(
        manifest
            .pointer("/l2solver_result/job/memory_admission/limit_bytes")
            .and_then(serde_json::Value::as_u64),
        Some(128 << 20)
    );
    let files = artifact_paths(&output)?;
    let [file] = files.as_slice() else {
        return Err("expected one exported body".into());
    };
    assert_eq!(fs::read(file)?, BODY);
    let status: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("job/status.json"))?)?;
    assert_eq!(status.get("generation").ok_or("generation missing")?, 2);
    assert_eq!(status.get("state").ok_or("state missing")?, "published");
    assert!(
        status
            .get("reused_stages")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|n| n > 0)
    );
    assert_eq!(
        fs::read(root.join("disabled"))?,
        b"shared storage must stay untouched"
    );
    Ok(())
}

#[test]
fn larger_working_budget_does_not_expand_the_saved_search() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::write(root.join("capture.pcap"), capture_with_http_body(BODY)?)?;
    let first = extract(
        root,
        &[
            "--workspace",
            "job",
            "--memory-limit",
            "64MiB",
            "--execution-memory-limit",
            "256MiB",
            "-o",
            "out",
            "capture.pcap",
        ],
    )?;
    assert!(first.status.success(), "{first:?}");
    let plan: serde_json::Value = serde_json::from_slice(&fs::read(root.join("job/plan.json"))?)?;
    assert_eq!(
        plan.pointer("/plan/memory"),
        Some(&serde_json::json!(64 << 20))
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("out/manifest.json"))?)?;
    assert_eq!(
        manifest.pointer("/l2solver_result/job/memory_admission/limit_bytes"),
        Some(&serde_json::json!(256 << 20))
    );
    Ok(())
}

#[test]
fn changed_source_and_damaged_plan_leave_the_package_intact() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let initial = fresh(root)?;
    assert!(initial.status.success(), "{initial:?}");
    let before = fs::read(root.join("out/manifest.json"))?;
    let mut changed = capture_with_http_body(BODY)?;
    *changed.last_mut().ok_or("empty capture")? ^= 1;
    fs::write(root.join("capture.pcap"), changed)?;
    rejected(&extract(root, &["--resume", "job"])?, "source");
    fs::write(root.join("capture.pcap"), capture_with_http_body(BODY)?)?;
    fs::write(root.join("job/plan.json"), b"{}")?;
    rejected(&extract(root, &["--resume", "job"])?, "plan");
    assert_eq!(fs::read(root.join("out/manifest.json"))?, before);
    Ok(())
}

#[test]
fn refuses_aliases_foreign_directories_and_concurrent_writers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::create_dir(root.join("job"))?;
    fs::write(root.join("job/foreign"), b"keep")?;
    rejected(&fresh(root)?, "workspace");
    assert_eq!(fs::read(root.join("job/foreign"))?, b"keep");
    fs::rename(root.join("job"), root.join("other"))?;
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    std::os::unix::fs::symlink(root.join("job"), root.join("alias"))?;
    rejected(&extract(root, &["--resume", "alias"])?, "workspace");
    let lock = fs::File::open(root.join("job"))?;
    lock.try_lock()?;
    rejected(&extract(root, &["--resume", "job"])?, "already in use");
    Ok(())
}

fn committed_graph(root: &Path) -> TestResult<Option<std::path::PathBuf>> {
    let entries = root.join("job/stages/entries");
    if !entries.try_exists()? {
        return Ok(None);
    }
    for entry in fs::read_dir(entries)? {
        for generation in fs::read_dir(entry?.path())? {
            let path = generation?.path().join("case.sqlite");
            if path.is_file() {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

#[test]
fn damaged_graph_cannot_supply_a_restarted_job() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let initial = fresh(root)?;
    assert!(initial.status.success(), "{initial:?}");
    let graph = committed_graph(root)?.ok_or("missing committed graph")?;
    let mut bytes = fs::read(&graph)?;
    assert!(bytes.starts_with(b"SQLite format 3\0"));
    *bytes.last_mut().ok_or("empty graph")? ^= 1;
    fs::write(graph, bytes)?;
    fs::rename(root.join("out"), root.join("original"))?;
    let resume = extract(root, &["--resume", "job"])?;
    assert_eq!(resume.status.code(), Some(1), "{resume:?}");
    assert!(!root.join("out").exists());
    assert!(root.join("original/manifest.json").is_file());
    Ok(())
}

#[test]
fn resume_checks_the_previous_publication_before_reuse() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let output = fresh(root)?;
    assert!(output.status.success(), "{output:?}");
    let manifest = root.join("out/manifest.json");
    let mut bytes = fs::read(&manifest)?;
    let status: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("job/status.json"))?)?;
    let digest = l2_workbench::sha256(&bytes);
    assert_eq!(
        status
            .pointer("/publication/manifest_sha256")
            .and_then(serde_json::Value::as_str),
        Some(digest.as_str())
    );
    assert_eq!(
        status
            .pointer("/publication/complete")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    // A whitespace-only change passes JSON value comparisons but changes the recorded digest
    bytes.push(b' ');
    fs::write(&manifest, &bytes)?;
    rejected(&extract(root, &["--resume", "job"])?, "manifest digest");
    assert_eq!(fs::read(manifest)?, bytes);
    Ok(())
}

#[test]
fn resume_refuses_redirected_output_parents() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::write(root.join("capture.pcap"), capture_with_http_body(BODY)?)?;
    fs::create_dir(root.join("published"))?;
    let initial = extract(
        root,
        &[
            "--workspace",
            "job",
            "capture.pcap",
            "-o",
            "published/out",
            "--memory-limit",
            "2GiB",
        ],
    )?;
    assert!(initial.status.success(), "{initial:?}");
    fs::rename(root.join("published"), root.join("saved"))?;
    fs::create_dir(root.join("elsewhere"))?;
    std::os::unix::fs::symlink(root.join("elsewhere"), root.join("published"))?;
    rejected(&extract(root, &["--resume", "job"])?, "workspace");
    assert!(!root.join("elsewhere/out").exists());
    assert!(root.join("saved/out/manifest.json").is_file());
    Ok(())
}

#[test]
fn failed_resume_preserves_last_publication_digest() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    // An unexpected file prevents reuse after the running marker is installed
    let unexpected = root.join("out/unexpected");
    fs::write(&unexpected, b"keep")?;
    let attempt = extract(root, &["--resume", "job"])?;
    assert_eq!(attempt.status.code(), Some(1), "{attempt:?}");
    fs::remove_file(unexpected)?;
    let manifest = root.join("out/manifest.json");
    let mut bytes = fs::read(&manifest)?;
    bytes.push(b' ');
    fs::write(&manifest, &bytes)?;
    rejected(&extract(root, &["--resume", "job"])?, "manifest digest");
    assert_eq!(fs::read(manifest)?, bytes);
    Ok(())
}

#[test]
fn sealed_graph_and_disposable_export_are_identical() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    let disposable = extract(
        root,
        &[
            "--jobs",
            "1",
            "--profile",
            "normal",
            "--memory-limit",
            "2GiB",
            "-o",
            "reference",
            "capture.pcap",
        ],
    )?;
    assert!(disposable.status.success(), "{disposable:?}");
    assert_eq!(
        fs::read(root.join("reference/evidence.jsonl.gz"))?,
        fs::read(root.join("out/evidence.jsonl.gz"))?
    );
    Ok(())
}

#[test]
fn resume_reconciles_either_side_of_package_rename() -> TestResult {
    use serde_json::{Value, json};
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    let path = root.join("job/status.json");
    let status: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let committed = status.get("publication").ok_or("missing publication")?;
    let other = json!({"complete":true, "manifest_sha256":"0".repeat(64)});
    for (old, staged) in [(committed, &other), (&other, committed), (&other, &other)] {
        // On restart the destination can contain either complete generation
        let running = json!({
            "generation":2, "state":"running", "reused_stages":0,
            "publication":old, "staged_publication":staged
        });
        fs::write(&path, serde_json::to_vec(&running)?)?;
        let attempt = extract(root, &["--resume", "job"])?;
        if old == &other && staged == &other {
            rejected(&attempt, "manifest digest");
        } else {
            assert!(attempt.status.success(), "{attempt:?}");
            let after: Value = serde_json::from_slice(&fs::read(&path)?)?;
            assert_eq!(after.get("publication"), Some(committed));
            assert!(after.get("staged_publication").is_none());
        }
    }
    Ok(())
}

#[test]
fn sealed_workspace_replays_without_the_native_snapshot() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let initial = fresh_capture(root, &super::support::capture_with_http_and_peer(BODY)?)?;
    assert!(initial.status.success(), "{initial:?}");
    fs::rename(root.join("out"), root.join("original"))?;
    // A sealed recovery generation owns the evidence needed for publication
    // Moving the upstream snapshot makes any attempt to restore it fail closed
    let mut moved = 0;
    for entry in fs::read_dir(root.join("job/stages/entries"))? {
        for generation in fs::read_dir(entry?.path())? {
            let path = generation?.path().join("case.graph.gz");
            if path.is_file() {
                fs::rename(path, root.join(format!("upstream-{moved}")))?;
                moved += 1;
            }
        }
    }
    assert_eq!(moved, 2);
    let resumed = extract(root, &["--resume", "job"])?;
    assert!(resumed.status.success(), "{resumed:?}");
    let original = root.join("original");
    let output = root.join("out");
    super::repeated::assert_export_outputs_match(&original, &output)?;
    let counters = super::repeated::result_counters(&output)?;
    assert_eq!(counters.candidates_examined, 0);
    assert_eq!(counters.cache_misses, 0);
    // Both primary flows and their shared cohort must bypass native workers
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json"))?)?;
    assert_eq!(
        manifest.pointer("/l2solver_result/job/memory_admission/working_sets/admitted_cases"),
        Some(&serde_json::json!(0))
    );
    Ok(())
}

#[test]
fn explicit_budget_retries_a_verified_partial_publication() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::write(root.join("capture.pcap"), capture_with_http_body(BODY)?)?;
    // PATH is empty, so requiring enrichment yields a deterministic partial
    // package without losing any of the sealed native recovery stages
    let first = extract(
        root,
        &[
            "--workspace",
            "job",
            "--require-tshark",
            "--memory-limit",
            "512MiB",
            "--jobs",
            "1",
            "capture.pcap",
            "-o",
            "out",
        ],
    )?;
    assert_eq!(first.status.code(), Some(3), "{first:?}");
    let manifest = root.join("out/manifest.json");
    let original = fs::read(&manifest)?;
    let plan = fs::read(root.join("job/plan.json"))?;
    let evidence = fs::read(root.join("out/evidence.jsonl.gz"))?;
    let reused = extract(root, &["--resume", "job"])?;
    assert_eq!(reused.status.code(), Some(3), "{reused:?}");
    assert_eq!(fs::read(&manifest)?, original);
    assert!(!String::from_utf8_lossy(&reused.stdout).contains("--refresh"));

    let retry = extract(
        root,
        &["--resume", "job", "--execution-memory-limit", "1GiB"],
    )?;
    assert_eq!(retry.status.code(), Some(3), "{retry:?}");
    let updated: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    assert_eq!(
        updated.pointer("/l2solver_result/job/memory_admission/limit_bytes"),
        Some(&serde_json::json!(1 << 30))
    );
    let status: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("job/status.json"))?)?;
    assert!(
        status
            .get("reused_stages")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|count| count > 0)
    );
    assert_eq!(fs::read(root.join("job/plan.json"))?, plan);
    assert_eq!(fs::read(root.join("out/evidence.jsonl.gz"))?, evidence);
    Ok(())
}

#[test]
fn committed_plan_alone_is_a_resumable_boundary() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let first = fresh(root)?;
    assert!(first.status.success(), "{first:?}");
    // Recreate the interval between installing the bound plan and starting work
    fs::rename(root.join("job"), root.join("previous"))?;
    fs::rename(root.join("out"), root.join("original"))?;
    fs::DirBuilder::new().mode(0o700).create(root.join("job"))?;
    fs::copy(root.join("previous/plan.json"), root.join("job/plan.json"))?;
    let resume = extract(root, &["--resume", "job"])?;
    assert!(resume.status.success(), "{resume:?}");
    let status: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("job/status.json"))?)?;
    assert_eq!(status.get("generation").ok_or("missing attempt")?, 1);
    assert_eq!(status.get("state").ok_or("missing state")?, "published");
    assert_eq!(
        fs::read(root.join("original/evidence.jsonl.gz"))?,
        fs::read(root.join("out/evidence.jsonl.gz"))?
    );
    Ok(())
}
