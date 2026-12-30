//! Interrupt an actual CLI process after it has published recovery stages

use super::{TestResult, artifact, command, extract, write_capture};
use serde_json::Value;
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

fn wait_for_graphs(job: &Path, child: &mut Child) -> TestResult {
    let entries = job.join("stages/entries");
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(90) {
        if let Some(status) = child.try_wait()? {
            return Err(format!("extraction exited before interruption ({status})").into());
        }
        if entries.try_exists()? {
            let mut graphs = 0;
            for key in fs::read_dir(&entries)? {
                for generation in fs::read_dir(key?.path())? {
                    if generation?.path().join("case.sqlite").is_file() {
                        graphs += 1;
                    }
                    // Wait beyond the first two workers' in-flight writes
                    if graphs >= 4 {
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err("timed out waiting for workspace graphs".into())
}

#[test]
#[ignore = "process termination qualification via scripts/test-extraction.sh --workspace-crash"]
fn killed_extraction_matches_uninterrupted_run() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let source = root.join("input.pcap");
    let job = root.join("job");
    let output = root.join("out");
    let reference = root.join("reference");
    let images = write_capture(&source, 100)?;
    let mut child = command(&source, &output, 512)
        .arg("--workspace")
        .arg(&job)
        .env("PATH", "")
        .args(["--progress", "never"])
        .spawn()?;
    // Reap the process even if observing the workspace failed
    let ready = wait_for_graphs(&job, &mut child);
    let killed = child.kill();
    let exit = child.wait()?;
    ready?;
    killed?;
    assert_eq!(exit.signal(), Some(nix::libc::SIGKILL));
    assert!(!output.exists());

    let mut resume = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    resume
        .args(["extract", "--resume"])
        .arg(&job)
        .args(["--jobs", "1"]);
    let actual = extract(resume, &source, &output)?;
    let status: Value = serde_json::from_slice(&fs::read(job.join("status.json"))?)?;
    assert_eq!(status.get("generation").and_then(Value::as_u64), Some(2));
    assert!(
        status
            .get("reused_stages")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
    );

    // Both runs must pin the same all-Cases retention policy
    let mut uninterrupted = command(&source, &reference, 512);
    uninterrupted
        .arg("--workspace")
        .arg(root.join("reference-job"));
    let expected = extract(uninterrupted, &source, &reference)?;
    assert_eq!(
        actual.get("export_status").and_then(Value::as_str),
        Some("complete")
    );
    for key in ["artifacts", "discovery_coverage", "evidence"] {
        assert!(
            actual.get(key).is_some() && actual.get(key) == expected.get(key),
            "{key} changed"
        );
    }
    assert_eq!(
        super::super::digest(&fs::read(output.join("evidence.jsonl.gz"))?),
        super::super::digest(&fs::read(reference.join("evidence.jsonl.gz"))?)
    );
    for image in &images {
        artifact(&output, &actual, image)?;
    }
    Ok(())
}
