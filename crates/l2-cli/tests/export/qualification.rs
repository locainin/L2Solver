//! End-to-end recovery against known captures generated independently of the extractor

#[path = "qualification/captures.rs"]
mod captures;
#[path = "qualification/fixture.rs"]
mod fixture;
#[path = "qualification/scale.rs"]
mod scale;

use super::{
    artifacts::decode_evidence_sidecar,
    repeated::{extraction_command, result_counters},
    support::{TestResult, assert_manifest_u64s},
};
use fixture::{Transfer, Variant};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

#[test]
fn split_archive_and_origins_survive_worker_and_cache_changes() -> TestResult {
    let transfer = Transfer::new(Variant::Clean)?;
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let capture = root.join("split.pcap");
    fs::write(&capture, &transfer.capture)?;
    let mut baseline = None;
    for (name, jobs) in [
        ("cold", "1"),
        ("warm", "3"),
        ("uncached", "3"),
        ("workspace", "2"),
    ] {
        let output = root.join(name);
        let mut command = extraction_command(root, &capture, &output);
        command.args(["--jobs", jobs]);
        if name == "workspace" {
            command.arg("--workspace").arg(root.join("job"));
        } else if name == "uncached" {
            command.arg("--no-cache");
        }
        let manifest = extract(command, &capture, &output)?;
        transfer.check_intact(&output, &manifest)?;
        let counters = result_counters(&output)?;
        match name {
            "cold" | "workspace" => assert!(counters.cache_misses > 0),
            "warm" => assert!(counters.cache_hits > 0),
            _ => assert_eq!((counters.cache_hits, counters.cache_misses), (0, 0)),
        }
        // Compare canonical evidence and origins independently of compression and job telemetry
        let (_, _, evidence) = decode_evidence_sidecar(&output)?;
        // File-backed plans share the same retention contract with and without a job
        let discovery = manifest
            .get("discovery_coverage")
            .ok_or("missing coverage")?
            .clone();
        for path in ["/limits/evidence_bytes", "/evidence/budget_bytes"] {
            assert_eq!(
                discovery.pointer(path).and_then(Value::as_u64),
                Some(u64::MAX)
            );
        }
        let findings = (
            manifest
                .get("artifacts")
                .ok_or("missing artifacts")?
                .clone(),
            discovery,
            digest(&evidence),
        );
        if let Some(expected) = &baseline {
            assert!(expected == &findings, "recovery changed on {name}");
        } else {
            baseline = Some(findings);
        }
    }
    assert_eq!(fs::read(capture)?, transfer.capture);
    Ok(())
}

#[test]
fn zip_summary_groups_prefixes_and_warns_on_member_crc_failure() -> TestResult {
    use super::support::{capture_with_http_body, stored_archive};

    let content = b"unaltered member contents";
    let mut zip = stored_archive(&[("entry.bin", content)])?;
    for corrupt in [false, true] {
        if corrupt {
            // Change only the stored data, preserving both CRC fields and the directory
            let offset = zip
                .windows(content.len())
                .position(|bytes| bytes == content)
                .ok_or("member")?;
            *zip.get_mut(offset).ok_or("member start")? ^= 1;
        }
        let root = tempfile::tempdir()?;
        let capture = root.path().join("sample.pcap");
        let output = root.path().join("out");
        let bytes = capture_with_http_body(&zip)?;
        let start = bytes
            .windows(5)
            .position(|part| part == b"POST ")
            .ok_or("HTTP")?;
        let wire = bytes.get(start..).ok_or("complete run")?;
        fs::write(&capture, &bytes)?;
        let command = extraction_command(root.path(), &capture, &output);
        let manifest = extract(command, &capture, &output)?;
        let summary = fs::read_to_string(output.join("summary.txt"))?;
        for input in [wire, zip.as_slice()] {
            let name = artifact(&output, &manifest, input)?
                .get("file")
                .and_then(Value::as_str)
                .ok_or("file")?;
            assert!(summary.contains(&format!("{name} (prefix {} bytes", input.len() - zip.len())));
        }
        assert_eq!(
            summary
                .matches(&format!("ZIP payload SHA-256 {}", digest(&zip)))
                .count(),
            1
        );
        assert_eq!(
            summary.contains("ZIP payload group(s) have failed or unchecked members"),
            corrupt
        );
        if corrupt {
            assert!(
                summary.contains("WARNING: 0 verified, 1 failed (1 CRC mismatch), 0 unchecked")
            );
        } else {
            assert!(summary.contains("1 verified, 0 failed (0 CRC mismatch), 0 unchecked"));
        }
    }
    Ok(())
}

#[test]
fn retransmission_retains_both_observations_without_duplicating_files() -> TestResult {
    let transfer = Transfer::new(Variant::Repeated)?;
    let root = tempfile::tempdir()?;
    let (directory, manifest) = transfer.extract(root.path())?;
    transfer.check_intact(&directory, &manifest)?;
    transfer.check_coverage(&directory, 0, 0)
}

#[test]
fn missing_and_conflicting_bytes_do_not_bridge_an_archive() -> TestResult {
    for variant in [Variant::Missing, Variant::Conflict] {
        let transfer = Transfer::new(variant)?;
        let root = tempfile::tempdir()?;
        let (directory, manifest) = transfer.extract(root.path())?;
        transfer.check_damaged(&directory, &manifest)?;
        let missing = if variant == Variant::Missing {
            transfer.middle_len
        } else {
            0
        };
        transfer.check_coverage(
            &directory,
            missing,
            usize::from(variant == Variant::Conflict),
        )?;
    }
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    l2_core::hex::encode_hex(&Sha256::digest(bytes))
}

fn run(mut command: Command) -> TestResult<Output> {
    Ok(command
        .env("PATH", "")
        .args(["--progress", "never"])
        .output()?)
}

fn extract(command: Command, capture: &Path, output: &Path) -> TestResult<Value> {
    let result = run(command)?;
    let status = result.status.code().ok_or("extract was interrupted")?;
    assert!(
        matches!(status, 0 | 3),
        "extract failed with {} — {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    check_extraction(capture, output, status)
}

fn check_extraction(capture: &Path, output: &Path, status: i32) -> TestResult<Value> {
    let bytes = fs::read(output.join("manifest.json"))?;
    verify(capture, output, &digest(&bytes), status)?;
    let manifest: Value = serde_json::from_slice(&bytes)?;
    assert_manifest_u64s(
        &manifest,
        &[
            ("/evidence/coverage/omitted_cases", 0),
            ("/discovery_coverage/recovery/memory_limited_cases", 0),
            (
                "/discovery_coverage/recovery/unexamined_frame_occurrences",
                0,
            ),
        ],
    )?;
    Ok(manifest)
}

fn verify(capture: &Path, output: &Path, pin: &str, expected_status: i32) -> TestResult {
    let verified = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("verify-extract")
        .arg(output)
        .arg("--source")
        .arg(capture)
        .args(["--json", "--manifest-sha256", pin])
        .env("PATH", "")
        .output()?;
    assert_eq!(
        verified.status.code(),
        Some(expected_status),
        "verify-extract disagreed — {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let verdict: Value = serde_json::from_slice(&verified.stdout)?;
    assert_eq!(verdict.get("source_verified"), Some(&json!(true)));
    assert_eq!(verdict.get("output_hashes_complete"), Some(&json!(true)));
    assert_eq!(verdict.get("recovery_ledger_verified"), Some(&json!(true)));
    assert_eq!(
        verdict.get("task_dispositions_verified"),
        Some(&json!(true))
    );
    assert_eq!(verdict.get("exact_frame_coverage"), Some(&json!(true)));
    assert_eq!(verdict.get("manifest_sha256"), Some(&json!(pin)));
    assert_eq!(
        verdict.get("source_sha256"),
        Some(&json!(digest(&fs::read(capture)?)))
    );
    Ok(())
}

impl Transfer {
    fn extract(&self, root: &Path) -> TestResult<(std::path::PathBuf, Value)> {
        let capture = root.join("transfer.pcap");
        let destination = root.join("result");
        fs::write(&capture, &self.capture)?;
        let mut command = extraction_command(root, &capture, &destination);
        command.arg("--no-cache");
        let manifest = extract(command, &capture, &destination)?;
        Ok((destination, manifest))
    }

    fn check_coverage(&self, output: &Path, missing: usize, conflicting: usize) -> TestResult {
        let (_, _, decoded) = decode_evidence_sidecar(output)?;
        // The same direction is published in its own flow and in the paired cohort
        let mut scopes = Vec::new();
        for line in std::str::from_utf8(&decoded)?.lines() {
            let record: Value = serde_json::from_str(line)?;
            for node in record
                .get("nodes")
                .and_then(Value::as_array)
                .ok_or("nodes")?
            {
                if node.get("kind").and_then(Value::as_str) != Some("tcp_direction") {
                    continue;
                }
                let coverage = node.pointer("/details/coverage").ok_or("stream coverage")?;
                if coverage.get("length") == Some(&json!(self.stream_len)) {
                    scopes.push(
                        record
                            .pointer("/scope/kind")
                            .and_then(Value::as_str)
                            .ok_or("case scope")?
                            .to_owned(),
                    );
                    assert_eq!(coverage.get("missing"), Some(&json!(missing)));
                    assert_eq!(coverage.get("conflicting"), Some(&json!(conflicting)));
                    assert_eq!(
                        coverage.get("observed"),
                        Some(&json!(self.stream_len - missing - conflicting))
                    );
                    assert_eq!(coverage.get("omitted"), Some(&json!(0)));
                }
            }
        }
        scopes.sort_unstable();
        assert_eq!(scopes, ["cohort", "flow"]);
        Ok(())
    }
}

fn artifact<'a>(output: &Path, manifest: &'a Value, expected: &[u8]) -> TestResult<&'a Value> {
    let hash = digest(expected);
    let mut matching = files(manifest)?
        .iter()
        .filter(|item| item.get("sha256").and_then(Value::as_str) == Some(hash.as_str()));
    let item = matching
        .next()
        .ok_or_else(|| format!("missing expected digest {hash}"))?;
    assert!(
        matching.next().is_none(),
        "duplicate publication for {hash}"
    );
    let file = item
        .get("file")
        .and_then(Value::as_str)
        .ok_or("artifact file")?;
    assert_eq!(fs::read(output.join(file))?, expected);
    assert_eq!(item.get("byte_length"), Some(&json!(expected.len())));
    Ok(item)
}

fn files(manifest: &Value) -> TestResult<&[Value]> {
    Ok(manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("artifacts")?)
}

#[test]
fn fast_native_http_keeps_the_body_and_records_framing_policy() -> TestResult {
    use super::support::{BODY, capture_with_http_body};
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("message.pcap");
    fs::write(&source, capture_with_http_body(BODY)?)?;
    for profile in ["fast", "normal"] {
        let path = temp.path().join(profile);
        let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        command
            .args(["extract", "--profile", profile, "--no-cache"])
            .arg(&source)
            .arg("-o")
            .arg(&path);
        let manifest = extract(command, &source, &path)?;
        artifact(&path, &manifest, BODY)?;
        let (_, _, raw) = decode_evidence_sidecar(&path)?;
        assert_eq!(
            std::str::from_utf8(&raw)?.contains("fast_native_http"),
            profile == "fast"
        );
    }
    Ok(())
}
