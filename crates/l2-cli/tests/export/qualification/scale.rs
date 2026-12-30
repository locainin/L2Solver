//! Reproduce the flow-count sweep with scripts/test-extraction.sh --scale

#[cfg(target_os = "linux")]
#[path = "scale/crash.rs"]
mod crash;

use super::{artifact, digest, extract, run, verify};
use crate::export::support::{
    BODY, TestResult, assert_manifest_u64s, capture_with_http_body, capture_with_http_flows,
    manifest_u64, tiny_png_with_rgb,
};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command, time::Instant};

const MEMORY_MIB: u64 = 256;

#[test]
fn fixed_budget_retains_every_body_and_packet_origin() -> TestResult {
    for count in [1_u8, 10, 100] {
        exercise(count)?;
    }
    Ok(())
}

#[test]
fn denied_refresh_preserves_a_verified_publication() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = root.path().join("original.pcap");
    let output = root.path().join("evidence");
    fs::write(&source, capture_with_http_body(BODY)?)?;
    let manifest = extract(command(&source, &output, MEMORY_MIB), &source, &output)?;
    artifact(&output, &manifest, BODY)?;
    let pin = digest(&fs::read(output.join("manifest.json"))?);

    // A budget below the initial reader allocation forces a deterministic refusal
    let mut refresh = command(&source, &output, 1);
    refresh.arg("--refresh");
    let failure = run(refresh)?;
    let error = String::from_utf8_lossy(&failure.stderr);
    assert_eq!(failure.status.code(), Some(1), "{error}");
    assert!(
        error.contains("memory") && error.contains("not published"),
        "{error}"
    );
    verify(&source, &output, &pin, 0)
}

fn command(source: &Path, output: &Path, memory_mib: u64) -> Command {
    // Keep policy and worker count fixed as the number of flows grows
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args([
            "extract",
            "--profile",
            "normal",
            "--jobs",
            "2",
            "--no-cache",
        ])
        .arg("--memory-limit")
        .arg(format!("{memory_mib}MiB"))
        .arg(source)
        .arg("-o")
        .arg(output)
        .env("XDG_CACHE_HOME", source.with_file_name("cache"))
        .env("XDG_STATE_HOME", source.with_file_name("state"));
    command
}

fn write_capture(source: &Path, count: u8) -> TestResult<Vec<Vec<u8>>> {
    let images = (0..count)
        .map(|index| tiny_png_with_rgb([index, 0x64, 0xd2]))
        .collect::<TestResult<Vec<_>>>()?;
    let flows: Vec<_> = (40_000_u16..)
        .zip(images.iter().map(Vec::as_slice))
        .collect();
    fs::write(source, capture_with_http_flows(&flows)?)?;
    Ok(images)
}

fn exercise(count: u8) -> TestResult {
    let root = tempfile::tempdir()?;
    let source = root.path().join("scale.pcap");
    let output = root.path().join("evidence");
    let images = write_capture(&source, count)?;

    let started = Instant::now();
    let manifest = extract(command(&source, &output, MEMORY_MIB), &source, &output)?;
    let n = u64::from(count);
    // The fixture uses a single IP pair, so multiple flows also form one cohort
    let cohorts = u64::from(n > 1);
    assert_eq!(
        manifest.get("export_status"),
        Some(&json!("complete")),
        "recovery incomplete with {count} flows"
    );
    assert_manifest_u64s(
        &manifest,
        &[
            ("/full_source_coverage/source/packet_records", n * 2),
            ("/full_source_coverage/analysis/complete_flows", n),
            ("/full_source_coverage/analysis/omitted_flow_records", 0),
            ("/discovery_coverage/artifacts/references_omitted", 0),
            ("/discovery_coverage/artifacts/unique_artifacts_retained", n),
            ("/discovery_coverage/recovery/flow_cases", n),
            ("/discovery_coverage/recovery/cohort_cases", cohorts),
            ("/discovery_coverage/recovery/omissions", 0),
            ("/evidence/coverage/retained_cases", n + cohorts),
            (
                "/l2solver_result/job/memory_admission/limit_bytes",
                MEMORY_MIB << 20,
            ),
        ],
    )?;
    for (index, image) in images.iter().enumerate() {
        // Each connection contributes one SYN followed by the complete POST
        let item = artifact(&output, &manifest, image)?;
        let packet = 2 * (index + 1);
        let linked = item
            .get("provenance")
            .and_then(Value::as_array)
            .ok_or("missing image provenance")?
            .iter()
            .any(|p| {
                p.get("category").and_then(Value::as_str) == Some("native_http_body")
                    && p.pointer("/node/ranges/0/packet") == Some(&json!(packet))
                    && p.pointer("/node/ranges/0/length") == Some(&json!(image.len()))
            });
        assert!(linked, "missing direct source for packet {packet}");
    }
    let memory = manifest
        .pointer("/l2solver_result/job/memory_admission")
        .ok_or("memory counters")?;
    let charged = manifest_u64(memory, "/peak_bytes")?;
    assert!((1..=MEMORY_MIB << 20).contains(&charged));
    let rss = memory
        .pointer("/system/process_peak_rss_bytes")
        .and_then(Value::as_u64);
    let evidence_bytes = manifest_u64(&manifest, "/evidence/coverage/retained_bytes")?;
    eprintln!(
        "flows={count} elapsed_ms={} peak_charged_bytes={charged} peak_rss_bytes={rss:?} evidence_bytes={evidence_bytes}",
        started.elapsed().as_millis()
    );
    Ok(())
}

#[test]
#[ignore = "host-dependent policy sweep via scripts/test-extraction.sh --memory-scale"]
fn memory_limits_preserve_the_split_archive() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let transfer = super::Transfer::new(super::Variant::Clean)?;
    let source = root.join("archive.pcap");
    fs::write(&source, &transfer.capture)?;
    let mut baseline = None;
    for limit in ["64MiB", "128MiB", "512MiB", "1GiB", "2GiB", "8GiB", "auto"] {
        let output = root.join(limit);
        let mut process = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        process
            .args([
                "extract",
                "--jobs",
                "1",
                "--no-cache",
                "--memory-limit",
                "512MiB",
                "--execution-memory-limit",
                limit,
            ])
            .arg(&source)
            .arg("-o")
            .arg(&output);
        let manifest = extract(process, &source, &output)?;
        transfer.check_intact(&output, &manifest)?;
        let evidence = fs::read(output.join("evidence.jsonl.gz"))?;
        // Compare exact ordered evidence, including negative and partial findings
        let digest = digest(&evidence);
        assert_eq!(baseline.get_or_insert_with(|| digest.clone()), &digest);
        let memory = manifest
            .pointer("/l2solver_result/job/memory_admission")
            .ok_or("memory admission missing")?;
        let peak = manifest_u64(memory, "/peak_bytes")?;
        let resolved = manifest_u64(memory, "/limit_bytes")?;
        assert!((1..=resolved).contains(&peak));
        eprintln!("policy={limit} resolved={resolved} peak={peak}");
    }
    Ok(())
}
