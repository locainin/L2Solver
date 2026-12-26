#[cfg(target_os = "linux")]
use super::super::support::install_tshark;
use super::super::support::{BODY, capture_with_http_body};
#[cfg(target_os = "linux")]
use super::support::semantic_manifest;
use super::support::{
    artifact_contents, assert_current_source_label, assert_export_outputs_match,
    assert_invocation_diagnostics, extraction_command, result_counters,
};
use std::{error::Error, fs};

#[test]
fn warm_cached_extraction_matches_cold_and_uncached_outputs() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let cold_destination = root.join("cold");
    let warm_destination = root.join("warm");
    let uncached_destination = root.join("uncached");
    fs::write(&capture, capture_with_http_body(BODY)?)?;

    let cold = extraction_command(root, &capture, &cold_destination)
        .args(["--progress", "json"])
        .output()?;
    let warm = extraction_command(root, &capture, &warm_destination)
        .args(["--progress", "json"])
        .output()?;
    let uncached = extraction_command(root, &capture, &uncached_destination)
        .args(["--no-cache", "--progress", "json"])
        .output()?;

    for result in [&cold, &warm, &uncached] {
        assert_eq!(
            result.status.code(),
            Some(0),
            "extract failed: {}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert_eq!(warm.status.code(), cold.status.code());
    assert_eq!(uncached.status.code(), cold.status.code());
    assert_invocation_diagnostics(&cold_destination, &warm_destination, &uncached_destination)?;

    assert_export_outputs_match(&cold_destination, &warm_destination)?;
    assert_export_outputs_match(&cold_destination, &uncached_destination)?;

    let cold_counters = result_counters(&cold_destination)?;
    let warm_counters = result_counters(&warm_destination)?;
    let uncached_counters = result_counters(&uncached_destination)?;
    assert_eq!(cold_counters.ingestion_state, "completed");
    assert_eq!(warm_counters.ingestion_state, "skipped");
    assert_eq!(uncached_counters.ingestion_state, "completed");
    assert!(
        cold_counters.cache_misses > 0,
        "cold run did not write cache work"
    );
    assert!(
        cold_counters.candidates_examined > 0,
        "cold run did no recovery work"
    );
    assert!(warm_counters.cache_hits > cold_counters.cache_hits);
    assert!(
        warm_counters.candidates_examined < cold_counters.candidates_examined,
        "warm run did not skip completed recovery work"
    );
    assert_eq!(uncached_counters.cache_hits, 0);
    assert_eq!(uncached_counters.cache_misses, 0);
    assert_eq!(
        uncached_counters.candidates_examined, cold_counters.candidates_examined,
        "no-cache run should recompute the same recovery candidates"
    );
    assert_eq!(fs::read(&capture)?, capture_with_http_body(BODY)?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cache_containment_receipts() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let cold_destination = root.join("cold");
    let warm_destination = root.join("warm");
    let tshark = install_tshark(root, "")?;
    fs::write(&capture, capture_with_http_body(BODY)?)?;

    for destination in [&cold_destination, &warm_destination] {
        let output = extraction_command(root, &capture, destination)
            .env("PATH", &tshark)
            .arg("--require-tshark")
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(destination.join("summary.txt")).unwrap_or_default()
        );
    }
    assert_export_outputs_match(&cold_destination, &warm_destination)?;

    let manifest_path = warm_destination.join("manifest.json");
    let original = fs::read(&manifest_path)?;
    for (path, invalid) in [
        ("/tshark/containment", serde_json::Value::Null),
        ("/tshark/containment/usage", serde_json::Value::Null),
        (
            "/tshark/containment/usage/memory_peak_bytes",
            serde_json::Value::Null,
        ),
        (
            "/tshark/containment/usage/memory_events",
            serde_json::Value::Null,
        ),
        (
            "/tshark/containment/usage/tasks_peak",
            serde_json::json!(17),
        ),
        (
            "/tshark/containment/usage/memory_peak_bytes",
            serde_json::json!(129 * 1024 * 1024),
        ),
        (
            "/tshark/containment/usage/memory_events/oom",
            serde_json::json!(1),
        ),
        (
            "/tshark/containment/usage/tasks_max_events",
            serde_json::json!(1),
        ),
        (
            "/tshark/containment/usage/observed_while_frozen",
            serde_json::json!(false),
        ),
        (
            "/tshark/containment/effective_memory_max_bytes",
            serde_json::json!(129 * 1024 * 1024),
        ),
        (
            "/tshark/containment/memory_max_bytes",
            serde_json::json!(127 * 1024 * 1024),
        ),
    ] {
        let mut modified: serde_json::Value = serde_json::from_slice(&original)?;
        *modified
            .pointer_mut(path)
            .ok_or("receipt field is missing")? = invalid;
        fs::write(&manifest_path, serde_json::to_vec(&modified)?)?;
        assert!(
            semantic_manifest(&warm_destination).is_err(),
            "accepted {path}"
        );
    }
    Ok(())
}

#[test]
fn moved_and_copied_capture_cache_reuse_matches_uncached_origins() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let original = root.join("original.pcap");
    let moved = root.join("moved.pcap");
    let copied = root.join("copied.pcap");
    let later_copy = root.join("later-copy.pcap");
    let cold_destination = root.join("cold");
    let moved_destination = root.join("moved");
    let moved_uncached_destination = root.join("moved-uncached");
    let warm_destination = root.join("warm");
    let uncached_destination = root.join("uncached");
    let later_destination = root.join("later");
    let later_uncached_destination = root.join("later-uncached");
    fs::write(&original, capture_with_http_body(BODY)?)?;
    let cold = extraction_command(root, &original, &cold_destination).output()?;
    fs::rename(&original, &moved)?;
    fs::copy(&moved, &copied)?;
    fs::copy(&moved, &later_copy)?;

    let moved_warm = extraction_command(root, &moved, &moved_destination).output()?;
    let moved_uncached = extraction_command(root, &moved, &moved_uncached_destination)
        .arg("--no-cache")
        .output()?;
    let warm = extraction_command(root, &copied, &warm_destination).output()?;
    let uncached = extraction_command(root, &copied, &uncached_destination)
        .arg("--no-cache")
        .output()?;
    let later = extraction_command(root, &later_copy, &later_destination).output()?;
    let later_uncached = extraction_command(root, &later_copy, &later_uncached_destination)
        .arg("--no-cache")
        .output()?;

    for result in [
        &cold,
        &moved_warm,
        &moved_uncached,
        &warm,
        &uncached,
        &later,
        &later_uncached,
    ] {
        assert_eq!(
            result.status.code(),
            Some(0),
            "extract failed: {}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    assert_current_source_label(&moved_destination, "moved.pcap")?;
    assert_current_source_label(&warm_destination, "copied.pcap")?;
    assert_current_source_label(&later_destination, "later-copy.pcap")?;
    assert_export_outputs_match(&moved_destination, &moved_uncached_destination)?;
    assert_export_outputs_match(&warm_destination, &uncached_destination)?;
    assert_export_outputs_match(&later_destination, &later_uncached_destination)?;
    assert_eq!(
        artifact_contents(&cold_destination)?,
        artifact_contents(&moved_destination)?
    );
    assert_eq!(
        artifact_contents(&cold_destination)?,
        artifact_contents(&warm_destination)?
    );
    assert_eq!(
        artifact_contents(&cold_destination)?,
        artifact_contents(&later_destination)?
    );
    let cold_counters = result_counters(&cold_destination)?;
    for destination in [&moved_destination, &warm_destination, &later_destination] {
        let counters = result_counters(destination)?;
        assert!(
            counters.cache_hits > cold_counters.cache_hits,
            "copied capture did not reuse cached work"
        );
        assert!(
            counters.candidates_examined < cold_counters.candidates_examined,
            "copied capture repeated completed recovery work"
        );
    }
    Ok(())
}
