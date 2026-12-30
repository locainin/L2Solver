use super::super::support::{BODY, capture_with_http_body, capture_with_packet_block_drops};
use super::support::extraction_command;
use std::{error::Error, fs};

#[test]
fn identical_extraction_reuses_the_published_result() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let destination = root.join("result");
    fs::write(&capture, capture_with_http_body(BODY)?)?;
    let first = extraction_command(root, &capture, &destination).output()?;
    assert!(matches!(first.status.code(), Some(0 | 3)));
    let before = fs::read(destination.join("manifest.json"))?;
    let second = extraction_command(root, &capture, &destination).output()?;
    assert_eq!(second.status.code(), first.status.code());
    assert!(String::from_utf8_lossy(&second.stdout).contains("Reused"));
    assert_eq!(fs::read(destination.join("manifest.json"))?, before);
    Ok(())
}

#[test]
fn older_evidence_compression_policy_does_not_reuse_the_published_result()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let destination = root.join("result");
    fs::write(&capture, capture_with_http_body(BODY)?)?;
    let first = extraction_command(root, &capture, &destination).output()?;
    assert!(
        matches!(first.status.code(), Some(0 | 3)),
        "extraction failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let manifest_path = destination.join("manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let settings = manifest
        .pointer_mut("/l2solver_result/identity/settings")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("result settings are missing")?;
    assert!(settings.remove("evidence_compression_policy").is_some());
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;

    let stale = extraction_command(root, &capture, &destination).output()?;
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("policy or algorithm version differs"));
    assert!(!String::from_utf8_lossy(&stale.stdout).contains("Reused"));
    Ok(())
}

#[test]
fn older_recovery_algorithm_does_not_reuse_a_current_evidence_result() -> Result<(), Box<dyn Error>>
{
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let destination = root.join("result");
    fs::write(&capture, capture_with_http_body(BODY)?)?;
    let first = extraction_command(root, &capture, &destination).output()?;
    assert!(
        matches!(first.status.code(), Some(0 | 3)),
        "extraction failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let manifest_path = destination.join("manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let settings = manifest
        .pointer("/l2solver_result/identity/settings")
        .cloned()
        .ok_or("result settings are missing")?;
    assert_eq!(
        settings.get("evidence_encoding_version"),
        Some(&serde_json::json!(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION
        ))
    );
    assert_eq!(
        manifest.pointer("/evidence/coverage/encoding_version"),
        Some(&serde_json::json!(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION
        ))
    );
    // Only the recovery algorithm version changes in the published identity
    *manifest
        .pointer_mut("/l2solver_result/identity/algorithm_version")
        .ok_or("recovery algorithm version is missing")? = serde_json::json!(30);
    assert_eq!(
        manifest.pointer("/l2solver_result/identity/settings"),
        Some(&settings)
    );
    let stale_manifest = serde_json::to_vec(&manifest)?;
    fs::write(&manifest_path, &stale_manifest)?;

    let stale = extraction_command(root, &capture, &destination).output()?;
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("policy or algorithm version differs"));
    assert!(!String::from_utf8_lossy(&stale.stdout).contains("Reused"));
    assert_eq!(fs::read(manifest_path)?, stale_manifest);
    Ok(())
}

#[test]
fn older_evidence_encoding_remains_owned_and_refreshes_to_current_version()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    let destination = root.join("result");
    fs::write(&capture, capture_with_http_body(BODY)?)?;
    let first = extraction_command(root, &capture, &destination).output()?;
    assert!(matches!(first.status.code(), Some(0 | 3)));
    let manifest_path = destination.join("manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    *manifest
        .pointer_mut("/l2solver_result/identity/settings/evidence_encoding_version")
        .ok_or("evidence encoding setting is missing")? = serde_json::json!(5);
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    let stale = extraction_command(root, &capture, &destination).output()?;
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("policy or algorithm version differs"));
    let refreshed = extraction_command(root, &capture, &destination)
        .arg("--refresh")
        .output()?;
    assert!(
        matches!(refreshed.status.code(), Some(0 | 3)),
        "{}",
        String::from_utf8_lossy(&refreshed.stderr)
    );
    let updated: serde_json::Value = serde_json::from_slice(&fs::read(manifest_path)?)?;
    assert_eq!(
        updated.pointer("/evidence/coverage/encoding_version"),
        Some(&serde_json::json!(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION
        ))
    );
    Ok(())
}

#[test]
fn unrelated_destination_is_rejected_before_reading_a_capture() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let destination = root.join("result");
    fs::create_dir(&destination)?;
    fs::write(destination.join("keep.txt"), b"user data")?;
    let capture = root.join("invalid.pcap");
    fs::write(&capture, b"not a capture")?;
    let result = extraction_command(root, &capture, &destination).output()?;
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains("destination") || error.contains("output"),
        "{error}"
    );
    assert!(!root.join("cache").exists());
    assert_eq!(fs::read(destination.join("keep.txt"))?, b"user data");
    Ok(())
}

#[test]
fn matching_partial_extraction_returns_the_recorded_partial_status() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcapng");
    let destination = root.join("result");
    fs::write(
        &capture,
        capture_with_packet_block_drops(&capture_with_http_body(BODY)?, 7)?,
    )?;
    let first = extraction_command(root, &capture, &destination).output()?;
    assert_eq!(first.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&first.stdout).contains("source_collection"));
    let original_manifest = fs::read(destination.join("manifest.json"))?;

    let reused = extraction_command(root, &capture, &destination).output()?;

    assert_eq!(reused.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&reused.stdout).contains("Reused"));
    assert!(String::from_utf8_lossy(&reused.stdout).contains("--refresh"));
    assert_eq!(
        fs::read(destination.join("manifest.json"))?,
        original_manifest
    );
    Ok(())
}

#[test]
fn deeper_profile_reuses_the_index_and_keeps_progress_as_json() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let capture = root.join("capture.pcap");
    fs::write(&capture, capture_with_http_body(BODY)?)?;
    let normal = extraction_command(root, &capture, &root.join("normal")).output()?;
    assert!(matches!(normal.status.code(), Some(0 | 3)));

    let deep = extraction_command(root, &capture, &root.join("deep"))
        .args(["--profile", "deep", "--progress", "json"])
        .output()?;

    assert!(matches!(deep.status.code(), Some(0 | 3)));
    let mut index_reused = false;
    for line in String::from_utf8(deep.stderr)?.lines() {
        let event: serde_json::Value = serde_json::from_str(line)?;
        index_reused |= event
            .get("phases")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|phases| {
                phases.iter().any(|phase| {
                    phase.get("phase").and_then(serde_json::Value::as_str) == Some("ingestion")
                        && phase.get("state").and_then(serde_json::Value::as_str) == Some("skipped")
                })
            });
    }
    assert!(index_reused, "deep run did not report a reused index");
    Ok(())
}
