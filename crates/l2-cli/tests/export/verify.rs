//! Exercise independent verification through the installed command boundary

use super::support::*;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn verify(directory: &Path, arguments: &[&str]) -> TestResult<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("verify-extract")
        .arg(directory)
        .args(arguments)
        .env("PATH", "")
        .output()?)
}

fn rejected(output: &Output, expected: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "{output:?}"
    );
}

fn extract() -> TestResult<Run> {
    let run = Run::missing_tshark(
        "capture.pcap",
        &capture_with_http_body(BODY)?,
        &["--no-cache"],
    )?;
    run.assert_code(0);
    Ok(run)
}

#[test]
fn file_extraction_streams_every_case_without_a_workspace() -> TestResult {
    let run = extract()?;
    let manifest = run.manifest()?;
    assert_eq!(
        manifest.pointer("/l2solver_result/identity/settings/evidence_retention"),
        Some(&json!("all_cases"))
    );
    assert_eq!(
        manifest.pointer("/l2solver_result/identity/source/kind"),
        Some(&json!("sha256"))
    );
    assert_eq!(
        manifest.pointer("/evidence/coverage/budget_bytes"),
        Some(&json!(u64::MAX))
    );
    let summary = fs::read_to_string(run.dest.join("summary.txt"))?;
    assert!(summary.contains("streaming all Cases"));
    assert_eq!(
        manifest.pointer("/evidence/coverage/omitted_cases"),
        Some(&json!(0))
    );
    Ok(())
}

#[test]
fn verifies_copied_package_without_capture() -> TestResult {
    let copy = tempfile::tempdir()?;
    let run = extract()?;
    for entry in fs::read_dir(&run.dest)? {
        let entry = entry?;
        fs::copy(entry.path(), copy.path().join(entry.file_name()))?;
    }
    drop(run);
    let digest = l2_workbench::sha256(&fs::read(copy.path().join("manifest.json"))?);
    let output = verify(copy.path(), &["--json", "--manifest-sha256", &digest])?;
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result.get("manifest_sha256"), Some(&json!(digest)));
    assert_eq!(result.get("artifacts"), Some(&json!(1)));
    assert_eq!(result.get("recovery_ledger_verified"), Some(&json!(true)));
    assert_eq!(result.get("retained_cases"), Some(&json!(1)));
    assert_eq!(result.get("source_verified"), Some(&json!(false)));
    assert_eq!(result.get("export_status"), Some(&json!("complete")));
    rejected(
        &verify(copy.path(), &["--manifest-sha256", &"0".repeat(64)])?,
        "manifest SHA-256",
    );
    Ok(())
}

#[test]
fn rejects_changed_artifact_and_summary() -> TestResult {
    let run = extract()?;
    let artifact = run.single_artifact()?;
    fs::write(&artifact, vec![0; BODY.len()])?;
    rejected(&verify(&run.dest, &[])?, "changed after publication");
    fs::write(&artifact, BODY)?;
    fs::write(run.dest.join("summary.txt"), vec![0; run.summary()?.len()])?;
    rejected(&verify(&run.dest, &[])?, "summary.txt");
    Ok(())
}

#[test]
fn checks_explicit_source_even_for_partial_export() -> TestResult {
    let run = Run::missing_tshark(
        "capture.pcap",
        &capture_with_http_body(BODY)?,
        &["--no-cache", "--require-tshark"],
    )?;
    run.assert_code(3);
    let source = run.dest.with_file_name("capture.pcap");
    let args = ["--source", source.to_str().ok_or("source")?, "--json"];
    let output = verify(&run.dest, &args)?;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result.get("export_status"), Some(&json!("partial")));
    assert_eq!(result.get("source_verified"), Some(&json!(true)));
    fs::write(&source, vec![0; fs::read(&source)?.len()])?;
    rejected(&verify(&run.dest, &args)?, "source");
    Ok(())
}

fn set(manifest: &mut Value, pointer: &str, value: Value) -> TestResult {
    *manifest
        .pointer_mut(pointer)
        .ok_or_else(|| format!("missing {pointer}"))? = value;
    Ok(())
}

fn save(run: &Run, manifest: &Value) -> TestResult {
    fs::write(
        run.dest.join("manifest.json"),
        serde_json::to_vec(manifest)?,
    )?;
    Ok(())
}

#[test]
fn rejects_conflicting_coverage_and_dangling_case() -> TestResult {
    let run = extract()?;
    let original = run.manifest()?;
    for (pointer, value, message) in [
        ("/evidence/coverage/selected_cases", json!(0), "coverage"),
        (
            "/discovery_coverage/recovery/flow_cases_with_incomplete_application",
            json!(1),
            "coverage",
        ),
        (
            "/discovery_coverage/recovery/unexamined_frame_occurrences",
            json!(2),
            "coverage",
        ),
        (
            "/discovery_coverage/recovery/cohort_cases_with_non_exhaustive_search",
            json!(999),
            "coverage",
        ),
        (
            "/discovery_coverage/artifacts/artifact_bytes_retained",
            json!(0),
            "artifact",
        ),
        (
            "/discovery_coverage/artifacts/references_selected",
            json!(0),
            "artifact",
        ),
        (
            "/discovery_coverage/artifacts/same_origin_references_suppressed",
            json!(u64::MAX),
            "artifact",
        ),
        (
            "/discovery_coverage/artifacts/duplicate_byte_references_grouped",
            json!(u64::MAX),
            "artifact",
        ),
        (
            "/artifacts/0/provenance/0/case_id",
            json!(format!("case-{}", "0".repeat(64))),
            "Case",
        ),
        ("/evidence/encoding", json!("plain"), "encoding"),
        ("/l2solver_result", Value::Null, "receipt"),
    ] {
        let mut manifest = original.clone();
        set(&mut manifest, pointer, value)?;
        save(&run, &manifest)?;
        rejected(&verify(&run.dest, &[])?, message);
    }
    Ok(())
}

// Recompute the enclosing file stamp to exercise the evidence decoder independently
fn replace_sidecar(run: &Run, manifest: &mut Value, bytes: &[u8], raw_len: usize) -> TestResult {
    fs::write(run.dest.join("evidence.jsonl.gz"), bytes)?;
    let stamp = manifest
        .pointer_mut("/l2solver_result/output_files")
        .and_then(Value::as_array_mut)
        .ok_or("stamp array")?
        .iter_mut()
        .find(|item| item.get("file").and_then(Value::as_str) == Some("evidence.jsonl.gz"))
        .ok_or("sidecar stamp")?;
    set(stamp, "/byte_length", json!(bytes.len()))?;
    set(stamp, "/sha256", json!(l2_workbench::sha256(bytes)))?;
    for path in ["/evidence/coverage", "/discovery_coverage/evidence"] {
        set(
            manifest,
            &format!("{path}/retained_bytes"),
            json!(bytes.len()),
        )?;
        set(
            manifest,
            &format!("{path}/raw_retained_bytes"),
            json!(raw_len),
        )?;
    }
    save(run, manifest)
}

fn compress(raw: &[u8]) -> TestResult<Vec<u8>> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(raw)?;
    Ok(encoder.finish()?)
}

#[test]
fn rejects_restamped_truncation_and_graph_changes() -> TestResult {
    let run = extract()?;
    let mut manifest = run.manifest()?;
    let (mut gzip, mut raw, _) = super::artifacts::decode_evidence_sidecar(&run.dest)?;
    gzip.pop();
    replace_sidecar(&run, &mut manifest, &gzip, raw.len())?;
    rejected(&verify(&run.dest, &[])?, "evidence");
    let end = raw.strip_suffix(b"{\"record\":\"end\"}\n").ok_or("end")?;
    replace_sidecar(&run, &mut manifest, &compress(end)?, end.len())?;
    rejected(&verify(&run.dest, &[])?, "evidence");
    let offset = raw
        .windows(5)
        .position(|part| part == b"case-")
        .ok_or("id")?
        + 5;
    let byte = raw.get_mut(offset).ok_or("digest")?;
    *byte = if *byte == b'0' { b'1' } else { b'0' };
    replace_sidecar(&run, &mut manifest, &compress(&raw)?, raw.len())?;
    rejected(&verify(&run.dest, &[])?, "identity");
    Ok(())
}

#[test]
fn accepts_legacy_gzip_and_checks_case_count() -> TestResult {
    let run = extract()?;
    let mut manifest = run.manifest()?;
    let (_, _, canonical) = super::artifacts::decode_evidence_sidecar(&run.dest)?;
    for pointer in [
        "/evidence/coverage/encoding_version",
        "/discovery_coverage/evidence/encoding_version",
        "/l2solver_result/identity/settings/evidence_encoding_version",
    ] {
        set(&mut manifest, pointer, json!(2))?;
    }
    replace_sidecar(&run, &mut manifest, &compress(&canonical)?, canonical.len())?;
    let output = verify(&run.dest, &[])?;
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Verified"));
    replace_sidecar(&run, &mut manifest, &compress(&[])?, 0)?;
    rejected(&verify(&run.dest, &[])?, "evidence");
    Ok(())
}

#[test]
fn rejects_linked_artifact() -> TestResult {
    let run = extract()?;
    let artifact = run.single_artifact()?;
    let outside = run.dest.with_file_name("outside");
    fs::rename(&artifact, &outside)?;
    std::os::unix::fs::symlink(outside, artifact)?;
    rejected(&verify(&run.dest, &[])?, "unsafe");
    Ok(())
}

#[test]
fn checks_receiptless_stdin_bytes_without_claiming_full_integrity() -> TestResult {
    let empty = tempfile::tempdir()?;
    let run = Run::stdin(
        &capture_with_http_body(BODY)?,
        empty.path(),
        &["--no-cache"],
    )?;
    run.assert_code(0);
    let output = verify(&run.dest, &["--json"])?;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("output_hashes_complete"), Some(&json!(false)));
    fs::write(run.single_artifact()?, vec![1; BODY.len()])?;
    rejected(&verify(&run.dest, &[])?, "artifact SHA-256");
    Ok(())
}

#[test]
fn checks_zero_case_member_and_unknown_version() -> TestResult {
    let run = Run::missing_tshark("empty.pcap", &empty_capture(), &["--no-cache"])?;
    run.assert_code(0);
    let output = verify(&run.dest, &[])?;
    assert!(output.status.success(), "{output:?}");
    let mut manifest = run.manifest()?;
    for pointer in [
        "/evidence/coverage/encoding_version",
        "/discovery_coverage/evidence/encoding_version",
        "/l2solver_result/identity/settings/evidence_encoding_version",
    ] {
        set(&mut manifest, pointer, json!(100))?;
    }
    save(&run, &manifest)?;
    rejected(&verify(&run.dest, &[])?, "unsupported");
    Ok(())
}

#[test]
fn rejects_missing_gzip_member_even_when_no_cases_were_selected() -> TestResult {
    let run = Run::missing_tshark("empty.pcap", &empty_capture(), &["--no-cache"])?;
    let mut manifest = run.manifest()?;
    replace_sidecar(&run, &mut manifest, &[], 0)?;
    rejected(&verify(&run.dest, &[])?, "evidence");
    Ok(())
}

#[test]
fn accepts_uncompressed_legacy_evidence_and_requires_final_newline() -> TestResult {
    let run = extract()?;
    let mut manifest = run.manifest()?;
    let (_, _, mut canonical) = super::artifacts::decode_evidence_sidecar(&run.dest)?;
    fs::remove_file(run.dest.join("evidence.jsonl.gz"))?;
    let evidence = manifest
        .get_mut("evidence")
        .and_then(Value::as_object_mut)
        .ok_or("evidence")?;
    evidence.remove("encoding");
    set(&mut manifest, "/evidence/file", json!("evidence.jsonl"))?;
    set(
        &mut manifest,
        "/l2solver_result/identity/settings/evidence_encoding_version",
        json!(2),
    )?;
    for path in ["/evidence/coverage", "/discovery_coverage/evidence"] {
        let counts = manifest
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .ok_or("counts")?;
        for key in [
            "encoding_version",
            "raw_retained_bytes",
            "raw_omitted_bytes",
        ] {
            counts.remove(key);
        }
    }
    for valid in [true, false] {
        if !valid {
            canonical.pop();
        }
        fs::write(run.dest.join("evidence.jsonl"), &canonical)?;
        let stamp = manifest
            .pointer_mut("/l2solver_result/output_files")
            .and_then(Value::as_array_mut)
            .ok_or("stamp array")?
            .iter_mut()
            .find(|item| {
                item.get("file")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name.starts_with("evidence."))
            })
            .ok_or("sidecar stamp")?;
        set(stamp, "/file", json!("evidence.jsonl"))?;
        set(stamp, "/byte_length", json!(canonical.len()))?;
        set(stamp, "/sha256", json!(l2_workbench::sha256(&canonical)))?;
        for path in ["/evidence/coverage", "/discovery_coverage/evidence"] {
            set(
                &mut manifest,
                &format!("{path}/retained_bytes"),
                json!(canonical.len()),
            )?;
        }
        save(&run, &manifest)?;
        let output = verify(&run.dest, &[])?;
        if valid {
            assert!(output.status.success(), "{output:?}");
        } else {
            rejected(&output, "incomplete legacy Case");
        }
    }
    Ok(())
}

#[test]
fn rejects_wrong_logical_length_and_missing_whole_cases() -> TestResult {
    let capture = capture_with_http_flows(&[(40_000, BODY), (40_001, BODY)])?;
    let run = Run::missing_tshark("cases.pcap", &capture, &["--no-cache"])?;
    let mut manifest = run.manifest()?;
    let original = verify(&run.dest, &[])?;
    assert_eq!(
        original.status.code(),
        run.output.status.code(),
        "{original:?}"
    );
    let (gzip, raw, _) = super::artifacts::decode_evidence_sidecar(&run.dest)?;
    replace_sidecar(&run, &mut manifest, &gzip, raw.len() + 1)?;
    rejected(&verify(&run.dest, &[])?, "logical length");
    let end = b"{\"record\":\"end\"}\n";
    let length = raw
        .windows(end.len())
        .position(|part| part == end)
        .ok_or("end")?
        + end.len();
    let first = raw.get(..length).ok_or("case")?;
    replace_sidecar(&run, &mut manifest, &compress(first)?, first.len())?;
    rejected(&verify(&run.dest, &[])?, "retained Case count");
    Ok(())
}

#[test]
fn partial_export_cannot_invent_unfinished_frames() -> TestResult {
    let run = Run::missing_tshark(
        "capture.pcap",
        &capture_with_http_body(BODY)?,
        &["--no-cache", "--require-tshark"],
    )?;
    run.assert_code(3);
    let original = run.manifest()?;
    for field in [
        "unexamined_frame_occurrences",
        "inconclusive_frame_transforms",
    ] {
        let mut manifest = original.clone();
        set(
            &mut manifest,
            &format!("/discovery_coverage/recovery/{field}"),
            json!(1),
        )?;
        save(&run, &manifest)?;
        rejected(&verify(&run.dest, &[])?, "frame coverage");
    }
    Ok(())
}

#[path = "verify/paged.rs"]
mod paged;

#[test]
fn rejects_missing_artifact_nodes_in_a_retained_case() -> TestResult {
    let run = extract()?;
    let original = run.manifest()?;
    for (field, value) in [
        ("selected_node_id", 0),
        ("validation_node_id", u64::MAX),
        ("extension_node_id", u64::MAX),
    ] {
        let mut manifest = original.clone();
        manifest
            .pointer_mut("/artifacts/0/provenance/0")
            .and_then(Value::as_object_mut)
            .ok_or("artifact origin")?
            .insert(field.into(), json!(value));
        save(&run, &manifest)?;
        rejected(&verify(&run.dest, &[])?, "Case node");
    }
    Ok(())
}

#[test]
fn verifies_workspace_identity_against_source_and_manifest() -> TestResult {
    let root = tempfile::tempdir()?;
    let workspace = root.path().join("job");
    let capture = capture_with_http_body(BODY)?;
    let run = Run::missing_tshark(
        "capture.pcap",
        &capture,
        &[
            "--no-cache",
            "--workspace",
            workspace.to_str().ok_or("workspace")?,
        ],
    )?;
    run.assert_code(0);
    let mut manifest = run.manifest()?;
    assert_eq!(
        manifest.pointer("/l2solver_result/identity/settings/evidence_retention"),
        Some(&json!("all_cases"))
    );
    assert_eq!(
        manifest.pointer("/evidence/coverage/budget_bytes"),
        Some(&json!(u64::MAX))
    );
    let summary = fs::read_to_string(run.dest.join("summary.txt"))?;
    assert!(summary.contains("streaming all Cases"));
    assert!(!summary.contains(&u64::MAX.to_string()));
    assert_eq!(
        manifest.pointer("/l2solver_result/identity/source"),
        Some(&json!({
            "kind":"sha256","value":l2_workbench::sha256(&capture)
        }))
    );
    let source = run.dest.with_file_name("capture.pcap");
    let output = verify(
        &run.dest,
        &["--source", source.to_str().ok_or("source")?, "--json"],
    )?;
    assert!(output.status.success(), "{output:?}");
    // A consistent pair of altered budgets still disagrees with the pinned plan
    let mut changed = manifest.clone();
    for pointer in [
        "/evidence/coverage/budget_bytes",
        "/discovery_coverage/evidence/budget_bytes",
        "/discovery_coverage/limits/evidence_bytes",
    ] {
        set(&mut changed, pointer, json!(512 * 1024 * 1024))?;
    }
    save(&run, &changed)?;
    rejected(&verify(&run.dest, &[])?, "retention");
    set(
        &mut manifest,
        "/l2solver_result/identity/source/value",
        json!("0".repeat(64)),
    )?;
    save(&run, &manifest)?;
    rejected(&verify(&run.dest, &[])?, "source SHA-256");
    Ok(())
}

#[test]
fn rejects_invented_recovery_totals() -> TestResult {
    let run = extract()?;
    let original = run.manifest()?;
    for field in [
        "candidates",
        "validated_artifacts",
        "complete_negative_transform_searches",
        "cycle_skips",
        "stages/structural_validation/rejected",
        "resources/work_bytes_charged_total",
        "resources/record_phase_work_remaining_total",
    ] {
        let pointer = format!("/discovery_coverage/recovery/{field}");
        let mut manifest = original.clone();
        let previous = original
            .pointer(&pointer)
            .and_then(Value::as_u64)
            .ok_or("missing counter")?;
        set(&mut manifest, &pointer, json!(previous + 1))?;
        save(&run, &manifest)?;
        rejected(&verify(&run.dest, &[])?, "recovery ledger");
    }
    Ok(())
}

#[test]
fn stages_account_for_each_candidate() -> TestResult {
    let run = extract()?;
    let manifest = run.manifest()?;
    let recovery = manifest
        .pointer("/discovery_coverage/recovery")
        .ok_or("recovery")?;
    let stages = recovery
        .get("stages")
        .and_then(Value::as_object)
        .ok_or("stage counts")?;
    assert_eq!(stages.len(), 11);
    let mut total = 0;
    for counts in stages.values() {
        for key in ["queued", "running", "context_pending"] {
            assert_eq!(counts.get(key), Some(&json!(0)));
        }
        for value in counts.as_object().ok_or("stage")?.values() {
            total += value.as_u64().ok_or("count")?;
        }
    }
    assert!(total > 0);
    assert_eq!(recovery.get("candidates"), Some(&json!(total)));
    Ok(())
}
