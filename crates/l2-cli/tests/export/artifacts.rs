use super::support::*;
use serde_json::Value;
use std::{
    fs,
    io::{Cursor, Read},
    path::Path,
};

#[test]
fn exports_named_artifact() -> TestResult {
    let run = Run::export_bytes("capture.pcap", &capture_with_http_body(BODY)?)?;
    run.assert_code(0);
    assert!(run.dest.is_dir());
    let object = run.single_artifact()?;
    let name = object.file_name().and_then(|n| n.to_str()).ok_or("name")?;
    assert_ne!(name.trim().len(), 0);
    assert!(!name.contains(['/', '\\']) && !name.chars().any(char::is_control));
    assert!(fs::symlink_metadata(&object)?.file_type().is_file());
    assert_eq!(fs::read(&object)?, BODY);

    let summary = run.summary()?;
    assert!(summary.to_lowercase().contains("artifact"));
    assert!(
        summary.starts_with("L2Solver capture export\nOverall export: complete (exit status 0)\n")
    );
    assert_contains_all(
        &summary,
        &[
            "1",
            "Packets:",
            "Recovery memory budget:",
            "Recovery input-byte ceiling per input item:",
            "Recovery output-byte ceiling per candidate result:",
            "Default recovery search exhaustiveness within the declared plan: 1 exhaustive, 0 non-exhaustive flow Cases; not applicable (no cohort Cases)",
            "Recovery omission entries: 0 (one entry may cover multiple omitted inputs or report details)",
        ],
    );
    assert!(
        !summary.contains("SHA-256:")
            && !summary.contains("node ")
            && !summary.trim_start().starts_with('{')
    );
    let manifest = run.manifest()?;
    assert_eq!(
        manifest.get("export_status").and_then(Value::as_str),
        Some("complete")
    );
    assert_eq!(
        manifest
            .get("incomplete_components")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    let resources = manifest
        .pointer("/discovery_coverage/recovery/resources")
        .and_then(Value::as_object)
        .ok_or("resources")?;
    assert!(
        resources.contains_key("input_bytes_per_item_by_case")
            && resources.contains_key("output_bytes_per_candidate_by_case")
    );
    assert!(
        !resources.contains_key("input_bytes_per_case")
            && !resources.contains_key("output_bytes_per_case")
    );
    Ok(())
}

#[test]
fn exports_archive_and_nested_archives_with_parent_context() -> TestResult {
    // Flat archive with 3 members
    let img1 = tiny_png_with_rgb([1, 2, 3])?;
    let img2 = tiny_png_with_rgb([4, 5, 6])?;
    let archive = stored_archive(&[
        ("media/first.png", &img1),
        ("media/second.png", &img2),
        ("notes/readme.txt", b"preserved member"),
    ])?;
    let run = Run::export_bytes("archive.pcap", &capture_with_http_body(&archive)?)?;
    assert!(matches!(run.output.status.code(), Some(0 | 3)));
    let exported: Vec<_> = run
        .artifacts()?
        .iter()
        .map(fs::read)
        .collect::<Result<_, _>>()?;
    for expected in [archive.as_slice(), &img1, &img2, b"preserved member"] {
        assert_eq!(
            exported.iter().filter(|b| b.as_slice() == expected).count(),
            1
        );
    }

    // Nested archive with parent archive context in summary and manifest
    let leaf = tiny_png_with_rgb([7, 8, 9])?;
    let nested = stored_archive(&[("deep/leaf.png", &leaf)])?;
    let outer = stored_archive(&[("nested/inside.zip", &nested)])?;
    let run = Run::export_bytes("nested.pcap", &capture_with_http_body(&outer)?)?;
    assert!(matches!(run.output.status.code(), Some(0 | 3)));
    let paths = run.artifacts()?;
    let exported: Vec<_> = paths.iter().map(fs::read).collect::<Result<_, _>>()?;
    for expected in [outer.as_slice(), &nested, &leaf] {
        assert_eq!(
            exported.iter().filter(|b| b.as_slice() == expected).count(),
            1
        );
    }
    let manifest = run.manifest()?;
    let leaf_prov = archive_member_provenance(&manifest, "deep/leaf.png")?;
    assert_eq!(
        leaf_prov
            .pointer("/selection/validated_as")
            .and_then(Value::as_str),
        Some("zip_member")
    );
    let nested_file = paths
        .iter()
        .zip(&exported)
        .find(|(_, b)| b.as_slice() == nested)
        .and_then(|(p, _)| p.file_name().and_then(|n| n.to_str()))
        .ok_or("nested file missing")?;
    let summary = run.summary()?;
    assert_contains_all(
        &summary,
        &[
            "Archive member path: nested/inside.zip",
            "Archive member path: deep/leaf.png",
        ],
    );
    let leaf_block = artifact_summary_block(&summary, "deep/leaf.png")?;
    let parents: Vec<_> = leaf_block
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Parent archive artifact: "))
        .filter_map(|v| v.split_whitespace().next())
        .collect();
    assert!(parents.contains(&nested_file), "{summary}");
    for p in parents {
        assert!(run.dest.join(p).is_file());
    }
    Ok(())
}

pub(super) fn archive_member_provenance<'a>(
    manifest: &'a Value,
    member_path: &str,
) -> TestResult<&'a Value> {
    manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|a| {
            a.get("provenance")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .find(|p| p.pointer("/selection/archive_path").and_then(Value::as_str) == Some(member_path))
        .ok_or_else(|| format!("archive member {member_path} provenance is missing").into())
}

fn artifact_summary_block(summary: &str, archive_member_path: &str) -> TestResult<String> {
    let lines: Vec<_> = summary.lines().collect();
    let marker = format!("Archive member path: {archive_member_path}");
    let idx = lines
        .iter()
        .position(|l| l.trim() == marker)
        .ok_or("missing member line")?;
    let start = lines
        .get(..idx)
        .ok_or("idx")?
        .iter()
        .rposition(|l| l.starts_with("  ") && !l.starts_with("    "))
        .ok_or("start")?;
    let end = lines
        .get(idx + 1..)
        .ok_or("idx")?
        .iter()
        .position(|l| l.starts_with("  ") && !l.starts_with("    "))
        .map_or(lines.len(), |o| idx + 1 + o);
    Ok(lines.get(start..end).ok_or("range")?.join("\n"))
}

fn decode_evidence_sidecar(dest: &Path) -> TestResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let compressed = fs::read(dest.join("evidence.jsonl.gz"))?;
    let mut normalized = Vec::new();
    flate2::read::MultiGzDecoder::new(compressed.as_slice()).read_to_end(&mut normalized)?;
    let mut evidence = Vec::new();
    l2_workbench::evidence::decode_published_evidence(
        l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
        Cursor::new(&normalized),
        &mut evidence,
        l2_workbench::evidence::PublishedEvidenceLimits::new(u64::MAX, 32 * 1024 * 1024),
    )?;
    Ok((compressed, normalized, evidence))
}

fn assert_provenance_nodes_present(manifest: &Value, evidence: &[u8]) -> TestResult {
    let records: Vec<Value> = std::str::from_utf8(evidence)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let prov = manifest
        .pointer("/artifacts/0/provenance/0")
        .ok_or("prov")?;
    let case_id = prov
        .get("case_id")
        .and_then(Value::as_str)
        .ok_or("case_id")?;
    let case_rec = records
        .iter()
        .find(|r| r.get("case_id").and_then(Value::as_str) == Some(case_id))
        .ok_or("case_rec")?;
    for field in [
        "selected_node_id",
        "validation_node_id",
        "extension_node_id",
    ] {
        if let Some(id) = prov.get(field).and_then(Value::as_u64) {
            assert!(
                case_rec
                    .get("nodes")
                    .and_then(Value::as_array)
                    .is_some_and(|ns| ns
                        .iter()
                        .any(|n| n.get("id").and_then(Value::as_u64) == Some(id)))
            );
        }
    }
    Ok(())
}

#[test]
fn published_export_contains_one_evidence_sidecar_without_artifact_payloads() -> TestResult {
    let run = Run::export_bytes("capture.pcap", &capture_with_http_body(BODY)?)?;
    assert!(matches!(run.output.status.code(), Some(0 | 3)));
    let entries: Vec<_> = fs::read_dir(&run.dest)?.collect::<Result<_, _>>()?;
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.file_name() == "evidence.jsonl.gz")
            .count(),
        1
    );
    assert!(entries.iter().all(|e| {
        !e.file_name()
            .to_string_lossy()
            .starts_with(".l2solver-evidence-case-")
    }));

    let (compressed, normalized, evidence) = decode_evidence_sidecar(&run.dest)?;
    assert_ne!(evidence.len(), 0);
    assert!(!evidence.windows(BODY.len()).any(|w| w == BODY));
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, BODY);
    assert!(!String::from_utf8_lossy(&evidence).contains(&b64));

    let manifest = run.manifest()?;
    assert_eq!(
        manifest.pointer("/evidence/file").and_then(Value::as_str),
        Some("evidence.jsonl.gz")
    );
    assert_eq!(
        manifest
            .pointer("/evidence/encoding")
            .and_then(Value::as_str),
        Some("gzip")
    );
    let cov = manifest.pointer("/evidence/coverage").ok_or("coverage")?;
    assert_eq!(cov["selected_cases"], cov["retained_cases"]);
    assert_eq!(cov["omitted_cases"], 0);
    assert_eq!(cov["retained_bytes"], u64::try_from(compressed.len())?);
    assert_eq!(cov["raw_retained_bytes"], u64::try_from(normalized.len())?);
    assert_eq!(
        cov["encoding_version"],
        l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION
    );

    assert_provenance_nodes_present(&manifest, &evidence)?;
    assert_contains_all(
        &run.summary()?,
        &["Evidence sidecar: evidence.jsonl.gz", "Cases retained ("],
    );
    Ok(())
}

#[test]
fn basic_capture_edge_cases_sibling_empty_partial_invalid_and_existing() -> TestResult {
    // Sibling default destination
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("capture.pcap");
    fs::write(&cap, capture_with_http_body(BODY)?)?;
    assert!(export(&cap, None)?.status.success());
    let sibling = dir.path().join("capture.pcap.export");
    assert!(sibling.is_dir() && sibling.parent() == Some(dir.path()) && sibling != cap);

    // Empty capture
    let run = Run::export_bytes("empty.pcap", &empty_capture())?;
    run.assert_code(0);
    assert_eq!(run.artifacts()?.len(), 0);
    assert!(run.dest.join("limitations.txt").is_file());
    let summary = run.summary()?;
    assert!(summary.to_lowercase().contains("artifact"));
    assert_contains_all(
        &summary,
        &[
            "0",
            "see limitations.txt",
            "Default recovery Case evidence collection: not applicable (no flow Cases); not applicable (no cohort Cases)",
            "Default recovery discovery input coverage: not applicable (no flow Cases); not applicable (no cohort Cases); 0 framing input runs and 0 record input frames omitted",
            "Default recovery search exhaustiveness within the declared plan: not applicable (no flow Cases); not applicable (no cohort Cases)",
            "Default recovery report details: not applicable (no flow Cases); not applicable (no cohort Cases)",
        ],
    );

    // Preserves existing output directory
    let ex_dir = tempfile::tempdir()?;
    let ex_cap = ex_dir.path().join("c.pcap");
    let ex_dest = ex_dir.path().join("out");
    fs::create_dir(&ex_dest)?;
    fs::write(ex_dest.join("keep.txt"), b"preserve this file")?;
    fs::write(&ex_cap, capture_with_http_body(BODY)?)?;
    let out = export(&ex_cap, Some(&ex_dest))?;
    assert!(!out.status.success());
    assert_eq!(fs::read(ex_dest.join("keep.txt"))?, b"preserve this file");
    assert_eq!(fs::read_dir(&ex_dest)?.count(), 1);
    let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(err.contains("exist") || err.contains("overwrite"));

    // Invalid capture rejected without creating destination
    let inv = Run::export_bytes("invalid.pcap", b"not a capture")?;
    assert!(!inv.output.status.success() && !inv.dest.exists());
    assert!(String::from_utf8_lossy(&inv.output.stderr).contains("invalid.pcap"));

    // Partial HTTP body excluded
    let part = Run::export_bytes("partial.pcap", &capture_with_partial_http_body(BODY)?)?;
    part.assert_code(0);
    assert_eq!(part.artifacts()?.len(), 0);
    assert!(
        part.summary()?
            .contains("No complete HTTP bodies were recovered")
    );

    // Unsupported JPEG & incomplete ZIP signatures stay .bin
    let jpeg = b"\xff\xd8\xff\xe0\0\x10JFIF\0sample";
    let jrun = Run::export_bytes("image.pcap", &capture_with_http_body(jpeg)?)?;
    jrun.assert_code(0);
    let jpath = jrun.single_artifact()?;
    assert_eq!(jpath.extension().and_then(|e| e.to_str()), Some("bin"));
    assert_eq!(fs::read(&jpath)?, jpeg);

    #[cfg(unix)]
    {
        let zrun = Run::tshark(
            "incomplete-zip.pcap",
            &capture_with_http_body(b"PK\x03\x04")?,
            "",
            &[],
        )?;
        zrun.assert_code(0);
        let zpath = zrun.single_artifact()?;
        assert_eq!(zpath.extension().and_then(|e| e.to_str()), Some("bin"));
        assert_eq!(fs::read(&zpath)?, b"PK\x03\x04");
        assert_ne!(
            zrun.manifest()?
                .pointer("/artifacts/0/provenance/0/selection/validated_as")
                .and_then(Value::as_str),
            Some("zip")
        );
    }
    Ok(())
}

#[test]
fn exports_ftp_boundary_candidate() -> TestResult {
    let run = Run::missing_tshark("ftp.pcap", &capture_with_ftp_candidate(FTP_BODY)?, &[])?;
    run.assert_code(3);
    let artifact = run.single_artifact()?;
    assert_eq!(
        artifact.file_name().and_then(|n| n.to_str()),
        Some("000001-ftp.bin")
    );
    assert_eq!(fs::read(&artifact)?, FTP_BODY);

    let summary = run.summary()?;
    assert_contains_all(
        &summary,
        &[
            "Per-flow native analysis: complete",
            "- recovery:",
            "TShark export: partial",
            "TShark objects exported: 0",
            "TShark issue: TShark executable not found: tshark",
            "FTP transfer candidates: 1",
            "Type: FTP transfer candidate; file boundary unresolved",
            "FTP candidates are labeled as candidates because TCP connection boundaries do not prove file boundaries",
            "Packets: 10",
            "TShark packet provenance is not reported",
            "Capture-level indexed flow tuples; no MAC/device or application-session attribution:",
        ],
    );
    let manifest = run.manifest()?;
    let flows = manifest
        .pointer("/artifacts/0/provenance")
        .and_then(Value::as_array)
        .and_then(|p| {
            p.iter().find_map(|o| {
                o.pointer("/supporting_flows")
                    .and_then(Value::as_array)
                    .filter(|f| f.len() == 2)
            })
        })
        .ok_or("supporting flows missing")?;
    for flow in flows {
        let proto = match flow["protocol"].as_u64() {
            Some(6) => "TCP".to_owned(),
            Some(17) => "UDP".to_owned(),
            Some(n) => format!("IP protocol {n}"),
            None => "unknown protocol".to_owned(),
        };
        let line = format!(
            "Flow {}: {proto} {}:{} ↔ {}:{}",
            flow["id"].as_i64().ok_or("id")?,
            flow["endpoint_a"].as_str().ok_or("a")?,
            flow["port_a"].as_u64().ok_or("pa")?,
            flow["endpoint_b"].as_str().ok_or("b")?,
            flow["port_b"].as_u64().ok_or("pb")?,
        );
        assert!(summary.contains(&line), "missing {line}\n{summary}");
    }
    Ok(())
}
