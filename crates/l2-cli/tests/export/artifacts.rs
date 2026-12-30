use super::support::*;
use serde_json::Value;
use std::{
    fs,
    io::{Cursor, Read, Write},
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

// A one-page document with a classic cross-reference table and byte offsets from the header
const PDF: &[u8] = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>\nendobj\n\
xref\n0 4\n0000000000 65535 f\r\n0000000009 00000 n\r\n0000000058 00000 n\r\n0000000115 00000 n\r\n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n203\n%%EOF\n";

#[test]
fn extracts_pdf_from_split_tcp_and_rejects_invalid_offsets() -> TestResult {
    let first = b"framing%PD";
    let mut tail = PDF.get(3..).ok_or("header")?.to_vec();
    tail.extend_from_slice(b"suffix");
    let capture = |tail: &[u8]| {
        capture_from_frames(&[
            tcp_frame_on_connection(41_000, 8901, false, 99, 0, 2, b"")?,
            tcp_frame_on_connection(41_000, 8901, false, 100, 0, 24, first)?,
            tcp_frame_on_connection(
                41_000,
                8901,
                false,
                100 + u32::try_from(first.len())?,
                0,
                25,
                tail,
            )?,
        ])
    };
    let run = Run::missing_tshark("split.pcap", &capture(&tail)?, &["--profile", "fast"])?;
    let file = run.single_artifact()?;
    assert_eq!(file.extension().and_then(|ext| ext.to_str()), Some("pdf"));
    assert_eq!(fs::read(file)?, PDF);
    let manifest = run.manifest()?;
    let ranges = manifest
        .pointer("/artifacts/0/provenance/0/selection/source_ranges")
        .and_then(Value::as_array)
        .ok_or("missing PDF packet ranges")?;
    let lengths: Vec<_> = ranges
        .iter()
        .filter_map(|range| range.get("length")?.as_u64())
        .collect();
    assert_eq!(lengths, [3, u64::try_from(PDF.len() - 3)?]);
    let bad = String::from_utf8(tail)?.replace("203\n%%EOF", "204\n%%EOF");
    let rejected = Run::missing_tshark(
        "bad.pcap",
        &capture(bad.as_bytes())?,
        &["--profile", "fast"],
    )?;
    assert_eq!(rejected.artifacts()?, Vec::<std::path::PathBuf>::new());
    Ok(())
}

#[test]
fn names_pdf_http_body() -> TestResult {
    let run = Run::missing_tshark(
        "http.pcap",
        &capture_with_http_body(PDF)?,
        &["--profile", "fast"],
    )?;
    let file = run.single_artifact()?;
    assert_eq!(file.extension().and_then(|ext| ext.to_str()), Some("pdf"));
    assert_eq!(fs::read(file)?, PDF);
    Ok(())
}

pub(super) fn deflated_archive(path: &str, member: &[u8]) -> TestResult<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file(
        path,
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )?;
    writer.write_all(member)?;
    Ok(writer.finish()?.into_inner())
}

#[test]
fn recovers_late_archive_with_limited_worker_memory() -> TestResult {
    let path = "docs/untitled";
    let archive = deflated_archive(path, PDF)?;
    let mut flows: Vec<_> = (40_000..40_008).map(|port| (port, BODY)).collect();
    flows.push((40_008, archive.as_slice()));
    let run = Run::missing_tshark(
        "later.pcap",
        &capture_with_http_flows(&flows)?,
        &["--jobs", "12", "--memory-limit", "256MiB", "--no-cache"],
    )?;
    assert!(
        matches!(run.output.status.code(), Some(0 | 3)),
        "{}",
        String::from_utf8_lossy(&run.output.stderr)
    );
    let manifest = run.manifest()?;
    assert_manifest_u64s(
        &manifest,
        &[
            (
                "/full_source_coverage/analysis/flows",
                u64::try_from(flows.len())?,
            ),
            ("/full_source_coverage/analysis/omitted_flow_records", 0),
            ("/l2solver_result/job/memory_admission/rejected", 0),
        ],
    )?;
    let peak = manifest_u64(
        &manifest,
        "/l2solver_result/job/memory_admission/working_sets/peak_active_cases",
    )?;
    // Two workers can start within one quarter of this budget, even on a many-core host
    assert!((1..=2).contains(&peak), "peak concurrent Cases: {peak}");
    archive_member_provenance(&manifest, path)?;
    let files = run.artifacts()?;
    for (extension, expected) in [("zip", archive.as_slice()), ("pdf", PDF)] {
        assert!(
            files
                .iter()
                .any(|file| file.extension().is_some_and(|ext| ext == extension)
                    && fs::read(file).is_ok_and(|bytes| bytes == expected)),
            "missing {extension} in {files:?}"
        );
    }
    Ok(())
}

#[test]
fn stored_document_and_archive_share_a_node_but_have_distinct_files() -> TestResult {
    let archive = stored_archive(&[("sample.pdf", PDF)])?;
    let capture = capture_from_frames(&[
        tcp_frame_on_connection(40_002, 9050, false, 10, 0, 2, b"")?,
        tcp_frame_on_connection(40_002, 9050, false, 11, 0, 25, &archive)?,
    ])?;
    let run = Run::missing_tshark("stored.pcap", &capture, &["--profile", "fast"])?;
    let summary = run.summary()?;
    let member = artifact_summary_block(&summary, "sample.pdf")?;
    let parent = member
        .lines()
        .find_map(|line| line.trim().strip_prefix("Parent archive artifact: "))
        .and_then(|value| value.split_whitespace().next())
        .ok_or("missing archive parent")?;
    assert_eq!(fs::read(run.dest.join(parent))?, archive);
    Ok(())
}

#[test]
fn carves_pdf_inside_deflated_member_with_member_relative_offsets() -> TestResult {
    let path = "example.dat";
    let member = [b"prefix", PDF, b"tail"].concat();
    let archive = deflated_archive(path, &member)?;
    let run = Run::missing_tshark(
        "member.pcap",
        &capture_with_http_body(&archive)?,
        &["--profile", "fast"],
    )?;
    let manifest = run.manifest()?;
    archive_member_provenance(&manifest, path)?;
    let pdf = run
        .artifacts()?
        .into_iter()
        .find(|f| f.extension().is_some_and(|ext| ext == "pdf"))
        .ok_or("missing carved PDF")?;
    assert_eq!(fs::read(&pdf)?, PDF);
    let document = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("artifacts")?
        .iter()
        .find(|a| a.get("file").and_then(Value::as_str) == pdf.file_name().and_then(|s| s.to_str()))
        .ok_or("PDF entry")?;
    let selection = document
        .pointer("/provenance/0/selection")
        .ok_or("missing PDF selection")?;
    assert_eq!(
        selection.get("archive_path").and_then(Value::as_str),
        Some(path)
    );
    assert_manifest_u64s(
        selection,
        &[
            ("/object_range/offset", 6),
            ("/object_range/length", u64::try_from(PDF.len())?),
        ],
    )?;
    assert!(
        selection
            .get("source_ranges")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    );
    Ok(())
}

#[test]
fn extracts_deflated_member_across_reordered_tcp_segments() -> TestResult {
    let member = PDF;
    let path = "docs/example.pdf";
    let archive = deflated_archive(path, member)?;

    // Framing on both sides forces carving. No packet contains a complete local header signature
    let prefix = b"frame:";
    let stream = [prefix.as_slice(), &archive, b":end"].concat();
    let split = prefix.len() + 2;
    let (first, rest) = stream.split_at_checked(split).ok_or("missing ZIP header")?;
    let frame = |seq, flags, payload: &[u8]| {
        tcp_frame_on_connection(40_001, 9_001, false, seq, 0, flags, payload)
    };
    let extract = |tail_seq| -> TestResult<Run> {
        let capture = capture_from_frames(&[
            frame(100, 0x02, b"")?,
            frame(tail_seq, 0x18, rest)?,
            frame(101, 0x18, first)?,
        ])?;
        let run = Run::missing_tshark("stream.pcap", &capture, &["--profile", "fast"])?;
        assert!(matches!(run.output.status.code(), Some(0 | 3)));
        Ok(run)
    };
    let tail_seq = 101 + u32::try_from(split)?;
    let run = extract(tail_seq)?;
    let objects = run
        .artifacts()?
        .iter()
        .map(fs::read)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(objects.contains(&archive));
    assert!(objects.iter().any(|bytes| bytes == member));
    archive_member_provenance(&run.manifest()?, path)?;

    // Identical captured payloads separated by a sequence gap must stay disjoint
    let incomplete = extract(tail_seq + 1)?;
    assert_eq!(incomplete.artifacts()?, Vec::<std::path::PathBuf>::new());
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

pub(super) fn decode_evidence_sidecar(dest: &Path) -> TestResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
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
    let run = Run::missing_tshark(
        "ftp.pcap",
        &capture_with_ftp_candidate(FTP_BODY)?,
        &["--memory-limit", "4GiB"],
    )?;
    run.assert_code(0);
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
            "Overall export: complete (exit status 0)",
            "Recovery omission entries: 0",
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
