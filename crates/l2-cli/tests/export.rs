use l2_workbench::reconstruction::Limits;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

const BODY: &[u8] = b"object bytes";
const FTP_BODY: &[u8] = b"example FTP transfer bytes\r\n";
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[path = "export/cache_failure.rs"]
mod cache_failure;
#[path = "export/relational.rs"]
mod relational;
#[path = "export/repeated.rs"]
mod repeated;
#[path = "export/truncated.rs"]
mod truncated;
#[path = "export/tshark_identity.rs"]
mod tshark_identity;
#[path = "export/xor_messages.rs"]
mod xor_messages;

struct Run {
    _dir: TempDir,
    dest: PathBuf,
    output: Output,
}

impl Run {
    fn export_bytes(name: &str, bytes: &[u8]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        fs::write(&capture, bytes)?;
        let output = export(&capture, Some(&dest))?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    #[cfg(unix)]
    fn tshark(name: &str, bytes: &[u8], script: &str, flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let exe = install_tshark(dir.path(), script)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &exe, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    fn missing_tshark(name: &str, bytes: &[u8], flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let empty = dir.path().join("empty-path");
        fs::create_dir(&empty)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &empty, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    fn stdin(bytes: &[u8], path_dir: &Path, flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        let output = export_stdin(bytes, &dest, path_dir, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    fn assert_code(&self, expected: i32) {
        assert_eq!(
            self.output.status.code(),
            Some(expected),
            "stdout: {}\nstderr: {}\nsummary: {}\nlimitations: {}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
            fs::read_to_string(self.dest.join("summary.txt")).unwrap_or_default(),
            fs::read_to_string(self.dest.join("limitations.txt")).unwrap_or_default()
        );
    }

    fn manifest(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.dest.join("manifest.json"),
        )?)?)
    }

    fn summary(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("summary.txt"))?)
    }

    fn limitations(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("limitations.txt"))?)
    }

    fn artifacts(&self) -> TestResult<Vec<PathBuf>> {
        artifact_paths(&self.dest)
    }

    fn single_artifact(&self) -> TestResult<PathBuf> {
        let paths = self.artifacts()?;
        assert_eq!(paths.len(), 1, "expected 1 artifact, got {paths:?}");
        paths
            .into_iter()
            .next()
            .ok_or_else(|| "missing artifact".into())
    }
}

fn assert_manifest_u64s(manifest: &Value, expected: &[(&str, u64)]) -> TestResult {
    for (ptr, val) in expected {
        assert_eq!(manifest_u64(manifest, ptr)?, *val, "mismatch at {ptr}");
    }
    Ok(())
}

fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "missing {needle:?} in:\n{haystack}"
        );
    }
}

fn export_stdin(
    capture: &[u8],
    dest: &Path,
    path_dir: &Path,
    flags: &[&str],
) -> TestResult<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["extract", "-", "--output"])
        .arg(dest)
        .args(flags)
        .env("PATH", path_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("stdin unavailable")?
        .write_all(capture)?;
    Ok(child.wait_with_output()?)
}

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

fn archive_member_provenance<'a>(manifest: &'a Value, member_path: &str) -> TestResult<&'a Value> {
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

#[cfg(unix)]
#[test]
fn tshark_validation_naming_and_ordering() -> TestResult {
    // Summary reports recovered PNG validation
    let png_run = Run::tshark(
        "validated.png.pcap",
        &capture_with_http_body(&tiny_png()?)?,
        "",
        &[],
    )?;
    assert_contains_all(
        &png_run.summary()?,
        &[
            "Category: recovered artifact",
            "Structural validation: validated as png_structure",
            "Signature candidates retained:",
        ],
    );

    // Safe names & containment usage with --require-tshark
    let safe = Run::tshark(
        "capture.pcap",
        &empty_capture(),
        "printf '%s' 'tshark bytes' > \"$destination/untrusted-name.exe\"",
        &["--require-tshark"],
    )?;
    safe.assert_code(0);
    let obj = safe.single_artifact()?;
    let name = obj.file_name().and_then(|n| n.to_str()).ok_or("name")?;
    assert!(!name.contains("untrusted") && !name.contains(['/', '\\']));
    assert_eq!(fs::read(&obj)?, b"tshark bytes");
    for entry in fs::read_dir(&safe.dest)? {
        assert!(fs::symlink_metadata(entry?.path())?.file_type().is_file());
    }
    assert_contains_all(
        &safe.summary()?,
        &[
            "Native complete HTTP bodies: 0",
            "FTP transfer candidates: 0",
            "TShark objects exported: 1",
            "TShark packet provenance is not reported",
        ],
    );
    assert!(!safe.summary()?.contains("SHA-256:"));
    let m = safe.manifest()?;
    assert_eq!(
        m.pointer("/tshark/status").and_then(Value::as_str),
        Some("complete")
    );
    assert_eq!(
        m.pointer("/tshark/containment/usage/observed_while_frozen")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        m.pointer("/tshark/containment/usage/memory_events")
            .is_some_and(Value::is_object)
    );
    assert!(
        m.pointer("/tshark/containment/usage/tasks_max_events")
            .is_some_and(Value::is_u64)
    );

    // Deterministic sorting of TShark objects
    let ordered = Run::tshark(
        "c.pcap",
        &empty_capture(),
        "printf '%s' 'last' > \"$destination/z-last\"\nprintf '%s' 'first' > \"$destination/a-first\"",
        &[],
    )?;
    ordered.assert_code(0);
    assert_eq!(
        fs::read(ordered.dest.join("000001-tshark-http.bin"))?,
        b"first"
    );
    assert_eq!(
        fs::read(ordered.dest.join("000002-tshark-http.bin"))?,
        b"last"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_imf_non_utf8_path_and_symlink_rejection() -> TestResult {
    use std::os::unix::{ffi::OsStringExt, fs::symlink};

    // IMF protocol count
    let dir = tempfile::tempdir()?;
    let cap = dir.path().join("imf.pcap");
    let dest = dir.path().join("out");
    let exe = install_tshark_for_protocol(
        dir.path(),
        &["imf"],
        "imf",
        "for number in 1 2 3 4 5 6 7 8; do printf 'message %s\\n' \"$number\" > \"$destination/message-$number\"; done",
    )?;
    fs::write(&cap, empty_capture())?;
    assert_eq!(
        export_with_tshark(&cap, &dest, &exe)?.status.code(),
        Some(0)
    );
    let mut objs = artifact_paths(&dest)?;
    objs.sort();
    assert_eq!(objs.len(), 8);
    for (i, o) in objs.iter().enumerate() {
        assert_eq!(
            o.file_name().and_then(|n| n.to_str()),
            Some(format!("{:06}-tshark-imf.eml", i + 1).as_str())
        );
        assert!(fs::read(o)?.starts_with(b"message "));
    }
    assert!(
        fs::read_to_string(dest.join("summary.txt"))?.contains("TShark email messages (IMF): 8")
    );

    // Non-UTF-8 output path & symlinked capture rejection
    let nu_dir = tempfile::tempdir()?;
    let nu_cap = nu_dir.path().join("c.pcap");
    let nu_dest = nu_dir
        .path()
        .join(std::ffi::OsString::from_vec(b"output-\xff".to_vec()));
    let nu_exe = install_tshark(
        nu_dir.path(),
        "printf '%s' 'tshark bytes' > \"$destination/object\"",
    )?;
    fs::write(&nu_cap, empty_capture())?;
    assert_eq!(
        export_with_tshark(&nu_cap, &nu_dest, &nu_exe)?
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        fs::read(nu_dest.join("000001-tshark-http.bin"))?,
        b"tshark bytes"
    );

    let link = nu_dir.path().join("capture-link.pcap");
    symlink(&nu_cap, &link)?;
    let link_dest = nu_dir.path().join("link-out");
    let out = export_with_tshark(&link, &link_dest, &nu_exe)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(!link_dest.exists() && String::from_utf8_lossy(&out.stderr).contains("symlink"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_dedup_limits_and_unsafe_files() -> TestResult {
    let http_cap = capture_with_http_body(BODY)?;

    // Duplicate object skipped and merged into provenance
    let dup = Run::tshark(
        "c.pcap",
        &http_cap,
        "printf '%s' 'object bytes' > \"$destination/untrusted-name.exe\"",
        &[],
    )?;
    dup.assert_code(0);
    assert_eq!(dup.artifacts()?.len(), 1);
    let origins = dup
        .manifest()?
        .pointer("/artifacts/0/provenance")
        .and_then(Value::as_array)
        .cloned()
        .ok_or("prov")?;
    assert_eq!(origins.len(), 2);
    assert!(
        origins
            .iter()
            .any(|o| o.pointer("/category").and_then(Value::as_str) == Some("native_http_body"))
    );
    assert!(
        origins
            .iter()
            .any(|o| o.pointer("/category").and_then(Value::as_str) == Some("tshark_object"))
    );
    assert_contains_all(
        &dup.summary()?,
        &[
            "Native complete HTTP bodies: 1",
            "TShark objects exported: 0",
            "TShark duplicate objects skipped: 1",
        ],
    );

    // Oversized TShark output marks partial while preserving native export
    let truncate = find_program("truncate")?;
    let oversized_cmd = format!(
        "{} -s {} \"$destination/oversized-object\"",
        shell_quote(&truncate),
        512_u64 * 1024 * 1024 + 1
    );
    let lim = Run::tshark("c.pcap", &http_cap, &oversized_cmd, &[])?;
    lim.assert_code(0);
    assert_eq!(fs::read(lim.single_artifact()?)?, BODY);
    let m = lim.manifest()?;
    assert_eq!(
        m.pointer("/tshark/status").and_then(Value::as_str),
        Some("partial")
    );
    assert!(
        manifest_u64(&m, "/tshark/object_export_usage/temporary_bytes_peak")?
            > manifest_u64(&m, "/tshark/object_export_budget/temporary_bytes")?
    );
    assert_eq!(
        m.pointer("/tshark/object_export_usage/temporary_scan_complete")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(lim.limitations()?.contains("may overshoot between scans"));

    // Unsafe hard-link/symlink TShark files skipped
    let uns = Run::tshark(
        "c.pcap",
        &http_cap,
        "printf '%s' 'unsafe object bytes' > \"$destination/first\"\n/bin/ln \"$destination/first\" \"$destination/hard-link\"\n/bin/ln -s \"$destination/first\" \"$destination/symbolic-link\"",
        &[],
    )?;
    uns.assert_code(0);
    assert_eq!(fs::read(uns.single_artifact()?)?, BODY);
    assert_contains_all(
        &uns.summary()?,
        &[
            "Native complete HTTP bodies: 1",
            "TShark export: partial",
            "TShark objects exported: 0",
            "TShark object output contained unsafe or changed entries",
        ],
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_escape_and_failure_preserve_native_export() -> TestResult {
    let http_cap = capture_with_http_body(BODY)?;

    // Stage escape attempt denied
    let esc_dir = tempfile::tempdir()?;
    let escaped = esc_dir.path().join("escaped");
    let attack = format!(
        "if printf '%s' 'unexpected' > \"$destination/../../../escaped\" 2>/dev/null; then printf '%s\\n' 'stage traversal stayed in sandbox' >&2; else printf '%s\\n' 'stage traversal denied' >&2; fi\nif printf '%s' 'unexpected' > {} 2>/dev/null; then printf '%s\\n' 'host escape succeeded' >&2; exit 91; fi\nprintf '%s\\n' 'host escape denied' >&2\nexit 92",
        shell_quote(&escaped)
    );
    let esc = Run::tshark("c.pcap", &http_cap, &attack, &[])?;
    esc.assert_code(0);
    assert!(!escaped.exists());
    assert_eq!(fs::read(esc.single_artifact()?)?, BODY);
    let s = esc.summary()?;
    assert_contains_all(
        &s,
        &[
            "Native complete HTTP bodies: 1",
            "TShark export: partial",
            "TShark objects exported: 0",
            "host escape denied",
        ],
    );
    assert!(
        s.contains("stage traversal stayed in sandbox") || s.contains("stage traversal denied")
    );

    // TShark non-zero exit preserves native export
    let fail = Run::tshark(
        "c.pcap",
        &http_cap,
        "printf 'export failed\\nsecond line' >&2\nexit 7",
        &[],
    )?;
    fail.assert_code(0);
    assert_eq!(fs::read(fail.single_artifact()?)?, BODY);
    let fs_sum = fail.summary()?;
    assert_contains_all(
        &fs_sum,
        &[
            "Native complete HTTP bodies: 1",
            "TShark export: partial",
            "exit status",
            "export failed\\nsecond line",
        ],
    );
    assert_eq!(fs_sum.matches("TShark issue:").count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn tshark_missing_optional_and_required_policies() -> TestResult {
    let http_cap = capture_with_http_body(BODY)?;

    // Optional missing tshark vs --require-tshark
    let opt = Run::missing_tshark("c.pcap", &http_cap, &[])?;
    opt.assert_code(0);
    assert!(opt.summary()?.contains("not found"));
    assert_eq!(fs::read(opt.single_artifact()?)?, BODY);
    let om = opt.manifest()?;
    assert_eq!(
        (
            om.pointer("/tshark/required"),
            om.pointer("/tshark/status"),
            om.get("export_status"),
            om.pointer("/discovery_coverage/status"),
            om.get("incomplete_components")
        ),
        (
            Some(&json!(false)),
            Some(&json!("partial")),
            Some(&json!("complete")),
            Some(&json!("partial")),
            Some(&json!([]))
        )
    );

    let req = Run::missing_tshark("c.pcap", &http_cap, &["--require-tshark"])?;
    req.assert_code(3);
    assert!(
        req.summary()?
            .starts_with("L2Solver capture export\nOverall export: partial (exit status 3)\n")
    );
    assert!(
        req.summary()?
            .contains("Incomplete components:\n- tshark_export:")
    );
    let rm = req.manifest()?;
    assert_eq!(
        (
            rm.pointer("/tshark/required"),
            rm.get("export_status").and_then(Value::as_str)
        ),
        (Some(&json!(true)), Some("partial"))
    );
    assert!(
        rm.get("incomplete_components")
            .and_then(Value::as_array)
            .is_some_and(|cs| {
                cs.iter().any(|c| {
                    c.get("component") == Some(&json!("tshark_export"))
                        && c.get("reason")
                            .and_then(Value::as_str)
                            .is_some_and(|r| r.contains("not found"))
                })
            })
    );
    Ok(())
}

#[test]
fn multi_flow_limitations_dedup_and_cohort_origin_dedup() -> TestResult {
    // Shared case limitations deduplicated across flows and cohorts
    let run = Run::tshark(
        "shared.pcap",
        &capture_with_http_flows(&[(40_000, BODY), (40_001, FTP_BODY)])?,
        "",
        &[],
    )?;
    run.assert_code(0);
    let lim = run.limitations()?;
    assert_eq!(lim.matches("Capture order and header addresses do not establish ownership, delivery, causality, or malicious intent").count(), 1);
    assert!(lim.contains("Case limitation applies to 2 flow Cases and 1 cohort Cases"));
    assert_manifest_u64s(
        &run.manifest()?,
        &[
            ("/full_source_coverage/cohort_reconstruction/cases", 1),
            (
                "/full_source_coverage/cohort_reconstruction/cases_with_omissions",
                0,
            ),
        ],
    )?;
    assert!(run.summary()?.contains("Cohort reconstruction omissions: 0 TCP records, 0 fragments, 0 ranges, 0 TCP byte positions affected by omitted observations, span limits, or rejected ranges, 0 TCP observations, 0 fragment byte positions affected by omitted observations, span limits, or rejected ranges, 0 fragment observations, 0 state observations, 0 unmeasured ranges (in 0 of 1 Case)"));

    // Duplicate flows merge provenance
    let dup = Run::tshark(
        "dup.pcap",
        &capture_with_http_flows(&[(40_000, BODY), (40_001, BODY)])?,
        "",
        &[],
    )?;
    dup.assert_code(0);
    assert_eq!(fs::read(dup.single_artifact()?)?, BODY);
    let dm = dup.manifest()?;
    assert_manifest_u64s(
        &dm,
        &[
            ("/discovery_coverage/artifacts/references_retained", 2),
            ("/discovery_coverage/artifacts/unique_artifacts_retained", 1),
            (
                "/discovery_coverage/artifacts/duplicate_byte_references_grouped",
                1,
            ),
        ],
    )?;
    assert!(
        manifest_u64(
            &dm,
            "/discovery_coverage/artifacts/same_origin_references_suppressed"
        )? >= 1
    );
    let prov = dm
        .pointer("/artifacts/0/provenance")
        .and_then(Value::as_array)
        .ok_or("prov")?;
    assert_eq!(prov.len(), 2);
    let (f0, f1) = (
        prov.first()
            .and_then(|o| o.pointer("/flow/id"))
            .and_then(Value::as_i64),
        prov.get(1)
            .and_then(|o| o.pointer("/flow/id"))
            .and_then(Value::as_i64),
    );
    assert!(f0.is_some() && f1.is_some() && f0 != f1);

    // Cohort origin dedup suppresses duplicate native HTTP origin
    let coh = Run::tshark("cohort.pcap", &capture_with_http_and_peer(BODY)?, "", &[])?;
    coh.assert_code(0);
    assert_eq!(coh.artifacts()?.len(), 1);
    let cm = coh.manifest()?;
    assert!(
        manifest_u64(
            &cm,
            "/discovery_coverage/artifacts/same_origin_references_suppressed"
        )? >= 1
    );
    let native_count = cm
        .pointer("/artifacts/0/provenance")
        .and_then(Value::as_array)
        .ok_or("prov")?
        .iter()
        .filter(|o| o.pointer("/category").and_then(Value::as_str) == Some("native_http_body"))
        .count();
    assert_eq!(native_count, 1);
    Ok(())
}

#[test]
fn late_artifact_after_byte_limit_exports_with_full_source_coverage() -> TestResult {
    let body = tiny_png()?;

    let filler_count = Limits::default().bytes / usize::try_from(l2_pcap::MAX_FRAME_LENGTH)? + 1;
    let bytes = capture_with_late_http(
        &body,
        filler_count,
        usize::try_from(l2_pcap::MAX_FRAME_LENGTH)?,
    )?;
    assert!(bytes.len() > Limits::default().bytes);
    let run = Run::tshark("late-body.pcap", &bytes, "", &[])?;
    run.assert_code(0);
    assert_eq!(
        run.artifacts()?
            .iter()
            .filter(|p| fs::read(p).ok().as_deref() == Some(body.as_slice()))
            .count(),
        1
    );
    assert_contains_all(
        &run.summary()?,
        &[
            "Full-source ingest: complete to EOF",
            "Artifact discovery within retained supported-transport flow Cases, bounded unordered source/scope/IP-pair cohorts, and known TShark object types: complete",
        ],
    );
    assert!(!run.summary()?.contains("SHA-256:"));
    let m = run.manifest()?;
    assert!(
        manifest_u64(&m, "/full_source_coverage/source/bytes")?
            > u64::try_from(Limits::default().bytes)?
    );
    assert_eq!(manifest_u64(&m, "/full_source_coverage/analysis/flows")?, 1);
    assert!(
        m.pointer("/artifacts/0/provenance")
            .and_then(Value::as_array)
            .ok_or("prov")?
            .iter()
            .any(|o| o
                .pointer("/selection/validation_evidence_node")
                .and_then(Value::as_u64)
                .is_some())
    );
    Ok(())
}

#[test]
fn late_artifact_after_record_limit_exports_with_full_source_coverage() -> TestResult {
    let body = tiny_png()?;

    let filler_rec = 65_537_usize;
    let rec_bytes = capture_with_late_http(&body, filler_rec, 60)?;
    assert!(rec_bytes.len() < 16 * 1024 * 1024);
    let r2 = Run::tshark("late-rec.pcap", &rec_bytes, "", &[])?;
    r2.assert_code(0);
    assert_eq!(
        r2.artifacts()?
            .iter()
            .filter(|p| fs::read(p).ok().as_deref() == Some(body.as_slice()))
            .count(),
        1
    );
    assert!(
        r2.summary()?
            .contains("Full-source ingest: complete to EOF")
    );
    assert_manifest_u64s(
        &r2.manifest()?,
        &[
            (
                "/full_source_coverage/source/packet_records",
                u64::try_from(filler_rec + 2)?,
            ),
            (
                "/full_source_coverage/source/bytes",
                u64::try_from(rec_bytes.len())?,
            ),
            (
                "/full_source_coverage/source/supported_transport_records",
                2,
            ),
            (
                "/full_source_coverage/source/packets_without_supported_transport",
                u64::try_from(filler_rec)?,
            ),
            ("/full_source_coverage/analysis/flows", 1),
            ("/full_source_coverage/analysis/complete_flows", 1),
            ("/full_source_coverage/analysis/incomplete_flows", 0),
            ("/full_source_coverage/analysis/omitted_flow_records", 0),
        ],
    )
}

#[test]
fn later_same_flow_page_exports_validated_artifact_with_exact_provenance() -> TestResult {
    let body = tiny_png()?;
    let (capture_bytes, expected_packet, expected_offset) =
        capture_with_late_same_flow_http(&body)?;
    assert!(capture_bytes.len() > Limits::default().bytes);
    let run = Run::tshark("late-same-flow.pcap", &capture_bytes, "", &[])?;
    run.assert_code(3);
    assert_eq!(fs::read(run.single_artifact()?)?, body);

    assert_contains_all(
        &run.summary()?,
        &[
            "Per-flow analysis: partial",
            "Supplementary flow pages: 1 across 1 flows; selected records: 1; retained records: 1; omitted records: 0",
        ],
    );
    assert_contains_all(
        &run.limitations()?,
        &[
            "selected records 1, retained records 1, omitted records 0",
            "Supplementary flow pages: 1 across 1 flows; selected records 1; retained records 1; omitted records 0; each page was analyzed independently",
            "TCP/session/application state was not joined across page boundaries",
        ],
    );
    let manifest = run.manifest()?;
    assert_manifest_u64s(
        &manifest,
        &[
            (
                "/full_source_coverage/analysis/supplementary_pages/pages",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/selected_records",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/retained_records",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/omitted_records",
                0,
            ),
        ],
    )?;
    assert_eq!(
        manifest
            .pointer("/discovery_coverage/status")
            .and_then(Value::as_str),
        Some("partial")
    );
    let source_id = manifest
        .pointer("/full_source_coverage/source/source_id")
        .and_then(Value::as_str)
        .ok_or("source_id")?;
    let expected_len = u64::try_from(body.len())?;
    assert!(
        manifest
            .pointer("/artifacts/0/provenance")
            .and_then(Value::as_array)
            .is_some_and(|ps| {
                ps.iter().any(|o| {
                    o.pointer("/selection/source_ranges")
                        .and_then(Value::as_array)
                        .is_some_and(|rs| {
                            rs.iter().any(|r| {
                                r.get("source").and_then(Value::as_str) == Some(source_id)
                                    && r.get("packet").and_then(Value::as_u64)
                                        == Some(expected_packet)
                                    && r.get("offset").and_then(Value::as_u64)
                                        == Some(expected_offset)
                                    && r.get("length").and_then(Value::as_u64) == Some(expected_len)
                            })
                        })
                })
            })
    );
    Ok(())
}

fn assert_partial_flow_manifest_counts(manifest: &Value, chunks: u64) -> TestResult {
    assert_eq!(
        manifest
            .pointer("/discovery_coverage/status")
            .and_then(Value::as_str),
        Some("partial")
    );
    assert_manifest_u64s(
        manifest,
        &[
            ("/full_source_coverage/analysis/flows", 2),
            ("/full_source_coverage/analysis/incomplete_flows", 1),
            (
                "/full_source_coverage/analysis/selected_flow_records",
                3 + chunks,
            ),
            (
                "/full_source_coverage/analysis/retained_flow_records",
                2 + chunks,
            ),
            ("/full_source_coverage/analysis/omitted_flow_records", 1),
            (
                "/full_source_coverage/analysis/supplementary_pages/flows",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/pages",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/selected_records",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/retained_records",
                1,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/omitted_records",
                0,
            ),
            ("/full_source_coverage/analysis/omitted_tcp_records", 0),
            ("/full_source_coverage/analysis/omitted_fragments", 0),
            ("/full_source_coverage/analysis/omitted_sequence_ranges", 1),
            (
                "/full_source_coverage/analysis/omitted_state_observations",
                0,
            ),
            (
                "/full_source_coverage/analysis/omitted_tcp_bytes",
                12_600_000,
            ),
            (
                "/full_source_coverage/analysis/omitted_tcp_observations",
                210,
            ),
            (
                "/full_source_coverage/analysis/unmeasured_omitted_ranges",
                0,
            ),
            ("/full_source_coverage/cohort_analysis/split_groups", 1),
            (
                "/full_source_coverage/cohort_analysis/oversized_flows_skipped",
                1,
            ),
            (
                "/full_source_coverage/analysis/selection_truncated_flows",
                1,
            ),
            ("/full_source_coverage/analysis/byte_limited_flows", 1),
        ],
    )
}

#[test]
fn partial_flow_reconstruction_omissions_preserve_independent_artifact() -> TestResult {
    let chunk_length = 60_000;
    let long_chunks = Limits::default().bytes / (chunk_length + 54) + 1;
    let run = Run::tshark(
        "limited.pcap",
        &capture_with_independent_http_and_long_flow(BODY, long_chunks, chunk_length)?,
        "",
        &[],
    )?;
    run.assert_code(3);
    assert_eq!(fs::read(run.single_artifact()?)?, BODY);
    let (summary, limitations, manifest) = (run.summary()?, run.limitations()?, run.manifest()?);
    let chunks = u64::try_from(long_chunks)?;
    assert_contains_all(
        &summary,
        &[
            "Full-source ingest: complete to EOF",
            "Per-flow analysis: partial",
            "and known TShark object types: partial",
            "Supplementary flow pages: 1 across 1 flows; selected records: 1; retained records: 1; omitted records: 0",
            "Flow reconstruction omissions: 0 TCP records, 0 fragments, 1 ranges, 12600000 TCP byte positions affected by omitted observations, span limits, or rejected ranges, 210 TCP observations, 0 fragment byte positions affected by omitted observations, span limits, or rejected ranges, 0 fragment observations, 0 state observations, 0 unmeasured ranges (in 1 of 2 Cases)",
        ],
    );
    assert_contains_all(
        &limitations,
        &[
            "1 split groups",
            "1 oversized flows skipped",
            "Supplementary flow pages: 1 across 1 flows; selected records 1; retained records 1; omitted records 0; each page was analyzed independently",
            &format!(
                "Flow analysis selected {} records, retained {long_chunks}, and omitted 1; retention ceilings reached: bytes; reconstruction omissions: 0 TCP records, 0 fragments, 1 ranges, 12600000 TCP byte positions affected by omitted observations, span limits, or rejected ranges, 210 TCP observations, 0 fragment byte positions affected by omitted observations, span limits, or rejected ranges, 0 fragment observations, 0 state observations, 0 unmeasured ranges",
                1 + long_chunks
            ),
        ],
    );
    assert!(
        limitations
            .lines()
            .any(|l| l.starts_with("- Flow ") && l.contains("Flow analysis selected"))
    );
    assert_partial_flow_manifest_counts(&manifest, chunks)
}

#[test]
fn supplementary_page_reconstruction_omissions_isolated_from_primary_flow() -> TestResult {
    let r2 = Run::tshark(
        "supp.pcap",
        &capture_with_supplementary_range_omission()?,
        "",
        &[],
    )?;
    r2.assert_code(3);
    let m2 = r2.manifest()?;
    assert_eq!(
        m2.pointer("/discovery_coverage/status")
            .and_then(Value::as_str),
        Some("partial")
    );
    let p = "/full_source_coverage/analysis/supplementary_pages/reconstruction_omissions";
    assert_manifest_u64s(
        &m2,
        &[
            (
                "/full_source_coverage/analysis/supplementary_pages/pages",
                2,
            ),
            (
                "/full_source_coverage/analysis/supplementary_pages/selected_records",
                u64::try_from(Limits::default().units + 2)?,
            ),
            (&format!("{p}/cases"), 2),
            (&format!("{p}/cases_with_omissions"), 1),
            (&format!("{p}/omitted_tcp_records"), 0),
            (&format!("{p}/omitted_fragments"), 0),
            (&format!("{p}/omitted_sequence_ranges"), 1),
            (&format!("{p}/omitted_tcp_bytes"), 1),
            (&format!("{p}/omitted_tcp_observations"), 1),
            (&format!("{p}/omitted_fragment_bytes"), 0),
            (&format!("{p}/omitted_fragment_observations"), 0),
            (&format!("{p}/unmeasured_omitted_ranges"), 0),
            (&format!("{p}/omitted_state_observations"), 0),
        ],
    )?;
    for f in [
        "omitted_tcp_records",
        "omitted_fragments",
        "omitted_sequence_ranges",
        "omitted_tcp_bytes",
        "omitted_tcp_observations",
        "omitted_fragment_bytes",
        "omitted_fragment_observations",
        "unmeasured_omitted_ranges",
        "omitted_state_observations",
    ] {
        assert_eq!(
            manifest_u64(&m2, &format!("/full_source_coverage/analysis/{f}"))?,
            0,
            "leaked {f}"
        );
    }
    let page_msg = "Supplementary page reconstruction omissions: 0 TCP records, 0 fragments, 1 ranges, 1 TCP byte positions affected by omitted observations, span limits, or rejected ranges, 1 TCP observations, 0 fragment byte positions affected by omitted observations, span limits, or rejected ranges, 0 fragment observations, 0 state observations, 0 unmeasured ranges (in 1 of 2 Cases)";
    assert_contains_all(&r2.summary()?, &["Per-flow analysis: partial", page_msg]);
    assert!(r2.limitations()?.contains(page_msg));
    Ok(())
}

#[test]
fn stdin_export_tshark_and_publication_transition() -> TestResult {
    let capture = capture_with_http_body(BODY)?;
    let empty = tempfile::tempdir()?;

    // Missing tshark (optional vs required)
    for (flags, expected) in [(&[][..], 0), (&["--require-tshark"][..], 3)] {
        let run = Run::stdin(&capture, empty.path(), flags)?;
        run.assert_code(expected);
        assert_eq!(fs::read(run.single_artifact()?)?, BODY);
        assert_contains_all(
            &run.summary()?,
            &[
                "TShark executable not found: tshark",
                "Artifact discovery within retained supported-transport flow Cases, bounded unordered source/scope/IP-pair cohorts, and known TShark object types: partial",
            ],
        );
    }

    // Stdin with fake tshark
    #[cfg(unix)]
    {
        let exe = install_tshark(
            empty.path(),
            "printf '%s' 'stdin object' > \"$destination/object\"",
        )?;
        let run = Run::stdin(&capture, &exe, &["--require-tshark"])?;
        run.assert_code(0);
        let bytes: Vec<_> = run
            .artifacts()?
            .iter()
            .map(fs::read)
            .collect::<Result<_, _>>()?;
        assert_eq!(bytes.len(), 2);
        assert_eq!(
            bytes
                .iter()
                .filter(|b| b.as_slice() == b"stdin object")
                .count(),
            1
        );
        assert_eq!(bytes.iter().filter(|b| b.as_slice() == BODY).count(), 1);
    }

    // Stdin progress JSON publication transition
    let run = Run::stdin(&capture, empty.path(), &["--progress", "json"])?;
    run.assert_code(0);
    let last = std::str::from_utf8(&run.output.stderr)?
        .lines()
        .last()
        .ok_or("final snapshot")?;
    let snap: Value = serde_json::from_str(last)?;
    let rec = snap
        .pointer("/recovery_transitions/records")
        .and_then(Value::as_array)
        .ok_or("records")?
        .iter()
        .find(|r| {
            r.get("stage") == Some(&json!("publication"))
                && r.get("outcome") == Some(&json!("published"))
        })
        .ok_or("published transition missing")?;
    assert_eq!(
        rec.pointer("/sample/detail/source_basis")
            .and_then(Value::as_str),
        Some("staged_manifest")
    );
    assert_eq!(
        rec.pointer("/sample/detail/source_set_sha256")
            .and_then(Value::as_str),
        Some(l2_workbench::sha256(&capture).as_str())
    );
    assert_eq!(
        rec.pointer("/sample/detail/artifact/sha256")
            .and_then(Value::as_str),
        Some(l2_workbench::sha256(BODY).as_str())
    );
    Ok(())
}

#[test]
fn fragmented_and_unsupported_link_capture_scopes() -> TestResult {
    // Fragmented packet scope
    let mut mixed = capture_with_http_body(BODY)?;
    append_record(&mut mixed, 2, &ipv4_fragment_frame()?)?;
    let run = Run::tshark("mixed.pcap", &mixed, "", &[])?;
    run.assert_code(0);
    assert_eq!(run.artifacts()?.len(), 1);
    assert!(
        run.summary()?
            .starts_with("L2Solver capture export\nOverall export: complete (exit status 0)\n")
    );
    assert_contains_all(
        &run.summary()?,
        &[
            "Full-source ingest: complete to EOF",
            "Artifact discovery within retained supported-transport flow Cases, bounded unordered source/scope/IP-pair cohorts, and known TShark object types: complete",
        ],
    );
    assert_contains_all(
        &run.limitations()?,
        &[
            "1 packets without supported transport are outside that scope",
            "fragments not assigned to an indexed flow",
        ],
    );
    let m = run.manifest()?;
    assert_eq!(
        (
            m.get("export_status").and_then(Value::as_str),
            m.pointer("/discovery_coverage/status")
                .and_then(Value::as_str)
        ),
        (Some("complete"), Some("complete"))
    );
    assert_eq!(
        m.get("incomplete_components")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_manifest_u64s(
        &m,
        &[
            (
                "/full_source_coverage/source/bytes",
                u64::try_from(mixed.len())?,
            ),
            (
                "/full_source_coverage/source/packets_without_supported_transport",
                1,
            ),
        ],
    )?;

    // Unsupported link type
    let mut unsup = capture_with_http_body(BODY)?;
    unsup
        .get_mut(20..24)
        .ok_or("link type")?
        .copy_from_slice(&147_u32.to_le_bytes());
    let u = Run::tshark("unsup.pcap", &unsup, "", &[])?;
    u.assert_code(0);
    assert_contains_all(
        &u.summary()?,
        &[
            "Supported transport records: 0",
            "Native transport analysis: not performed; no source records had a supported transport envelope",
        ],
    );
    Ok(())
}

#[test]
fn packet_block_drop_count_makes_export_partial() -> TestResult {
    let dropped = capture_with_packet_block_drops(&capture_with_http_body(BODY)?, 7)?;
    let d = Run::export_bytes("drops.pcapng", &dropped)?;
    d.assert_code(3);
    assert!(
        d.summary()?
            .contains("Overall export: partial (exit status 3)")
    );
    let src_id = format!("sha256:{}", l2_workbench::sha256(&dropped));
    let quality = format!(
        "Source {src_id} acquisition quality is unverified (authority: source_declared); analysis is scoped to captured bytes"
    );
    assert_contains_all(
        &d.limitations()?,
        &[
            "Obsolete Packet Blocks report 7 packets dropped between captured packets",
            &format!("Case limitation applies to 1 flow Cases and 0 cohort Cases: {quality}"),
            &format!(
                "- Flow 1: Source {src_id} reports 7 packets dropped between packets in obsolete Packet Blocks; analysis is scoped to the packets present"
            ),
        ],
    );
    let dm = d.manifest()?;
    assert_eq!(
        dm.get("export_status").and_then(Value::as_str),
        Some("partial")
    );
    assert_eq!(
        manifest_u64(
            &dm,
            "/full_source_coverage/source/collection_summary/packet_block_packets_dropped"
        )?,
        7
    );
    assert!(
        dm.get("incomplete_components")
            .and_then(Value::as_array)
            .ok_or("components")?
            .iter()
            .any(|c| {
                c.get("component") == Some(&json!("source_collection"))
                    && c.get("reason")
                        == Some(&json!(
                            "7 packets reported dropped between obsolete Packet Blocks"
                        ))
            })
    );
    Ok(())
}

fn export(capture: &Path, destination: Option<&Path>) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.arg("export").arg(capture);
    if let Some(destination) = destination {
        command.arg("--output").arg(destination);
    }
    run_with_private_xdg_directories(command)
}

fn run_with_private_xdg_directories(mut command: Command) -> Result<Output, std::io::Error> {
    let directories = tempfile::tempdir()?;
    let (cache_home, state_home) = (
        directories.path().join("cache"),
        directories.path().join("state"),
    );
    fs::create_dir(&cache_home)?;
    fs::create_dir(&state_home)?;
    command
        .env("XDG_CACHE_HOME", cache_home)
        .env("XDG_STATE_HOME", state_home)
        .output()
}

fn is_report(path: &Path) -> bool {
    path.file_name().is_some_and(|n| {
        matches!(
            n.to_str(),
            Some(
                "summary.txt"
                    | "limitations.txt"
                    | "manifest.json"
                    | "evidence.jsonl"
                    | "evidence.jsonl.gz"
            )
        )
    })
}

fn manifest_u64(manifest: &Value, pointer: &str) -> TestResult<u64> {
    manifest
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("manifest count is missing at {pointer}").into())
}

fn artifact_paths(directory: &Path) -> TestResult<Vec<PathBuf>> {
    Ok(fs::read_dir(directory)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|p| !is_report(p))
        .collect())
}

fn export_with_tshark(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
) -> Result<Output, std::io::Error> {
    export_with_tshark_flags(capture, destination, executable_directory, &[])
}

fn export_with_tshark_flags(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
    flags: &[&str],
) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .arg("export")
        .arg(capture)
        .arg("--output")
        .arg(destination)
        .args(flags)
        .env("PATH", executable_directory);
    run_with_private_xdg_directories(command)
}

#[cfg(unix)]
fn find_program(name: &str) -> TestResult<PathBuf> {
    let search_path = std::env::var_os("PATH").ok_or("PATH is unavailable")?;
    for dir in std::env::split_paths(&search_path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate.canonicalize()?);
        }
    }
    Err(format!("required test program is unavailable: {name}").into())
}

#[cfg(unix)]
fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

#[cfg(unix)]
fn install_tshark(directory: &Path, export: &str) -> TestResult<PathBuf> {
    install_tshark_for_protocol(directory, &["http", "ftp-data"], "http", export)
}

#[cfg(unix)]
fn install_tshark_for_protocol(
    directory: &Path,
    protocols: &[&str],
    export_protocol: &str,
    export: &str,
) -> TestResult<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    if protocols.is_empty()
        || !protocols.contains(&export_protocol)
        || protocols
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err("fake TShark protocol types must be safe listed names".into());
    }
    let type_list = protocols
        .iter()
        .map(|p| format!("'     {p}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let exe_dir = directory.join("fake-bin");
    fs::create_dir(&exe_dir)?;
    let exe = exe_dir.join("tshark");
    let script = r#"#!/bin/sh
set -eu
if [ "$1" = -n ] && [ "$2" = -v ]; then printf '%s\n' 'TShark (Wireshark) 4.6.10'; exit 0; fi
if [ "$1" = -G ] && [ "$2" = currentprefs ]; then while IFS= read -r line; do printf '%s\n' "$line"; done < "$WIRESHARK_CONFIG_DIR/profiles/$5/preferences"; exit 0; fi
for argument in "$@"; do if [ "$argument" = help ]; then printf '%s\n' 'The available export object types for the "--export-objects" option are:' __TYPE_LIST__; exit 0; fi; done
capture_file=; destination=; read_capture=0
for argument in "$@"; do
  if [ "$read_capture" -eq 1 ]; then capture_file=$argument; read_capture=0; continue; fi
  case "$argument" in -r) read_capture=1 ;; esac
done
case "$capture_file" in /work/capture.bin) ;; *) exit 67 ;; esac
[ -f "$capture_file" ] && [ ! -L "$capture_file" ] || exit 68
for argument in "$@"; do
  case "$argument" in __EXPORT_PROTOCOL__,*) destination="${argument#__EXPORT_PROTOCOL__,}"; [ -d "$destination" ] || exit 69; __EXPORT__ ;; esac
done
exit 0
"#
    .replace("__TYPE_LIST__", &type_list)
    .replace("__EXPORT_PROTOCOL__", export_protocol)
    .replace("__EXPORT__", export);
    fs::write(&exe, script)?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
    Ok(exe_dir)
}

fn empty_capture() -> Vec<u8> {
    let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&65_535_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes
}

fn tiny_png() -> TestResult<Vec<u8>> {
    tiny_png_with_rgb([1, 2, 3])
}

fn tiny_png_with_rgb(pixel: [u8; 3]) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&pixel)?;
    Ok(bytes)
}

fn stored_archive(entries: &[(&str, &[u8])]) -> TestResult<Vec<u8>> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in entries {
        archive.start_file(*name, options)?;
        archive.write_all(bytes)?;
    }
    Ok(archive.finish()?.into_inner())
}

fn capture_with_http_body(body: &[u8]) -> TestResult<Vec<u8>> {
    capture_with_declared_http_body(body, body.len())
}

fn capture_with_partial_http_body(body: &[u8]) -> TestResult<Vec<u8>> {
    capture_with_declared_http_body(body, body.len().checked_add(1).ok_or("overflow")?)
}

fn capture_with_declared_http_body(body: &[u8], declared_length: usize) -> TestResult<Vec<u8>> {
    let mut payload = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {declared_length}\r\n\r\n"
    )
    .into_bytes();
    payload.extend_from_slice(body);
    capture_from_frames(&[tcp_frame(100, 0x02, b"")?, tcp_frame(101, 0x18, &payload)?])
}

fn capture_with_ftp_candidate(body: &[u8]) -> TestResult<Vec<u8>> {
    let (epsv, retr, prelim, done) = (
        b"229 Entering Extended Passive Mode (|||10000|)\r\n",
        b"RETR example.txt\r\n",
        b"150 Opening data connection\r\n",
        b"226 Transfer complete\r\n",
    );
    let after_epsv = 501_u32
        .checked_add(u32::try_from(epsv.len())?)
        .ok_or("ovf")?;
    let after_retr = 107_u32
        .checked_add(u32::try_from(retr.len())?)
        .ok_or("ovf")?;
    let after_prelim = after_epsv
        .checked_add(u32::try_from(prelim.len())?)
        .ok_or("ovf")?;
    let after_data = 801_u32
        .checked_add(u32::try_from(body.len())?)
        .ok_or("ovf")?;
    capture_from_frames(&[
        tcp_frame_on_connection(40_000, 21, false, 100, 0, 0x02, b"")?,
        tcp_frame_on_connection(40_000, 21, true, 500, 101, 0x12, b"")?,
        tcp_frame_on_connection(40_000, 21, false, 101, 501, 0x18, b"EPSV\r\n")?,
        tcp_frame_on_connection(40_000, 21, true, 501, 107, 0x18, epsv)?,
        tcp_frame_on_connection(40_001, 10_000, false, 400, 0, 0x02, b"")?,
        tcp_frame_on_connection(40_001, 10_000, true, 800, 401, 0x12, b"")?,
        tcp_frame_on_connection(40_001, 10_000, false, 401, 801, 0x10, b"")?,
        tcp_frame_on_connection(40_000, 21, false, 107, after_epsv, 0x18, retr)?,
        tcp_frame_on_connection(40_000, 21, true, after_epsv, after_retr, 0x18, prelim)?,
        tcp_frame_on_connection(40_001, 10_000, true, 801, 401, 0x18, body)?,
        tcp_frame_on_connection(40_001, 10_000, false, 401, after_data, 0x10, b"")?,
        tcp_frame_on_connection(40_001, 10_000, true, after_data, 401, 0x11, b"")?,
        tcp_frame_on_connection(40_000, 21, true, after_prelim, after_retr, 0x18, done)?,
    ])
}

fn capture_with_late_http(
    body: &[u8],
    filler_count: usize,
    filler_length: usize,
) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut filler = vec![0; filler_length];
    filler
        .get_mut(12..14)
        .ok_or("filler")?
        .copy_from_slice(&0x88b5_u16.to_be_bytes());
    let mut num = 0_u32;
    for _ in 0..filler_count {
        append_record(&mut capture, num, &filler)?;
        num = num.checked_add(1).ok_or("ovf")?;
    }
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    Ok(capture)
}

fn capture_with_late_same_flow_http(body: &[u8]) -> TestResult<(Vec<u8>, u64, u64)> {
    let limits = Limits::default();
    let mut capture = empty_capture();
    let (mut ts, mut count, mut seq) = (0_u32, 0_u64, 100_u32);
    let syn = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x02, b"")?;
    let mut prefix_bytes = u64::try_from(syn.len())?;
    append_record(&mut capture, ts, &syn)?;
    (ts, count, seq) = (ts + 1, count + 1, seq + 1);

    let payload = vec![b'x'; 60_000];
    let full_len = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &payload)?.len();
    let remaining = limits.bytes.checked_sub(syn.len()).ok_or("rem")?;
    for _ in 0..(remaining / full_len) {
        let frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &payload)?;
        append_record(&mut capture, ts, &frame)?;
        (ts, count, seq, prefix_bytes) = (
            ts + 1,
            count + 1,
            seq + u32::try_from(payload.len())?,
            prefix_bytes + u64::try_from(frame.len())?,
        );
    }
    let partial_payload_bytes = (remaining % full_len)
        .checked_sub(full_len - payload.len())
        .ok_or("partial")?;
    if partial_payload_bytes != 0 {
        let partial = vec![b'x'; partial_payload_bytes];
        let frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &partial)?;
        append_record(&mut capture, ts, &frame)?;
        (ts, count, seq, prefix_bytes) = (
            ts + 1,
            count + 1,
            seq + u32::try_from(partial.len())?,
            prefix_bytes + u64::try_from(frame.len())?,
        );
    }
    if prefix_bytes != u64::try_from(limits.bytes)? {
        return Err("prefix did not fill budget".into());
    }

    let header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut req = header.as_bytes().to_vec();
    req.extend_from_slice(body);
    let req_frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &req)?;
    let hdr_len = req_frame.len().checked_sub(req.len()).ok_or("hdr")?;
    let body_offset =
        u64::try_from(capture.len())? + 16 + u64::try_from(hdr_len)? + u64::try_from(header.len())?;
    append_record(&mut capture, ts, &req_frame)?;
    Ok((capture, count + 1, body_offset))
}

fn capture_with_http_flows(flows: &[(u16, &[u8])]) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    for (port, body) in flows {
        append_frames(&mut capture, &mut num, &http_flow_frames(*port, 443, body)?)?;
    }
    Ok(capture)
}

fn capture_with_http_and_peer(body: &[u8]) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    append_frames(
        &mut capture,
        &mut num,
        &[
            tcp_frame_on_connection(40_001, 9_001, false, 100, 0, 0x02, b"")?,
            tcp_frame_on_connection(40_001, 9_001, false, 101, 0, 0x18, b"peer traffic")?,
        ],
    )?;
    Ok(capture)
}

fn capture_with_independent_http_and_long_flow(
    body: &[u8],
    long_chunks: usize,
    chunk_len: usize,
) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    let mut seq = 100_u32;
    append_record(
        &mut capture,
        num,
        &tcp_frame_on_connection(40_001, 9_001, false, seq, 0, 0x02, b"")?,
    )?;
    (num, seq) = (num + 1, seq + 1);
    let payload = vec![b'x'; chunk_len];
    let step = u32::try_from(chunk_len)?;
    for _ in 0..long_chunks {
        append_record(
            &mut capture,
            num,
            &tcp_frame_on_connection(40_001, 9_001, false, seq, 0, 0x18, &payload)?,
        )?;
        (num, seq) = (num + 1, seq + step);
    }
    Ok(capture)
}

fn http_flow_frames(client_port: u16, server_port: u16, body: &[u8]) -> TestResult<Vec<Vec<u8>>> {
    let mut request = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    Ok(vec![
        tcp_frame_on_connection(client_port, server_port, false, 100, 0, 0x02, b"")?,
        tcp_frame_on_connection(client_port, server_port, false, 101, 0, 0x18, &request)?,
    ])
}

fn append_frames(capture: &mut Vec<u8>, next_record: &mut u32, frames: &[Vec<u8>]) -> TestResult {
    for frame in frames {
        append_record(capture, *next_record, frame)?;
        *next_record = next_record.checked_add(1).ok_or("ovf")?;
    }
    Ok(())
}

fn append_record(capture: &mut Vec<u8>, number: u32, frame: &[u8]) -> TestResult {
    capture.extend_from_slice(&1_u32.to_le_bytes());
    capture.extend_from_slice(&number.to_le_bytes());
    let length = u32::try_from(frame.len())?.to_le_bytes();
    capture.extend_from_slice(&length);
    capture.extend_from_slice(&length);
    capture.extend_from_slice(frame);
    Ok(())
}

fn ipv4_fragment_frame() -> TestResult<Vec<u8>> {
    let payload = b"fragment";
    let total = 20_u16 + u16::try_from(payload.len())?;
    let mut frame = vec![0; 14 + 20];
    frame
        .get_mut(12..14)
        .ok_or("eth")?
        .copy_from_slice(&0x0800_u16.to_be_bytes());
    frame.get_mut(14..15).ok_or("ver")?.copy_from_slice(&[0x45]);
    frame.get_mut(16..24).ok_or("ip")?.copy_from_slice(&[
        total.to_be_bytes()[0],
        total.to_be_bytes()[1],
        0,
        42,
        0x20,
        0x01,
        64,
        17,
    ]);
    frame
        .get_mut(26..34)
        .ok_or("addr")?
        .copy_from_slice(&[192, 0, 2, 30, 198, 51, 100, 40]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn capture_from_frames(frames: &[Vec<u8>]) -> TestResult<Vec<u8>> {
    let mut bytes = empty_capture();
    for (index, frame) in frames.iter().enumerate() {
        append_record(&mut bytes, u32::try_from(index)?, frame)?;
    }
    Ok(bytes)
}

fn capture_with_supplementary_range_omission() -> TestResult<Vec<u8>> {
    let limits = Limits::default();
    let page_obs = l2_workbench::tcp_range::MAX_OBSERVATIONS + 1;
    let mut frames = Vec::with_capacity(limits.units * 2 + 2);
    frames.push(tcp_frame(100, 0x02, b"")?);
    for _ in 1..limits.units {
        frames.push(tcp_frame(101, 0x10, b"")?);
    }
    for offset in 0..page_obs {
        frames.push(tcp_frame(10_000 + u32::try_from(offset)?, 0x18, b"x")?);
    }
    let after = 10_000 + u32::try_from(page_obs)?;
    for _ in page_obs..(limits.units + 2) {
        frames.push(tcp_frame(after, 0x10, b"")?);
    }
    capture_from_frames(&frames)
}

fn tcp_frame(sequence: u32, flags: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    tcp_frame_on_connection(40_000, 443, false, sequence, 0, flags, payload)
}

fn tcp_frame_on_connection(
    client_port: u16,
    server_port: u16,
    reverse: bool,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    payload: &[u8],
) -> TestResult<Vec<u8>> {
    let ip_length = 40 + payload.len();
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    frame.extend_from_slice(&u16::try_from(ip_length)?.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
    let (src_ip, dst_ip, src_port, dst_port) = if reverse {
        ([192, 0, 2, 20], [192, 0, 2, 10], server_port, client_port)
    } else {
        ([192, 0, 2, 10], [192, 0, 2, 20], client_port, server_port)
    };
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&acknowledgement.to_be_bytes());
    frame.extend_from_slice(&[0x50, flags, 0x04, 0x00, 0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn capture_with_packet_block_drops(
    classic_capture: &[u8],
    drops_count: u16,
) -> TestResult<Vec<u8>> {
    let mut reader = l2_pcap::CaptureReader::new(Cursor::new(classic_capture))?;
    let first = reader.next_packet()?.ok_or("no packets")?;
    let ts = first.metadata().timestamp().ok_or("no timestamp")?;
    let cfg = l2_pcap::InterfaceConfig::new_with_link_type(
        first.metadata().link_type(),
        65_535,
        ts.resolution(),
        ts.offset_seconds(),
        first.metadata().fcs(),
    )?;
    let mut writer = l2_pcap::PcapNgWriter::new(Vec::new(), 1_048_576)?;
    writer.add_interface(first.metadata().interface(), cfg)?;
    writer.write_frame(&first)?;
    while let Some(frame) = reader.next_packet()? {
        writer.write_frame(&frame)?;
    }
    writer.finish()?;
    let mut bytes = writer.into_inner();
    let (mut cursor, mut blocks) = (0_usize, 0_u32);
    while cursor < bytes.len() {
        let hdr = bytes.get(cursor..cursor + 8).ok_or("hdr")?;
        let btype = u32::from_le_bytes(hdr.get(..4).ok_or("bt")?.try_into()?);
        let blen = usize::try_from(u32::from_le_bytes(hdr.get(4..8).ok_or("bl")?.try_into()?))?;
        let end = cursor.checked_add(blen).ok_or("ovf")?;
        if blen < 12 || end > bytes.len() {
            return Err("invalid block length".into());
        }
        if btype == 6 {
            bytes
                .get_mut(cursor..cursor + 4)
                .ok_or("bt")?
                .copy_from_slice(&2_u32.to_le_bytes());
            if blocks == 1 {
                bytes
                    .get_mut(cursor + 10..cursor + 12)
                    .ok_or("drops")?
                    .copy_from_slice(&drops_count.to_le_bytes());
            }
            blocks += 1;
        }
        cursor = end;
    }
    if blocks < 2 {
        return Err("need two enhanced packet blocks".into());
    }
    Ok(bytes)
}
