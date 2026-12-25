use super::support::*;
use serde_json::{Value, json};
use std::fs;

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
