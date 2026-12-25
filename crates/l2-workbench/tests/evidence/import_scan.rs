use super::{TestResult, node};
use l2_workbench::evidence::{
    Case, ImportScanMode, ImportScanOptions, ImportScanReport, MAX_BLOB_TOTAL_BYTES,
    MAX_IMPORT_FINDINGS, Node, SourceRange,
};
use serde_json::{Value, json};

fn scan(case: &mut Case, label: &str, kind: &str, bytes: &[u8]) -> TestResult<ImportScanReport> {
    Ok(case.scan_import_with_options(label, kind, bytes, ImportScanOptions::default())?)
}

fn node_by_kind<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("{kind} node was not recorded").into())
}

fn first_range(item: &Node) -> TestResult<&SourceRange> {
    item.ranges
        .first()
        .ok_or_else(|| format!("{} range was not recorded", item.kind).into())
}

#[test]
fn import_extracts_ip_ascii_and_file_signature_source_offsets() -> TestResult {
    let mut case = Case::new();
    let bytes = b"host=192.0.2.1\nname=sample\n";
    let report = scan(&mut case, "settings.txt", "text", bytes)?;
    assert_eq!(
        (
            report.ipv4_literals,
            report.source_complete,
            report.scan_complete,
            report.scanned_bytes,
            report.unscanned_bytes,
            report.source_node_id,
        ),
        (1, true, true, bytes.len(), 0, 1)
    );
    assert!(report.ascii_strings >= 1 && case.collection_complete());
    assert!(report.node_ids.iter().all(|id| *id > report.source_node_id));
    let ipv4 = first_range(node_by_kind(&case, "ipv4_literal")?)?;
    assert_eq!((ipv4.offset, ipv4.length, ipv4.packet), (5, 9, None));
    let ascii = first_range(node_by_kind(&case, "ascii_string")?)?;
    assert_eq!((ascii.offset, ascii.length), (0, 14));
    case.validate()?;

    let mut sig_case = Case::new();
    let report = scan(
        &mut sig_case,
        "image.bin",
        "binary",
        b"\x89PNG\r\n\x1a\nimported bytes",
    )?;
    assert_eq!(report.file_signatures, 1);
    let sig = node_by_kind(&sig_case, "file_signature_match")?;
    let sig_range = first_range(sig)?;
    assert_eq!(
        (sig_range.offset, sig_range.length, sig_range.packet),
        (0, 8, None)
    );
    assert_eq!(sig.details.get("rule_id"), Some(&json!("png")));
    assert_eq!(sig.details.pointer("/catalogue/version"), Some(&json!(2)));
    assert_eq!(
        sig.details.pointer("/catalogue/reviewed_on"),
        Some(&json!("2026-10-22"))
    );
    assert!(
        sig.details
            .get("interpretation")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("candidate"))
    );

    let mut v6_case = Case::new();
    let report = scan(
        &mut v6_case,
        "addresses.txt",
        "text",
        b"[2001:db8::1] service=192.0.2.1:443",
    )?;
    assert_eq!((report.ipv6_literals, report.ipv4_literals), (1, 1));
    let (r6, r4) = (
        first_range(node_by_kind(&v6_case, "ipv6_literal")?)?,
        first_range(node_by_kind(&v6_case, "ipv4_literal")?)?,
    );
    assert_eq!((r6.offset, r6.length, r4.offset, r4.length), (1, 11, 22, 9));
    Ok(())
}

#[test]
fn finding_free_and_attachment_mode_imports_preserve_completeness_and_blobs() -> TestResult {
    let mut empty = Case::new();
    let report = scan(&mut empty, "bytes.bin", "binary", b"\0\xff")?;
    assert_eq!(
        (
            report.retained_findings,
            report.source_complete,
            report.scan_complete
        ),
        (0, true, true)
    );
    assert!(!report.limitations.is_empty() && empty.collection_complete());

    let no_scan = ImportScanOptions {
        mode: ImportScanMode::None,
        ..ImportScanOptions::default()
    };
    let repeated = b"entry-value\0".repeat(5_000);
    let mut attached = Case::new();
    let report = attached.scan_import_with_options("large.txt", "binary", &repeated, no_scan)?;
    assert_eq!(
        (
            report.source_complete,
            report.scan_complete,
            report.scanned_bytes,
            report.unscanned_bytes,
            report.retained_findings,
            report.omitted_findings,
        ),
        (true, false, 0, repeated.len(), 0, 0)
    );
    assert_eq!(attached.nodes().len(), 1);
    assert_eq!(
        attached.nodes().first().map(|n| n.kind.as_str()),
        Some("imported_source")
    );
    assert_eq!(
        attached.blobs().first().map(|b| b.bytes.as_slice()),
        Some(repeated.as_slice())
    );
    attached.validate()?;

    let mut large = Case::new();
    let bytes = vec![0xA5; 1_048_577];
    let report = large.scan_import_with_options("large.bin", "binary", &bytes, no_scan)?;
    assert_eq!(
        (report.source_length, report.source_complete),
        (u64::try_from(bytes.len())?, true)
    );
    assert_eq!(
        large.blobs().first().map(|b| b.bytes.len()),
        Some(bytes.len())
    );
    large.validate()?;
    Ok(())
}

#[test]
fn scan_limits_omitted_findings_blob_quota_and_error_atomicity() -> TestResult {
    let bytes = b"first-string\0second-string";
    let mut partial = Case::new();
    let opts = ImportScanOptions {
        max_scan_bytes: 12,
        ..ImportScanOptions::default()
    };
    let report = partial.scan_import_with_options("partial.bin", "binary", bytes, opts)?;
    assert_eq!(
        (
            report.scanned_offset,
            report.scanned_bytes,
            report.unscanned_bytes,
            report.scan_complete,
            report.source_complete
        ),
        (0, 12, bytes.len() - 12, false, true)
    );

    let mut capped = Case::new();
    let opts = ImportScanOptions {
        max_findings: 2,
        ..ImportScanOptions::default()
    };
    let report = capped.scan_import_with_options(
        "many-strings.bin",
        "binary",
        &b"text\0".repeat(9),
        opts,
    )?;
    assert_eq!(
        (
            report.ascii_strings,
            report.retained_findings,
            report.omitted_findings,
            report.source_complete,
            report.scan_complete
        ),
        (9, 2, 7, true, false)
    );
    assert!(capped.collection_complete());

    let mut default_cap = Case::new();
    let report = scan(
        &mut default_cap,
        "many-strings.bin",
        "binary",
        &b"text\0".repeat(MAX_IMPORT_FINDINGS + 2),
    )?;
    assert!(report.source_complete && !report.scan_complete && default_cap.collection_complete());
    assert!(report.omitted_findings > 0 && default_cap.nodes().len() <= MAX_IMPORT_FINDINGS + 1);
    assert!(
        report
            .limitations
            .iter()
            .any(|t| t.contains("observations were omitted"))
    );

    let mut atomic = Case::new();
    node(&mut atomic, "existing", json!({}))?;
    let before = atomic.try_clone()?;
    assert!(scan(&mut atomic, "invalid\nlabel", "binary", b"contents").is_err());
    assert_eq!(atomic, before);

    let mut full = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES)?;
    let blob = full.add_blob(&vec![0x5a; MAX_BLOB_TOTAL_BYTES])?;
    full.add_node("retained_blob", Some(&blob), Vec::new(), json!({}))?;
    let report = scan(&mut full, "small.bin", "binary", b"\0\xff")?;
    assert!(
        !report.blob_retained
            && !report.source_complete
            && report.scan_complete
            && !full.collection_complete()
    );
    full.validate()?;
    Ok(())
}
