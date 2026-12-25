use super::support::*;
use l2_workbench::reconstruction::Limits;
use serde_json::{Value, json};
use std::fs;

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
