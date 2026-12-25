use super::super::support::{
    BODY, Run, TestResult, assert_contains_all, assert_manifest_u64s,
    capture_with_independent_http_and_long_flow, capture_with_late_http,
    capture_with_late_same_flow_http, capture_with_supplementary_range_omission, manifest_u64,
    tiny_png,
};
use l2_workbench::reconstruction::Limits;
use serde_json::Value;
use std::fs;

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
