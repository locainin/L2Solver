#[cfg(unix)]
use super::super::support::install_tshark;
use super::super::support::{
    BODY, FTP_BODY, Run, TestResult, append_record, assert_contains_all, assert_manifest_u64s,
    capture_with_http_and_peer, capture_with_http_body, capture_with_http_flows,
    capture_with_packet_block_drops, ipv4_fragment_frame, manifest_u64,
};
use serde_json::{Value, json};
use std::fs;

#[test]
fn multi_flow_limitations_keep_individual_observations() -> TestResult {
    // Shared case limitations deduplicated across flows and cohorts
    let run = Run::tshark(
        "shared.pcap",
        &capture_with_http_flows(&[(40_000, BODY), (40_001, FTP_BODY)])?,
        "",
        &[],
    )?;
    run.assert_code(0);
    let lim = run.limitations()?;
    let reason = "Capture order and header addresses do not establish ownership, delivery, causality, or malicious intent";
    assert_eq!(lim.matches(reason).count(), 1);
    assert!(
        lim.lines()
            .nth(1)
            .is_some_and(|line| line.starts_with("Recovery omission entries:"))
    );
    // Grouping affects the human report only. Every Case keeps its own observation
    let (_, _, evidence) = super::super::artifacts::decode_evidence_sidecar(&run.dest)?;
    assert_eq!(
        std::str::from_utf8(&evidence)?
            .lines()
            .filter(|line| line.contains(reason))
            .count(),
        3
    );
    assert!(lim.contains("Case ordinals: 1-3 (2 flow, 1 cohort)"));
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

    Ok(())
}

#[test]
fn duplicate_flows_merge_provenance() -> TestResult {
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

    Ok(())
}

#[test]
fn cohort_suppresses_duplicate_native_http_origin() -> TestResult {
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
            &format!("- Flow 1: {quality}"),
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
