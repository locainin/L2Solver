mod application_limits;
mod artifacts;
mod carrier_cohorts;
mod cooked;
mod fragments;
mod ftp;
mod http_chunks;
mod large_runs;
mod link_type;
mod memory;
mod parser_validity;
mod provenance;
mod selected;
mod timestamps;
mod truncated;
mod window;

use crate::reconstruction::support;
use crate::support::{TestResult, case_support};
use case_support::located_records;
use l2_capture::CapturedFrame;
use l2_workbench::{
    investigation::{BuildInput, BuildResult, Record, build},
    sha256,
};
use serde_json::json;
use support::{fragment, frame, tcp};

fn build_located(label: &str, frames: Vec<CapturedFrame>) -> TestResult<BuildResult> {
    let (records, length) = located_records(frames)?;
    let frames_seen = u64::try_from(records.len())?;
    build(BuildInput {
        label,
        length,
        sha256_hex: &sha256(label.as_bytes()),
        records: &records,
        frames_seen,
    })
}

fn build_numbered(
    label: &str,
    length: u64,
    frames_seen: u64,
    frames: Vec<CapturedFrame>,
) -> TestResult<BuildResult> {
    let records = frames
        .into_iter()
        .enumerate()
        .map(|(i, frame)| -> TestResult<Record> {
            Ok(Record {
                number: u32::try_from(i + 1)?,
                frame,
            })
        })
        .collect::<TestResult<Vec<_>>>()?;
    build(BuildInput {
        label,
        length,
        sha256_hex: &sha256(label.as_bytes()),
        records: &records,
        frames_seen,
    })
}

#[test]
fn investigation_recovers_body_and_chunked_mapping_receipts() -> TestResult {
    let payload = b"POST /data HTTP/1.1\r\nContent-Length: 4\r\n\r\n4142";
    let result = build_located(
        "http.pcap",
        vec![
            tcp(false, 100, 2, b"")?,
            tcp(false, 101, 0x18, payload)?,
            tcp(false, 101 + u32::try_from(payload.len())?, 0x11, b"")?,
        ],
    )?;
    result.case.validate()?;
    let body = result
        .case
        .nodes()
        .iter()
        .find(|n| n.kind == "http_body")
        .ok_or("missing HTTP body")?;
    let blob = result
        .case
        .blobs()
        .iter()
        .find(|b| Some(&b.id) == body.blob.as_ref())
        .ok_or("missing body blob")?;
    assert_eq!(blob.bytes, b"4142");
    assert_eq!(body.ranges.first().and_then(|r| r.packet), Some(2));
    assert!(
        result
            .case
            .edges()
            .iter()
            .any(|e| e.to == body.id && e.relation == "derived_from")
    );

    // Chunked HTTP body retains byte-mapping receipts
    let chunked =
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAB\r\n2\r\nCD\r\n0\r\n\r\n";
    let result = build_located(
        "chunks.pcap",
        vec![tcp(false, 100, 2, b"")?, tcp(false, 101, 0x18, chunked)?],
    )?;
    let body = result
        .case
        .nodes()
        .iter()
        .find(|n| n.kind == "http_body")
        .ok_or("missing body")?;
    let mapping_edge = result
        .case
        .edges()
        .iter()
        .find(|e| e.from == body.id && e.relation == "mapped_by")
        .ok_or("missing byte mapping receipt")?;
    let mapping = result
        .case
        .nodes()
        .iter()
        .find(|n| n.id == mapping_edge.to)
        .ok_or("missing mapping node")?;
    let blob = result
        .case
        .blobs()
        .iter()
        .find(|b| Some(&b.id) == mapping.blob.as_ref())
        .ok_or("missing mapping bytes")?;
    let value: serde_json::Value = serde_json::from_slice(&blob.bytes)?;
    assert_eq!(
        (
            value.pointer("/0/offset"),
            value.pointer("/1/offset"),
            value.pointer("/0/range/length")
        ),
        (Some(&json!(0)), Some(&json!(2)), Some(&json!(2)))
    );
    Ok(())
}

#[test]
fn layout_hypotheses_held_out_counterexamples() -> TestResult {
    let payloads = [
        vec![4, b'A', 0, 0],
        vec![5, b'A', 0, 0, 0],
        vec![6, b'A', 0, 0, 0, 0],
        vec![9, b'B', 0, 0, 0, 0, 0],
    ];
    let mut frames = vec![tcp(false, 100, 2, b"")?];
    let mut sequence = 101;
    for payload in payloads {
        frames.push(tcp(false, sequence, 0x18, &payload)?);
        sequence += u32::try_from(payload.len())?;
    }
    let result = build_located("layouts.pcap", frames)?;
    let node = result
        .case
        .nodes()
        .iter()
        .find(|n| n.kind == "length_field_hypotheses")
        .ok_or("missing length tests")?;
    let value = if let Some(blob) = &node.blob {
        serde_json::from_slice(
            &result
                .case
                .blobs()
                .iter()
                .find(|entry| &entry.id == blob)
                .ok_or("missing layout blob")?
                .bytes,
        )?
    } else {
        node.details.clone()
    };
    let candidate = value
        .pointer("/results/candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing candidates")?
        .iter()
        .find(|item| {
            item.pointer("/candidate/offset") == Some(&json!(0))
                && item.pointer("/candidate/width") == Some(&json!(1))
        })
        .ok_or("missing selected length candidate")?;
    assert_eq!(
        candidate.pointer("/holdout/status"),
        Some(&json!("constraint_failed"))
    );
    assert!(
        result
            .case
            .nodes()
            .iter()
            .any(|n| n.kind == "prefix_hypotheses")
    );
    Ok(())
}

#[test]
fn missing_frames_conflicts_scopes_fragments_and_packet_budget() -> TestResult {
    // Missing frames mark case incomplete
    let missing = build_numbered("bounded.pcap", 1024, 5, vec![tcp(false, 100, 2, b"")?])?;
    assert!(!missing.complete);
    assert!(
        missing
            .case
            .limitations()
            .iter()
            .any(|t| t.contains("omitted"))
    );

    // Conflicts prevent complete HTTP body
    let overlap = build_numbered(
        "overlap.pcap",
        2048,
        3,
        vec![
            tcp(false, 100, 2, b"")?,
            tcp(
                false,
                101,
                0x18,
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nA",
            )?,
            tcp(false, 101, 0x18, b"X")?,
        ],
    )?;
    assert!(!overlap.case.nodes().iter().any(|n| {
        n.kind == "http_body"
            && n.details.get("status").and_then(serde_json::Value::as_str) == Some("complete")
    }));

    // Separate interfaces create separate carrier series
    let scoped = build_numbered(
        "scoped.pcap",
        2048,
        2,
        vec![
            frame(0, &tcp(false, 101, 0x10, b"abc")?)?,
            frame(1, &tcp(false, 104, 0x10, b"def")?)?,
        ],
    )?;
    assert_eq!(
        scoped
            .case
            .nodes()
            .iter()
            .filter(|n| n.kind == "carrier_series")
            .count(),
        2
    );

    // Fragmented payload retains ambiguous identity provenance
    let fragmented = build_numbered(
        "fragments.pcap",
        2048,
        2,
        vec![
            fragment(0x2000, &[0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0])?,
            fragment(1, b"abcdef")?,
        ],
    )?;
    let payload = fragmented
        .case
        .nodes()
        .iter()
        .find(|n| n.kind == "udp_payload")
        .ok_or("missing recovered payload")?;
    assert_eq!(
        (
            payload.details.get("identity_ambiguous"),
            payload.details.get("from_fragments")
        ),
        (Some(&json!(true)), Some(&json!(true)))
    );
    Ok(())
}

#[test]
fn packet_budget_caps_large_inputs() -> TestResult {
    let captured = tcp(false, 101, 0x10, &vec![0; 65_481])?;
    let budget = build_numbered("budget.pcap", 20 * 1024 * 1024, 257, vec![captured; 257])?;
    assert!(!budget.complete);
    assert_eq!(
        budget
            .case
            .nodes()
            .iter()
            .filter(|n| n.kind == "packet")
            .count(),
        256
    );
    budget.case.validate()?;
    Ok(())
}
