use super::{case_support::located_records, support::tcp};
use l2_capture::CaptureLocator;
use l2_workbench::{
    carrier::discovery::mapped_node,
    investigation::{BuildInput, build},
    sha256,
};
use std::error::Error;

#[test]
fn chunk_extensions_preserve_native_extraction_and_exact_source_ranges()
-> Result<(), Box<dyn Error>> {
    let payload = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2 ;a=\"b\\\"c\"\r\nDA\r\n2\t; b = value\r\nTA\r\n0 ;end\r\n\r\n";
    let (records, length) = located_records(vec![
        tcp(false, 100, 2, b"")?,
        tcp(false, 101, 0x18, payload)?,
    ])?;
    let result = build(BuildInput {
        label: "chunked.pcap",
        length,
        sha256_hex: &sha256(b"chunked source"),
        records: &records,
        frames_seen: 2,
    })?;
    let body = result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "http_body")
        .ok_or("missing HTTP body")?;
    let mapped = mapped_node(&result.case, body.id)?;
    assert_eq!(mapped.bytes, b"DATA");
    assert_eq!(
        body.details.get("status"),
        Some(&serde_json::json!("complete"))
    );
    assert_eq!(
        body.details.get("framing_complete"),
        Some(&serde_json::json!(true))
    );

    let record = records.get(1).ok_or("missing data packet")?;
    let frame = record.frame.bytes();
    let frame_start = frame
        .windows(payload.len())
        .position(|window| window == payload)
        .ok_or("missing payload in packet")?;
    let Some(CaptureLocator::ClassicPcap { data_offset, .. }) = record.frame.metadata().locator()
    else {
        return Err("missing capture locator".into());
    };
    assert_eq!(mapped.mappings.len(), 2);
    for (mapping, (output_offset, piece)) in mapped
        .mappings
        .iter()
        .zip([(0, b"DA".as_slice()), (2, b"TA".as_slice())])
    {
        let payload_offset = payload
            .windows(piece.len())
            .position(|window| window == piece)
            .ok_or("missing data chunk")?;
        assert_eq!(mapping.offset, output_offset);
        assert_eq!(mapping.range.packet, Some(2));
        assert_eq!(mapping.range.length, u64::try_from(piece.len())?);
        assert_eq!(
            mapping.range.offset,
            data_offset + u64::try_from(frame_start + payload_offset)?
        );
    }
    result.case.validate()?;
    Ok(())
}

#[test]
fn many_chunks_preserve_body_and_receipt_through_reload() -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::{Case, MAX_NODE_DETAILS_BYTES};

    let mut payload = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let expected: Vec<_> = (0..=255_u8).cycle().take(5_000).collect();
    let mut offsets = Vec::new();
    for byte in &expected {
        payload.extend_from_slice(b"1\r\n");
        offsets.push(payload.len());
        payload.push(*byte);
        payload.extend_from_slice(b"\r\n");
    }
    payload.extend_from_slice(b"0\r\n\r\n");
    let (records, length) = located_records(vec![
        tcp(false, 100, 2, b"")?,
        tcp(false, 101, 0x18, &payload)?,
    ])?;
    let result = build(BuildInput {
        label: "chunked.pcap",
        length,
        sha256_hex: &sha256(&payload),
        records: &records,
        frames_seen: 2,
    })?;
    let case = Case::from_json(&result.case.to_json()?)?;
    let body = case
        .nodes()
        .iter()
        .find(|node| node.kind == "http_body")
        .ok_or("missing HTTP body")?;
    let mapped = mapped_node(&case, body.id)?;
    assert_eq!(mapped.bytes, expected);
    assert_eq!(mapped.mappings.len(), expected.len());
    assert!(serde_json::to_vec(&body.details)?.len() <= MAX_NODE_DETAILS_BYTES);
    let id = body
        .details
        .get("input_ranges_receipt")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing chunk receipt")?;
    let message = case.node(id).ok_or("missing HTTP message")?;
    assert_eq!(message.kind, "http_message_candidate");
    assert_eq!(
        message.details.get("status"),
        Some(&serde_json::json!("complete"))
    );
    assert_eq!(
        message.details.pointer("/framing/kind"),
        Some(&serde_json::json!("chunked"))
    );
    let receipt = message
        .blob
        .as_deref()
        .and_then(|id| case.blob(id))
        .ok_or("missing receipt bytes")?;
    let details: serde_json::Value = serde_json::from_slice(&receipt.bytes)?;
    let ranges = details
        .pointer("/body/chunks")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing ranges")?;
    assert_eq!(ranges.len(), offsets.len());
    let record = records.get(1).ok_or("missing data packet")?;
    let Some(CaptureLocator::ClassicPcap { data_offset, .. }) = record.frame.metadata().locator()
    else {
        return Err("missing capture locator".into());
    };
    let frame_start = record.frame.bytes().len() - payload.len();
    for (index, ((range, offset), mapping)) in
        ranges.iter().zip(offsets).zip(&mapped.mappings).enumerate()
    {
        assert_eq!(range, &serde_json::json!({"offset": offset, "length": 1}));
        assert_eq!(mapping.offset, index);
        assert_eq!(
            mapping.range.offset,
            data_offset + u64::try_from(frame_start + offset)?
        );
        assert_eq!(mapping.range.length, 1);
        assert_eq!(mapping.range.packet, Some(2));
    }
    check_chunk_publication(&case, body.id)
}

fn check_chunk_publication(
    case: &l2_workbench::evidence::Case,
    body_id: u64,
) -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::{
        Case, CaseSnapshotLimits, DiskGraph, PUBLISHED_EVIDENCE_ENCODING_VERSION,
        PublishedEvidenceLimits, decode_published_evidence, write_published_case,
    };

    let limits = CaseSnapshotLimits::new(8 << 20, 8 << 20);
    let (mut metadata, mut payloads) = (Vec::new(), Vec::new());
    case.write_snapshot(&mut metadata, &mut payloads, limits)?;
    let (restored, _) = Case::from_snapshot(metadata.as_slice(), payloads.as_slice(), limits)?;
    assert_eq!(&restored, case);

    let directory = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&directory.path().join("evidence.sqlite"))?;
    graph.transaction(|batch| batch.append_case(case))?;
    let scope = serde_json::json!({"kind": "flow","flow_id":1});
    let mut published = Vec::new();
    let disk = graph.write_published_case(&scope, 1, &mut published, None)?;
    assert_eq!(
        disk,
        write_published_case(case, &scope, 1, std::io::sink(), None)?
    );
    decode_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        published.as_slice(),
        std::io::sink(),
        PublishedEvidenceLimits::new(8 << 20, 4 << 20),
    )?;
    // The receipt must be the exact parent of this body, even for a
    // graph whose other node references and byte hashes remain valid
    let mut tampered = serde_json::to_value(case)?;
    let edges = tampered
        .get_mut("edges")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing edges")?;
    edges.retain(|edge| edge.get("to").and_then(serde_json::Value::as_u64) != Some(body_id));
    assert!(Case::from_json(&serde_json::to_vec(&tampered)?).is_err());
    Ok(())
}
