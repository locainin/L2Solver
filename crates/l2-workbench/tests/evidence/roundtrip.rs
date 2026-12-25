use super::{TestResult, bytes_node, doc_with, edge, empty_case_doc, range};
use base64::Engine as _;
use l2_workbench::{
    evidence::{
        Case, EvidenceError, EvidenceStatus::Hypothesis, MAX_BLOB_TOTAL_BYTES, MAX_CASE_JSON_BYTES,
    },
    sha256,
};
use serde_json::{Value, json};
use std::io;

#[test]
fn case_round_hashes_ranges_statuses_and_streaming() -> TestResult {
    let mut case = Case::new();
    let bytes = b"A literal address is only a value";
    let blob = case.add_blob(bytes)?;
    let source = case.add_source(
        "config.txt",
        "text",
        u64::try_from(bytes.len())?,
        &sha256(bytes),
        Some(&blob),
    )?;
    let id = case.add_node(
        "literal_string",
        Some(&blob),
        vec![range(&source, None, 2, 7)],
        json!({ "role": "observed bytes" }),
    )?;
    case.add_edge(edge(
        id,
        id,
        "supports",
        Hypothesis,
        "literal matches a separately observed value",
    ))?;

    let encoded = case.to_json()?;
    let doc: Value = serde_json::from_slice(&encoded)?;
    assert!(doc.get("resource_limits").is_none());
    assert_eq!(
        doc.pointer("/blobs/0/bytes_base64").and_then(Value::as_str),
        Some(
            base64::engine::general_purpose::STANDARD
                .encode(bytes)
                .as_str()
        )
    );
    assert_eq!(Case::from_json(&encoded)?, case);

    let mut streamed = Vec::new();
    case.write_json(&mut streamed)?;
    assert_eq!(Case::from_json(&streamed)?, case);

    let mut padded = vec![b' '; MAX_CASE_JSON_BYTES + 1];
    padded.extend_from_slice(&Case::new().to_json()?);
    assert_eq!(Case::from_json(&padded)?, Case::new());
    Ok(())
}

#[test]
fn case_stream_writer_output_failures_and_monotonic_completeness() -> TestResult {
    struct FailingWriter;
    impl io::Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("synthetic output failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        Case::new().write_json(&mut FailingWriter),
        Err(EvidenceError::WriteFailed)
    );

    let mut case = Case::new();
    assert!(case.collection_complete());
    let notes = [
        "Some retained observations were omitted",
        "A later operation retained only a bounded subset",
    ];
    for note in notes {
        case.mark_incomplete(note)?;
        assert!(!case.collection_complete());
    }
    let decoded = Case::from_json(&case.to_json()?)?;
    assert!(!decoded.collection_complete());
    assert_eq!(decoded.limitations(), notes);

    let mut doc = empty_case_doc();
    doc.as_object_mut()
        .ok_or("case is not an object")?
        .remove("collection_complete");
    assert!(Case::from_json(&serde_json::to_vec(&doc)?).is_err());
    Ok(())
}

#[test]
fn loader_rejects_tampered_hashes_dangling_refs_legacy_blobs_and_bad_source_ids() -> TestResult {
    let zero_hash = format!("sha256:{}", "0".repeat(64));
    for doc in [
        doc_with(&[("blobs", json!([{"id": zero_hash, "bytes_base64": "AQ=="}]))])?,
        doc_with(&[(
            "nodes",
            json!([{"id":1,"kind":"literal","blob":null,"ranges":[{"source":zero_hash,"packet":null,"offset":0,"length":1}],"details":{}}]),
        )])?,
        doc_with(&[("blobs", json!([{"id": zero_hash, "bytes_base64": "AQ="}]))])?,
        doc_with(&[("blobs", json!([{"id": zero_hash, "bytes_base64": "AR=="}]))])?,
        doc_with(&[("blobs", json!([{"id": zero_hash, "bytes": [1]}]))])?,
    ] {
        assert!(Case::from_json(&doc).is_err());
    }

    let mut case = Case::new();
    case.add_source("input.bin", "file", 1, &"0".repeat(64), None)?;
    let mut doc: Value = serde_json::from_slice(&case.to_json()?)?;
    *doc.pointer_mut("/sources/0/id")
        .ok_or("missing source id")? = json!("not-a-content-id");
    assert!(Case::from_json(&serde_json::to_vec(&doc)?).is_err());

    let mut unreferenced = Case::new();
    unreferenced.add_blob(b"not referenced")?;
    assert!(unreferenced.validate().is_err());
    Ok(())
}

#[test]
fn loader_honors_preflights_and_roundtrips_explicit_blob_limits() -> TestResult {
    let half_len = MAX_BLOB_TOTAL_BYTES / 2 + 4;
    let (mut blobs, mut nodes) = (Vec::new(), Vec::new());
    // Each half is valid on its own; only the combined retained-byte total is too large
    for (index, fill) in [0_u8, u8::MAX].into_iter().enumerate() {
        let mut half = Case::new();
        bytes_node(&mut half, "retained", &vec![fill; half_len], json!({}))?;
        let value: Value = serde_json::from_slice(&half.to_json()?)?;
        blobs.push(
            value
                .pointer("/blobs/0")
                .ok_or("missing half blob")?
                .clone(),
        );
        let mut entry = value
            .pointer("/nodes/0")
            .ok_or("missing half node")?
            .clone();
        *entry.get_mut("id").ok_or("missing node ID")? = json!(index + 1);
        nodes.push(entry);
    }
    let encoded = doc_with(&[
        (
            "resource_limits",
            json!({"blob_bytes": MAX_BLOB_TOTAL_BYTES}),
        ),
        ("blobs", Value::Array(blobs)),
        ("nodes", Value::Array(nodes)),
    ])?;
    assert!(encoded.len() < MAX_CASE_JSON_BYTES);
    assert!(matches!(
        Case::from_json(&encoded),
        Err(EvidenceError::QuotaExceeded {
            field: "blob bytes",
            maximum: MAX_BLOB_TOTAL_BYTES
        })
    ));

    let zero_limit = doc_with(&[("resource_limits", json!({"blob_bytes": 0}))])?;
    assert!(matches!(
        Case::from_json(&zero_limit),
        Err(EvidenceError::InvalidResourceLimit {
            field: "blob bytes"
        })
    ));

    let preflight = doc_with(&[
        ("resource_limits", json!({"blob_bytes": 1})),
        (
            "blobs",
            json!([{"id": format!("sha256:{}", "0".repeat(64)), "bytes_base64": "!!!!"}]),
        ),
    ])?;
    assert!(matches!(
        Case::from_json(&preflight),
        Err(EvidenceError::QuotaExceeded {
            field: "blob bytes",
            maximum: 1
        })
    ));

    let mut above = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES + 1)?;
    bytes_node(&mut above, "retained", b"bytes", json!({}))?;
    let restored = Case::from_json(&above.to_json()?)?;
    assert_eq!(
        (restored.blob_byte_limit(), restored),
        (Some(MAX_BLOB_TOTAL_BYTES + 1), above)
    );

    let mut exact = Case::with_blob_limit(MAX_BLOB_TOTAL_BYTES)?;
    let bytes = vec![u8::MAX; MAX_BLOB_TOTAL_BYTES];
    bytes_node(&mut exact, "retained", &bytes, json!({}))?;
    let encoded = exact.to_json()?;
    assert!(encoded.len() < MAX_CASE_JSON_BYTES);
    assert_eq!(
        Case::from_json(&encoded)?
            .blobs()
            .first()
            .map(|b| b.bytes.len()),
        Some(bytes.len())
    );
    Ok(())
}
