use super::{TestResult, bytes_node, node};
use super::{V, canonical, decode_ok, decode_v, encode_case, parse_records, replace};
use l2_workbench::evidence::Case;
use serde_json::{Value, json};

fn shared_frame_case() -> TestResult<Case> {
    let mut case = Case::new();
    let bytes = b"frame bytes shared by both records";
    let digest = l2_workbench::sha256(bytes);
    for details in [
        json!({"sha256":digest,"digest_alias":digest,"index":0}),
        json!({"sha256":digest,"index":1}),
        json!({"sha256":"0".repeat(64)}),
    ] {
        bytes_node(&mut case, "custom_protocol_frame", bytes, details)?;
    }
    node(&mut case, "unbound", json!({"sha256":digest}))?;
    Ok(case)
}

fn scope() -> Value {
    json!({"kind":"reference_test"})
}

fn field_name<'a>(entry: &'a Value, dictionary: &'a [Value]) -> Option<&'a str> {
    let key = entry.get(0)?;
    key.as_u64()
        .and_then(|index| usize::try_from(index).ok())
        .map_or_else(|| key.as_str(), |index| dictionary.get(index)?.as_str())
}

fn detail_fields(
    records: &[Value],
    node_id: Option<u64>,
) -> TestResult<(&[Value], &Value, &[Value])> {
    let dict = records
        .first()
        .and_then(|h| h.pointer("/value/strings"))
        .and_then(Value::as_array)
        .ok_or("dictionary is missing")?;
    let rec = records
        .iter()
        .find(|r| {
            r.get("record") == Some(&json!("node"))
                && node_id.is_none_or(|id| r.pointer("/value/0") == Some(&json!(id)))
        })
        .ok_or("frame node is missing")?;
    let fields = rec
        .pointer("/value/4/1")
        .and_then(Value::as_array)
        .ok_or("details are missing")?;
    Ok((dict, rec, fields))
}

#[test]
fn blob_table_references_inline_ids_and_digest_details_roundtrip() -> TestResult {
    let case = shared_frame_case()?;
    let (_, encoded) = encode_case(&case, &scope(), 1)?;
    let records = parse_records(&encoded)?;
    assert_eq!(
        records.first().and_then(|h| h.pointer("/value/version")),
        Some(&json!(V))
    );
    for node_id in [1, 2] {
        let (dict, rec, fields) = detail_fields(&records, Some(node_id))?;
        assert_eq!(rec.pointer("/value/2"), Some(&json!(0)));
        let digest = fields
            .iter()
            .find(|f| field_name(f, dict) == Some("sha256"))
            .ok_or("digest field is missing")?;
        assert_eq!(
            (digest.get(1), digest.get(2)),
            (Some(&json!(2)), Some(&Value::Null))
        );
    }
    let (_, expected) = canonical(&case, &scope(), 1)?;
    assert_eq!(decode_ok(&encoded)?, expected);

    let blob_id = case
        .node(1)
        .and_then(|n| n.blob.as_deref())
        .ok_or("frame blob is missing")?;
    let inline = replace(&encoded, "node", "/value/2", json!(blob_id))?;
    assert_eq!(decode_ok(&inline)?, expected);
    Ok(())
}

#[test]
fn blob_and_digest_references_reject_invalid_wire_mutations() -> TestResult {
    let mut case = shared_frame_case()?;
    let (_, encoded) = encode_case(&case, &scope(), 1)?;
    for value in [json!(9999), Value::Null] {
        assert!(decode_ok(&replace(&encoded, "node", "/value/2", value)?).is_err());
    }
    assert!(decode_v(4, &replace(&encoded, "header", "/value/version", json!(4))?).is_err());

    let parsed = parse_records(&encoded)?;
    let (dict, _, fields) = detail_fields(&parsed, None)?;
    let idx = fields
        .iter()
        .position(|f| field_name(f, dict) == Some("sha256"))
        .ok_or("digest field is missing")?;
    let bad = replace(
        &encoded,
        "node",
        &format!("/value/4/1/{idx}/2"),
        json!("unexpected"),
    )?;
    assert!(decode_ok(&bad).is_err());

    // The encoded references are small, but each expands to a full digest
    let big: Vec<Value> = (0..80)
        .map(|i| json!([format!("digest_{i}"), 2, null]))
        .collect();
    let oversized = replace(&encoded, "node", "/value/4/1", json!(big))?;
    let err = decode_ok(&oversized)
        .err()
        .ok_or("expanded details must fail")?;
    assert!(err.to_string().contains("node details exceed their limit"));

    bytes_node(&mut case, "other_frame", b"different bytes", json!({}))?;
    let (_, two_blobs) = encode_case(&case, &scope(), 1)?;
    let changed = replace(&two_blobs, "node", "/value/2", json!(1))?;
    let err = decode_ok(&changed)
        .err()
        .ok_or("changed blob ref must fail")?;
    assert!(err.to_string().contains("identity does not match"));
    Ok(())
}

#[test]
fn version_four_rejects_version_five_digest_references_and_reads_legacy_receipts() -> TestResult {
    let encoded = include_bytes!("fixtures/published-v4.jsonl");
    let parsed = parse_records(encoded)?;
    let (dict, _, fields) = detail_fields(&parsed, None)?;
    let mut fields = fields.to_vec();
    let digest = fields
        .iter_mut()
        .find(|f| field_name(f, dict) == Some("sha256"))
        .ok_or("digest field is missing")?;
    let key = digest.get(0).cloned().ok_or("digest key is missing")?;
    *digest = json!([key, 2, null]);
    let forged = replace(encoded, "node", "/value/4/1", json!(fields))?;
    let err = decode_v(4, &forged)
        .err()
        .ok_or("v4 must reject v5 digest ref")?;
    assert!(
        err.to_string()
            .contains("invalid evidence detail field kind")
    );

    let mut case = Case::new();
    let frame = b"legacy frame bytes";
    bytes_node(
        &mut case,
        "custom_protocol_frame",
        frame,
        json!({"sha256":l2_workbench::sha256(frame),"frame_index":0}),
    )?;
    bytes_node(
        &mut case,
        "record_parse_receipt",
        br#"{"groups":[{"index":1},{"index":2}]}"#,
        json!({"representation":"json_blob"}),
    )?;
    let (_, expected) = canonical(&case, &json!({"kind":"legacy_v4"}), 1)?;
    assert_eq!(decode_v(4, encoded)?, expected);
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn paged_blob_table_roundtrips_above_legacy_limits() -> TestResult {
    use super::super::range;
    use l2_workbench::{
        evidence::{
            DiskGraph, MAX_BLOBS, PublishedEvent, PublishedEvidenceLimits, visit_published_evidence,
        },
        job::MemoryBudget,
    };
    use std::io::Cursor;

    let mut case = Case::new();
    case.enable_paged_relationships();
    let bytes = 0_u64.to_le_bytes();
    let blob = case.add_blob(&bytes)?;
    let source = case.add_source(
        "capture",
        "pcap",
        8,
        &l2_workbench::sha256(&bytes),
        Some(&blob),
    )?;
    // Also cross the aggregate node and source range limits of the older formats
    for index in 0..=MAX_BLOBS {
        case.add_bytes_node(
            "candidate",
            &u64::try_from(index)?.to_le_bytes(),
            vec![range(&source, Some(1), 0, 4), range(&source, Some(2), 4, 4)],
            json!({}),
        )?;
    }
    // One sparse inline flag at the end of the last tile must recover the
    // logical bytes, length and digest of a privately packed receipt
    let report = serde_json::to_vec(&json!({"items":"x".repeat(5000)}))?;
    let logical = format!("sha256:{}", l2_workbench::sha256(&report));
    let last = case.add_export_receipt_node(
        "record_parse_receipt",
        &report,
        json!({"representation":"json_blob"}),
    )?;
    let (usage, encoded) = encode_case(&case, &scope(), 1)?;
    assert!(
        encoded
            .windows(16)
            .any(|window| window == b"\"schema_payload\"")
    );
    let limits = PublishedEvidenceLimits::new(128 << 20, 512 << 10);
    let mut seen = 0;
    visit_published_evidence(V, Cursor::new(&encoded), limits, |event| {
        if let PublishedEvent::Node(node, size) = event {
            if node.id == last {
                assert_eq!(size, Some(report.len()));
                assert_eq!(node.blob.as_deref(), Some(logical.as_str()));
            } else {
                assert_eq!(size, Some(8));
                assert_eq!(case.node(node.id), Some(node));
            }
            seen += 1;
        }
        Ok(())
    })?;
    assert_eq!(seen, MAX_BLOBS + 2);
    let tmp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&tmp.path().join("graph.db"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    let mut disk = Vec::new();
    let budget = MemoryBudget::new(12 << 20);
    assert_eq!(
        graph.write_published_case(&scope(), 1, &mut disk, Some(&budget))?,
        usage
    );
    assert!(disk == encoded, "disk and resident publications differ");
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn published_blob_counts_cannot_authorize_an_unbounded_index() -> TestResult {
    use l2_workbench::evidence::{MAX_BLOBS, PublishedEvidenceLimits, visit_published_evidence};
    use std::io::Cursor;

    let (_, encoded) = encode_case(&Case::new(), &scope(), 1)?;
    for (version, count, nodes) in [
        (7, MAX_BLOBS + 1, 0),
        (V, usize::MAX, 0),
        (V, 0, usize::MAX),
    ] {
        let bytes = replace(&encoded, "header", "/value/version", json!(version))?;
        let bytes = replace(&bytes, "header", "/value/counts/blobs", json!(count))?;
        let bytes = replace(&bytes, "header", "/value/counts/nodes", json!(nodes))?;
        let mut visited = false;
        assert!(
            visit_published_evidence(
                version,
                Cursor::new(bytes),
                PublishedEvidenceLimits::new(64 << 20, 4096),
                |_| {
                    visited = true;
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(!visited, "impossible count reached the visitor");
    }
    Ok(())
}

#[test]
fn disk_blob_lookup_checks_ids_duplicates_and_orphans() -> TestResult {
    use super::decode_bytes;
    use l2_workbench::evidence::PublishedEvidenceLimits;

    // Enough entries to spill while still fitting the older versions' limits
    let mut case = Case::new();
    for index in 0..10_000_u64 {
        bytes_node(&mut case, "candidate", &index.to_le_bytes(), json!({}))?;
    }
    let (_, encoded) = encode_case(&case, &scope(), 1)?;
    let first = case.blobs().first().ok_or("missing blob")?;
    let second = case.blobs().get(1).ok_or("missing blob")?;
    let limits = PublishedEvidenceLimits::new(16 << 20, 256 << 10);
    let inline = replace(&encoded, "node", "/value/2", json!(first.id))?;
    let legacy = replace(&inline, "header", "/value/version", json!(7))?;
    assert!(
        decode_bytes(7, &legacy, limits)? == decode_bytes(V, &encoded, limits)?,
        "v7 inline IDs and v8 ordinal references decoded differently"
    );
    for (kind, pointer, value, message) in [
        (
            "blob",
            "/value/id",
            json!(second.id),
            "duplicate evidence blob",
        ),
        ("node", "/value/2", json!(1), "orphan evidence blob"),
        (
            "node",
            "/value/2",
            json!(10_000),
            "missing node blob reference",
        ),
    ] {
        let changed = replace(&encoded, kind, pointer, value)?;
        let error = decode_bytes(V, &changed, limits)
            .err()
            .ok_or("invalid reference accepted")?;
        assert!(error.to_string().contains(message), "{error}");
    }
    Ok(())
}
