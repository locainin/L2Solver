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
