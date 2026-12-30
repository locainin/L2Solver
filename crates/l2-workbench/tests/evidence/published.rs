use super::{TestResult, bytes_node, edge, node, range};
use l2_workbench::{
    evidence::{
        Case,
        EvidenceStatus::{Hypothesis, Observed},
        Node, PUBLISHED_EVIDENCE_ENCODING_VERSION as V, PublishedCaseUsage,
        PublishedEvidenceLimits, RetainedEdge, Source, decode_published_evidence,
        write_published_case as write_case_with_budget,
    },
    job::{MemoryBudget, MemoryClass, MemoryError},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, Cursor, Write};

#[path = "published_blob_references.rs"]
mod blob_references;
#[path = "published_detail_preflight.rs"]
mod detail_preflight;
#[path = "published_edge_runs.rs"]
mod edge_runs;

const DEFAULT_LIMITS: PublishedEvidenceLimits = PublishedEvidenceLimits::new(1_000_000, 500_000);

fn write_published_case<W: Write>(
    case: &Case,
    scope: &Value,
    ordinal: u64,
    writer: W,
) -> io::Result<PublishedCaseUsage> {
    write_case_with_budget(case, scope, ordinal, writer, None)
}

fn encode_case(case: &Case, scope: &Value, ord: u64) -> TestResult<(PublishedCaseUsage, Vec<u8>)> {
    let mut encoded = Vec::new();
    let usage = write_published_case(case, scope, ord, &mut encoded)?;
    Ok((usage, encoded))
}

fn decode_bytes(ver: u32, input: &[u8], limits: PublishedEvidenceLimits) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    decode_published_evidence(ver, Cursor::new(input), &mut decoded, limits)?;
    Ok(decoded)
}

fn decode_v(ver: u32, input: &[u8]) -> io::Result<Vec<u8>> {
    decode_bytes(ver, input, DEFAULT_LIMITS)
}

fn decode_ok(input: &[u8]) -> io::Result<Vec<u8>> {
    decode_v(V, input)
}

fn parse_records(encoded: &[u8]) -> TestResult<Vec<Value>> {
    Ok(std::str::from_utf8(encoded)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?)
}

fn assert_roundtrip(case: &Case, scope: &Value, ord: u64) -> TestResult<Vec<u8>> {
    let (expected_id, expected) = canonical(case, scope, ord)?;
    let (usage, encoded) = encode_case(case, scope, ord)?;
    let limits = PublishedEvidenceLimits::new(64 * 1024 * 1024, 16 * 1024 * 1024);
    assert_eq!(usage.case_id, expected_id);
    assert_eq!(decode_bytes(V, &encoded, limits)?, expected);
    Ok(encoded)
}

fn receipt_case(kind: &str, payload: &[u8]) -> TestResult<Case> {
    let mut case = Case::new();
    bytes_node(
        &mut case,
        kind,
        payload,
        json!({"representation":"json_blob"}),
    )?;
    Ok(case)
}

#[derive(Serialize)]
struct Metadata {
    schema_version: u32,
    collection_complete: bool,
    blob_byte_limit: Option<usize>,
}

#[derive(Serialize)]
struct BlobRecord<'a> {
    id: &'a str,
    byte_length: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    inline_payload: Option<Value>,
}

#[derive(Serialize)]
struct CanonicalRecord<'a> {
    case_id: &'a str,
    scope: &'a Value,
    metadata: Metadata,
    sources: &'a [Source],
    blobs: Vec<BlobRecord<'a>>,
    nodes: &'a [Node],
    edges: &'a [RetainedEdge],
    limitations: &'a [String],
}

fn canonical(case: &Case, scope: &Value, ordinal: u64) -> TestResult<(String, Vec<u8>)> {
    let placeholder = format!("case-{}", "0".repeat(64));
    let blobs = case
        .blobs()
        .iter()
        .map(|blob| {
            let inline = case.nodes().iter().any(|n| {
                n.blob.as_deref() == Some(blob.id.as_str())
                    && n.details.get("representation").and_then(Value::as_str) == Some("json_blob")
            });
            Ok(BlobRecord {
                id: &blob.id,
                byte_length: blob.bytes.len(),
                inline_payload: inline
                    .then(|| serde_json::from_slice(&blob.bytes))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let mut record = CanonicalRecord {
        case_id: &placeholder,
        scope,
        metadata: Metadata {
            schema_version: case.schema_version(),
            collection_complete: case.collection_complete(),
            blob_byte_limit: case.blob_byte_limit(),
        },
        sources: case.sources(),
        blobs,
        nodes: case.nodes(),
        edges: &case.edges()?,
        limitations: case.limitations(),
    };
    let mut encoded = serde_json::to_vec(&record)?;
    encoded.push(b'\n');
    let mut hash = Sha256::new();
    hash.update(b"l2solver-export-case-v2\0");
    hash.update(ordinal.to_be_bytes());
    hash.update(&encoded);
    let id = format!("case-{}", l2_core::hex::encode_hex(&hash.finalize()));
    record.case_id = &id;
    encoded = serde_json::to_vec(&record)?;
    encoded.push(b'\n');
    Ok((id, encoded))
}

fn fixture() -> TestResult<Case> {
    let mut case = Case::new();
    let a = case.add_source("one.pcap", "capture", 100, &"a".repeat(64), None)?;
    let b = case.add_source("two.pcap", "capture", 100, &"b".repeat(64), None)?;
    let first = case.add_bytes_node(
        "candidate",
        b"same bytes",
        vec![range(&a, Some(7), 2, 3), range(&b, None, 8, 5)],
        json!({"description":"shared descriptive value"}),
    )?;
    let second = bytes_node(
        &mut case,
        "receipt",
        br#"{"items":[3,2,1],"optional":null}"#,
        json!({"representation":"json_blob","output_node":first}),
    )?;
    let reason = "the repeated explanation describes this exact relationship";
    for status in [Hypothesis, Observed] {
        case.add_edge(edge(first, second, "derived_from", status, reason))?;
    }
    case.add_limitation("one recorded limitation")?;
    Ok(case)
}

fn replace(encoded: &[u8], kind: &str, pointer: &str, value: Value) -> TestResult<Vec<u8>> {
    let mut records = parse_records(encoded)?;
    let rec = records
        .iter_mut()
        .find(|r| r.get("record").and_then(Value::as_str) == Some(kind))
        .ok_or("record is missing")?;
    *rec.pointer_mut(pointer).ok_or("record field is missing")? = value;
    let mut output = Vec::new();
    for rec in records {
        serde_json::to_writer(&mut output, &rec)?;
        output.push(b'\n');
    }
    Ok(output)
}

fn assert_memory_io_error(error: &io::Error) {
    assert!(
        error
            .get_ref()
            .is_some_and(|cause| cause.downcast_ref::<MemoryError>().is_some())
    );
}

fn assert_publication_pressure(
    case: &Case,
    scope: &Value,
    tight_bytes: u64,
    require_empty: bool,
) -> TestResult {
    let budget = MemoryBudget::new(tight_bytes);
    let mut interrupted = Vec::new();
    let err = write_case_with_budget(case, scope, 1, &mut interrupted, Some(&budget))
        .err()
        .ok_or("publication pressure unexpectedly completed a Case")?;
    assert_memory_io_error(&err);
    if require_empty {
        assert_eq!(interrupted, b"");
    } else {
        assert!(!interrupted.ends_with(b"{\"record\":\"end\"}\n"));
    }
    assert!(budget.snapshot()?.rejected > 0);
    assert_eq!(budget.snapshot()?.used(MemoryClass::Publication), 0);
    let (_, unrestricted) = encode_case(case, scope, 1)?;
    let (mut admitted, sufficient) = (Vec::new(), MemoryBudget::new(1_000_000));
    write_case_with_budget(case, scope, 1, &mut admitted, Some(&sufficient))?;
    assert_eq!(admitted, unrestricted);
    Ok(())
}

#[test]
fn normalized_roundtrip_and_compact_details_preserve_canonical_bytes() -> TestResult {
    assert_roundtrip(&fixture()?, &json!({"kind":"flow","flow_id":7}), 2)?;
    let encoded = assert_roundtrip(&fixture()?, &json!({"kind":"flow","flow_id":9}), 1)?;
    let records = parse_records(&encoded)?;
    assert_eq!(
        records.first().and_then(|r| r.pointer("/value/version")),
        Some(&json!(V))
    );
    let rec = records
        .iter()
        .find(|r| r.get("record") == Some(&json!("node")))
        .ok_or("node is missing")?;
    assert!(rec.pointer("/value/4").and_then(Value::as_array).is_some());

    let mut non_obj = Case::new();
    for details in [
        json!({}),
        json!(null),
        json!([0, [1, 2]]),
        json!("shared"),
        json!(false),
    ] {
        node(&mut non_obj, "candidate", details)?;
    }
    assert_roundtrip(&non_obj, &json!({}), 1)?;
    Ok(())
}

#[test]
fn legacy_version_two_and_three_fixtures_remain_readable() -> TestResult {
    let (_, legacy) = canonical(&fixture()?, &json!({"kind":"flow","flow_id":7}), 1)?;
    assert_eq!(decode_v(2, &legacy)?, legacy);

    let mut v3 = Case::new();
    node(
        &mut v3,
        "candidate",
        json!({"description":"shared","index":5}),
    )?;
    v3.add_limitation("kept")?;
    let (_, expected) = canonical(&v3, &json!({"kind":"test"}), 1)?;
    let decoded = decode_bytes(
        3,
        include_bytes!("fixtures/published-v3.jsonl"),
        PublishedEvidenceLimits::new(100_000, 10_000),
    )?;
    assert_eq!(decoded, expected);
    Ok(())
}

#[test]
fn repeated_and_capped_receipt_shapes_roundtrip_exactly() -> TestResult {
    let rows: Vec<_> = (0..300)
        .map(|i| {
            json!({
                "source_index": i,
                "input_range": {"start": i, "end": i + 1},
                "candidate_description": "one repeated field layout",
            })
        })
        .collect();
    let payload = serde_json::to_vec(&json!({"assembly":{"groups":rows},"inputs":[{}, {}, null]}))?;
    let encoded = assert_roundtrip(
        &receipt_case("record_parse_receipt", &payload)?,
        &json!({}),
        1,
    )?;
    assert!(std::str::from_utf8(&encoded)?.contains("\"schema_payload\""));

    let wide: Vec<_> = (0..1_100)
        .map(|i| json!({(format!("field_{i}")): i}))
        .collect();
    let payload = serde_json::to_vec(&json!({"rows": wide}))?;
    let encoded = assert_roundtrip(
        &receipt_case("record_parse_receipt", &payload)?,
        &json!({}),
        1,
    )?;
    assert!(std::str::from_utf8(&encoded)?.contains("[2,"));
    Ok(())
}

#[test]
fn schema_receipts_keep_duplicate_keys_scalars_and_depth_boundaries() -> TestResult {
    let samples = [
        (
            "record_parse_receipt",
            r#"{"z":1,"a":[{},{},{"z":1,"a":2,"z":3}],"z":4}"#,
        ),
        (
            "record_parse_receipt",
            r#"{"a":1,"\u0061":2,"quote\"}x":[{"inner":"escaped\\value"}],"sp ace":{"\n":"brace } string"}}"#,
        ),
        ("record_parse_receipt", "null"),
        ("record_parse_receipt", r#""escaped\ntext""#),
        ("record_parse_receipt", "[[],{},[null,false,2.5]]"),
        (
            "receipt",
            r#" { "z": 1, "a": [null, "\u0061", 1.0], "z": 2 } "#,
        ),
        ("receipt", "null"),
        ("receipt", "true"),
        ("receipt", "-0.0"),
        ("receipt", r#""\u0061\n""#),
        (
            "receipt",
            r#"{"z":{"z":1,"a":2},"a":{"x":null,"x":false},"c":[{"q":1},[1e+02,-0.0,0.00],"\u0061",false,null]}"#,
        ),
    ];
    for (kind, payload) in samples {
        assert_roundtrip(&receipt_case(kind, payload.as_bytes())?, &json!({}), 1)?;
    }
    for (depth, inner, uses_schema) in [
        (80_usize, "0", false),
        (56, r#""[{\"quoted\"}]""#, true),
        (57, r#""[{\"quoted\"}]""#, false),
    ] {
        let payload = format!("{}{inner}{}", "[".repeat(depth), "]".repeat(depth));
        let encoded = assert_roundtrip(
            &receipt_case("record_parse_receipt", payload.as_bytes())?,
            &json!({}),
            1,
        )?;
        assert_eq!(
            std::str::from_utf8(&encoded)?.contains("\"schema_payload\""),
            uses_schema
        );
    }
    Ok(())
}

#[test]
fn normalized_records_share_repeated_relations_reasons_and_descriptions() -> TestResult {
    let mut case = fixture()?;
    let repeated = "the repeated explanation describes this exact relationship";
    for _ in 0..100 {
        case.add_edge(edge(1, 2, "derived_from", Observed, repeated))?;
    }
    let (_, normalized) = encode_case(&case, &json!({}), 1)?;
    assert_eq!(
        normalized
            .windows(repeated.len())
            .filter(|w| *w == repeated.as_bytes())
            .count(),
        1
    );

    let mut nodes_case = Case::new();
    let desc = "the same source-backed candidate description";
    for i in 0..100 {
        node(
            &mut nodes_case,
            "candidate",
            json!({"description": desc, "index": i, "nested": ["retained", i], "optional": null}),
        )?;
    }
    let encoded = assert_roundtrip(&nodes_case, &json!({"kind":"test"}), 1)?;
    assert_eq!(
        encoded
            .windows(desc.len())
            .filter(|w| *w == desc.as_bytes())
            .count(),
        1
    );
    Ok(())
}

#[test]
fn decoder_rejects_bad_schemas_ordinals_refs_truncation_and_limits() -> TestResult {
    let (_, receipt_enc) = encode_case(
        &receipt_case("record_parse_receipt", br#"{"rows":[{"x":1}]}"#)?,
        &json!({}),
        1,
    )?;
    for root in [json!([1, 999_999, []]), json!([1, 0, []])] {
        let bad = replace(&receipt_enc, "blob", "/value/schema_payload/root", root)?;
        assert!(decode_ok(&bad).is_err());
    }

    let case = fixture()?;
    let mut reordered = Vec::new();
    write_published_case(&case, &json!({}), 2, &mut reordered)?;
    write_published_case(&case, &json!({}), 1, &mut reordered)?;
    assert!(decode_ok(&reordered).is_err());

    let (_, encoded) = encode_case(&case, &json!({}), 1)?;
    for (kind, ptr) in [("edge", "/value/2"), ("node", "/value/3/0/0")] {
        assert!(decode_ok(&replace(&encoded, kind, ptr, json!(999_999))?).is_err());
    }
    let truncated = encoded
        .get(..encoded.len().saturating_sub(1))
        .ok_or("missing byte")?;
    assert!(decode_ok(truncated).is_err());
    assert!(decode_bytes(V, &encoded, PublishedEvidenceLimits::new(32, 32)).is_err());

    let mut input = Cursor::new(encoded);
    let tight = PublishedEvidenceLimits::new(32, 16 * 1024 * 1024);
    assert!(decode_published_evidence(V, &mut input, Vec::new(), tight).is_err());
    assert!(input.position() <= 33);
    Ok(())
}

#[test]
fn decoder_rejects_a_forged_case_with_an_invalid_source_id() -> TestResult {
    let case = fixture()?;
    let source_id = &case
        .sources()
        .first()
        .ok_or("fixture source is missing")?
        .id;
    let (_, canonical_bytes) = canonical(&case, &json!({}), 1)?;
    let mut forged_canonical = String::from_utf8(canonical_bytes)?
        .replace(source_id, "bad-source-id")
        .into_bytes();
    forged_canonical
        .get_mut(12..81)
        .ok_or("canonical ID is missing")?
        .copy_from_slice(format!("case-{}", "0".repeat(64)).as_bytes());
    let mut digest = Sha256::new();
    digest.update(b"l2solver-export-case-v2\0");
    digest.update(1_u64.to_be_bytes());
    digest.update(forged_canonical);
    let id = format!("case-{}", l2_core::hex::encode_hex(&digest.finalize()));

    let (_, encoded) = encode_case(&case, &json!({}), 1)?;
    let forged = replace(&encoded, "source", "/value/id", json!("bad-source-id"))?;
    let forged = replace(&forged, "header", "/value/case_id", json!(id))?;
    assert!(decode_ok(&forged).is_err());
    Ok(())
}

#[test]
fn publication_scratch_dictionary_and_schema_pressure_obey_memory_budget() -> TestResult {
    let case = fixture()?;
    let tight = MemoryBudget::new(1);
    let err = write_case_with_budget(&case, &json!({}), 1, Vec::new(), Some(&tight))
        .err()
        .ok_or("a too-small shared budget unexpectedly admitted publication")?;
    assert_memory_io_error(&err);
    assert_eq!(tight.snapshot()?.used(MemoryClass::Publication), 0);

    let budget = MemoryBudget::new(8 * 1024 * 1024);
    write_case_with_budget(&case, &json!({}), 1, &mut Vec::new(), Some(&budget))?;
    let usage = budget.snapshot()?;
    assert!(usage.peak_bytes > 0 && usage.used(MemoryClass::Publication) == 0);

    let mut dict_case = Case::new();
    let id = node(&mut dict_case, "candidate", json!({}))?;
    for i in 0..80 {
        dict_case.add_edge(edge(
            id,
            id,
            "supports",
            Observed,
            &format!("distinct finding {i}"),
        ))?;
    }
    assert_publication_pressure(&dict_case, &json!({"kind":"test"}), 2_048, true)?;

    let rows: Vec<_> = (0..80)
        .map(|i| json!({(format!("field_{i}")): i}))
        .collect();
    let payload = serde_json::to_vec(&json!({"rows": rows}))?;
    assert_publication_pressure(
        &receipt_case("record_parse_receipt", &payload)?,
        &json!({}),
        12_000,
        false,
    )
}
