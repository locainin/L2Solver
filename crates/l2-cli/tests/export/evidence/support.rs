use super::super::evidence::ENCODING_VERSION;
use super::super::{ArtifactProvenance, EvidenceSidecar};
use flate2::read::MultiGzDecoder;
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, SourceRange};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::{self, Cursor, Read},
    path::Path,
};

pub(super) fn sidecar_with_budget(path: &Path, bytes: u64) -> io::Result<EvidenceSidecar> {
    EvidenceSidecar::new(path, bytes, None)
}

pub(super) fn case_with_receipt(output_bytes: &[u8]) -> Result<Case, Box<dyn Error>> {
    let mut case = Case::new();
    let source = case.add_source("capture.pcap", "capture", 4096, &"a".repeat(64), None)?;
    let output_range = SourceRange {
        source,
        packet: Some(8),
        offset: 20,
        length: u64::try_from(output_bytes.len())?,
    };
    let output = case.add_bytes_node(
        "file_candidate",
        output_bytes,
        vec![output_range],
        json!({}),
    )?;
    let receipt_payload = serde_json::to_vec(&json!({"mapping_count": 1}))?;
    let receipt = case.add_bytes_node(
        "byte_mapping_receipt",
        &receipt_payload,
        Vec::new(),
        json!({"representation": "json_blob", "output_node": output}),
    )?;
    case.add_edge(Edge {
        from: output,
        to: receipt,
        relation: String::from("mapped_by"),
        status: EvidenceStatus::Observed,
        reason: String::from("receipt observes the retained output mapping"),
    })?;
    case.add_limitation("sample scope limitation")?;
    Ok(case)
}

pub(super) fn repetitive_case() -> Result<Case, Box<dyn Error>> {
    let mut case = case_with_receipt(b"complete recovered artifact")?;
    let source = case
        .sources()
        .first()
        .ok_or("fixture source is missing")?
        .id
        .clone();
    for index in 0..800_u64 {
        let node = case.add_node(
            "custom_protocol_frame",
            None,
            vec![SourceRange {
                source: source.clone(),
                packet: Some(index + 1),
                offset: index,
                length: 1,
            }],
            json!({
                "frame_index": index,
                "input_node": 1,
                "framing_rule": {"kind": "fixed_size", "bytes": 1},
                "stream_range": {"start": index, "end": index + 1},
            }),
        )?;
        case.add_edge(Edge {
            from: 1,
            to: node,
            relation: "candidate_framed_as".to_owned(),
            status: if index % 2 == 0 {
                EvidenceStatus::Hypothesis
            } else {
                EvidenceStatus::ConstraintFailed
            },
            reason: "the same framing rule describes each source range".to_owned(),
        })?;
    }
    Ok(case)
}

pub(super) fn artifact_provenance(
    case_id: Option<&str>,
    selected_node_id: Option<u64>,
    validation_node_id: Option<u64>,
    extension_node_id: Option<u64>,
) -> ArtifactProvenance {
    ArtifactProvenance {
        category: String::from("recovered_artifact"),
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: case_id.map(str::to_owned),
        selected_node_id,
        validation_node_id,
        extension_node_id,
        node: None,
        description: Some(String::from("recovered object")),
        selection: None,
        signature_candidates: Vec::new(),
        source_ranges: Vec::new(),
        canonical_origin: json!({"category": "recovered_artifact", "case_id": case_id}),
    }
}

pub(super) fn artifact_origins(manifest: &Value) -> Result<&[Value], Box<dyn Error>> {
    let artifact = json_array_item(manifest, 0, "artifact manifest entry")?;
    field(artifact, "provenance", "artifact provenance")?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "artifact provenance is not an array".into())
}

pub(super) fn first_artifact_origin(manifest: &Value) -> Result<&Value, Box<dyn Error>> {
    slice_item(artifact_origins(manifest)?, 0, "first artifact origin")
}

pub(super) fn assert_receipt_case(record: &Value) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        field(
            field(record, "metadata", "metadata")?,
            "schema_version",
            "schema version"
        )?,
        1
    );
    let nodes = field(record, "nodes", "nodes")?;
    let first_node = json_array_item(nodes, 0, "first evidence node")?;
    let second_node = json_array_item(nodes, 1, "second evidence node")?;
    assert_eq!(field(first_node, "id", "first node id")?, 1);
    assert_eq!(field(second_node, "id", "second node id")?, 2);
    let first_range = json_array_item(
        field(first_node, "ranges", "first node ranges")?,
        0,
        "first source range",
    )?;
    assert_eq!(field(first_range, "packet", "source packet")?, 8);
    assert_eq!(field(first_range, "offset", "source offset")?, 20);
    assert_eq!(
        field(
            field(second_node, "details", "second node details")?,
            "representation",
            "receipt representation",
        )?,
        "json_blob"
    );
    let edge = json_array_item(field(record, "edges", "edges")?, 0, "first evidence edge")?;
    assert_eq!(field(edge, "from", "edge source")?, 1);
    assert_eq!(field(edge, "to", "edge target")?, 2);
    assert_eq!(field(edge, "status", "edge status")?, "observed");
    assert_eq!(
        field(edge, "reason", "edge reason")?,
        "receipt observes the retained output mapping"
    );
    assert_eq!(
        json_array_item(
            field(record, "limitations", "limitations")?,
            0,
            "first limitation",
        )?,
        "sample scope limitation"
    );
    let blobs = field(record, "blobs", "blobs")?
        .as_array()
        .ok_or("evidence blobs are not an array")?;
    assert_eq!(blobs.len(), 2);
    let receipt_blob = blobs
        .iter()
        .find(|blob| blob.get("inline_payload").is_some_and(Value::is_object))
        .ok_or("marked receipt JSON payload is missing")?;
    assert_eq!(
        field(
            field(receipt_blob, "inline_payload", "inline receipt payload")?,
            "mapping_count",
            "receipt mapping count",
        )?,
        1
    );
    assert!(
        field(receipt_blob, "byte_length", "receipt byte length")?
            .as_u64()
            .is_some()
    );
    assert!(blobs.iter().all(|blob| blob.get("bytes_base64").is_none()));
    Ok(())
}

fn field<'a>(value: &'a Value, name: &str, context: &str) -> Result<&'a Value, Box<dyn Error>> {
    value
        .get(name)
        .ok_or_else(|| format!("{context} is missing").into())
}

fn json_array_item<'a>(
    value: &'a Value,
    index: usize,
    context: &str,
) -> Result<&'a Value, Box<dyn Error>> {
    value
        .as_array()
        .and_then(|items| items.get(index))
        .ok_or_else(|| format!("{context} is missing").into())
}

fn slice_item<'a>(
    items: &'a [Value],
    index: usize,
    context: &str,
) -> Result<&'a Value, Box<dyn Error>> {
    items
        .get(index)
        .ok_or_else(|| format!("{context} is missing").into())
}

pub(super) fn read_sidecar_bytes(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let normalized = read_normalized_sidecar_bytes(path)?;
    let mut canonical = Vec::new();
    l2_workbench::evidence::decode_published_evidence(
        ENCODING_VERSION,
        Cursor::new(normalized),
        &mut canonical,
        l2_workbench::evidence::PublishedEvidenceLimits::new(u64::MAX, 32 * 1024 * 1024),
    )?;
    Ok(canonical)
}

pub(super) fn read_normalized_sidecar_bytes(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut gzip_reader = MultiGzDecoder::new(fs::File::open(path)?);
    let mut jsonl_bytes = Vec::new();
    gzip_reader.read_to_end(&mut jsonl_bytes)?;
    Ok(jsonl_bytes)
}

pub(super) fn read_sidecar(path: &Path) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(String::from_utf8(read_sidecar_bytes(path)?)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?)
}
