use crate::{TestResult, bytes_node, edge, encode_snapshot, range, snapshot_limits};
use l2_workbench::{
    evidence::{
        Case, CaseSnapshotLimits, EvidenceError, EvidenceStatus::Observed, MAX_CASE_JSON_BYTES,
    },
    sha256,
};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

const LARGE_BLOB_BYTES: usize = 48 * 1024 * 1024;

fn from_snap(graph: &[u8], pack: &[u8]) -> Result<Case, EvidenceError> {
    Case::from_snapshot(graph, pack, snapshot_limits()).map(|(c, _)| c)
}

#[test]
fn snapshot_graph_keeps_existing_bytes_escaped_text_and_zero_length_blobs() -> TestResult {
    let mut simple = Case::new();
    let id = bytes_node(&mut simple, "sample", b"x", json!({}))?;
    simple.add_edge(edge(id, id, "supports", Observed, "observed once"))?;
    simple.add_limitation("scope")?;
    let (graph, pack) = encode_snapshot(&simple, snapshot_limits())?;
    assert_eq!(pack, b"x");
    let mut decoded = String::new();
    flate2::read::GzDecoder::new(graph.as_slice()).read_to_string(&mut decoded)?;
    let blob = format!("sha256:{}", sha256(b"x"));
    let expected = format!(
        concat!(
            "{{\"record\":\"header\",\"value\":{{\"format_version\":1,\"schema_version\":1,\"collection_complete\":true,\"resource_limits\":{{\"blob_bytes\":null}},\"source_count\":0,\"blob_count\":1,\"node_count\":1,\"edge_count\":1,\"limitation_count\":1,\"blob_pack_bytes\":1}}}}\n",
            "{{\"record\":\"blob\",\"value\":{{\"id\":\"{blob}\",\"offset\":0,\"length\":1}}}}\n",
            "{{\"record\":\"node\",\"value\":{{\"id\":1,\"kind\":\"sample\",\"blob\":\"{blob}\",\"ranges\":[],\"details\":{{}}}}}}\n",
            "{{\"record\":\"edge\",\"value\":{{\"from\":1,\"to\":1,\"relation\":\"supports\",\"status\":\"observed\",\"reason\":\"observed once\"}}}}\n",
            "{{\"record\":\"limitation\",\"value\":\"scope\"}}\n"
        ),
        blob = blob
    );
    assert_eq!(decoded, expected);

    let bytes = b"quoted text fixture";
    let mut escaped = Case::with_blob_limit(bytes.len() + 1)?;
    let blob_id = escaped.add_blob(bytes)?;
    let (content_id, len) = (sha256(bytes), u64::try_from(bytes.len())?);
    let source_id = escaped.add_source(
        "capture\"quoted.bin",
        r"capture\kind",
        len,
        &content_id,
        Some(&blob_id),
    )?;
    escaped.add_source(
        "capture\"alias.bin",
        r"capture\kind",
        len,
        &content_id,
        Some(&blob_id),
    )?;
    let first = escaped.add_node(
        r#"node"kind\part"#,
        Some(&blob_id),
        Vec::new(),
        json!({"note":"ordinary structured text"}),
    )?;
    let second = escaped.add_node("other_node", Some(&blob_id), Vec::new(), json!({}))?;
    escaped.add_edge(edge(
        first,
        second,
        r#"quoted"relation\part"#,
        Observed,
        r#"reason with "quotes" and \ backslashes"#,
    ))?;
    escaped.add_limitation(r#"limitation with "quotes" and \ backslashes"#)?;
    let (graph, pack) = encode_snapshot(&escaped, snapshot_limits())?;
    let decoded = from_snap(&graph, &pack)?;
    assert_eq!(decoded, escaped);
    assert_eq!(
        decoded.sources().first().map(|s| s.id.as_str()),
        Some(source_id.as_str())
    );

    let zero_case = case_with_shared_blob(&[])?;
    let (graph, pack) = encode_snapshot(&zero_case, snapshot_limits())?;
    assert_eq!(pack, b"");
    assert_eq!(from_snap(&graph, &pack)?, zero_case);
    Ok(())
}

#[test]
fn snapshot_roundtrip_preserves_exact_case_when_json_exceeds_default_limit() -> TestResult {
    let bytes = vec![0xA7; LARGE_BLOB_BYTES];
    let case = case_with_shared_blob(&bytes)?;
    assert!(count_json_bytes(&case)? > u64::try_from(MAX_CASE_JSON_BYTES)?);

    let limit = u64::try_from(LARGE_BLOB_BYTES + 2 * 1024 * 1024)?;
    let limits = CaseSnapshotLimits::new(limit, limit);
    let (mut graph, mut blob_pack) = (Vec::new(), Vec::new());
    let usage = case.write_snapshot(&mut graph, &mut blob_pack, limits)?;

    assert_eq!(usage.blob_pack_bytes, u64::try_from(bytes.len())?);
    assert_eq!(blob_pack, bytes);
    assert!(
        usage.graph_bytes < u64::try_from(MAX_CASE_JSON_BYTES)? && usage.graph_decoded_bytes > 0
    );

    let (decoded, read_usage) =
        Case::from_snapshot(graph.as_slice(), blob_pack.as_slice(), limits)?;
    assert_eq!(
        (read_usage, &decoded, decoded.blob_byte_limit()),
        (usage, &case, Some(LARGE_BLOB_BYTES + 1))
    );
    let blob_id = format!("sha256:{}", sha256(&bytes));
    assert_eq!(
        decoded.blob(&blob_id).map(|b| b.bytes.as_slice()),
        Some(bytes.as_slice())
    );
    Ok(())
}

#[test]
fn snapshot_rejects_corruption_truncation_trailing_streams_bad_headers_and_limits() -> TestResult {
    let case = case_with_shared_blob(b"exact content-addressed blob")?;
    let (graph, pack) = encode_snapshot(&case, snapshot_limits())?;

    let mut flipped = pack.clone();
    *flipped.first_mut().ok_or("empty blob pack")? ^= 0x01;
    assert!(matches!(
        from_snap(&graph, &flipped),
        Err(EvidenceError::HashMismatch)
    ));

    let short_pack = pack.get(..pack.len() - 1).ok_or("empty blob pack")?;
    let mut long_pack = pack.clone();
    long_pack.push(0);
    assert!(from_snap(&graph, short_pack).is_err());
    assert!(from_snap(&graph, &long_pack).is_err());

    let short_graph = graph
        .get(..graph.len().saturating_sub(1))
        .ok_or("empty graph")?;
    assert!(from_snap(short_graph, &pack).is_err());

    for suffix in [
        b"trailing bytes".to_vec(),
        gzip_bytes(b"not another graph record")?,
    ] {
        let mut malformed = graph.clone();
        malformed.extend_from_slice(&suffix);
        assert!(matches!(
            from_snap(&malformed, &pack),
            Err(EvidenceError::InvalidJson)
        ));
    }

    let records = decode_graph_records(&graph)?;
    for (index, field, value) in [
        (0_usize, "node_count", json!(u64::MAX)),
        (2, "offset", json!(1)),
    ] {
        let mut mutated = records.clone();
        mutated
            .get_mut(index)
            .and_then(|r| r.pointer_mut("/value"))
            .and_then(Value::as_object_mut)
            .ok_or("missing record value")?
            .insert(field.to_owned(), value);
        assert!(from_snap(&encode_graph_records(&mutated)?, &pack).is_err());
    }

    let bomb = gzip_bytes(&vec![b'x'; 8 * 1024 * 1024])?;
    assert!(matches!(
        Case::from_snapshot(
            bomb.as_slice(),
            &[][..],
            CaseSnapshotLimits::new(1024 * 1024, 1024)
        ),
        Err(EvidenceError::CaseTooLarge { .. })
    ));

    let physical = u64::try_from(graph.len() + pack.len())?;
    assert!(matches!(
        encode_snapshot(&case, CaseSnapshotLimits::new(physical - 1, 1024)),
        Err(EvidenceError::CaseTooLarge { .. })
    ));
    assert!(matches!(
        Case::from_snapshot(
            graph.as_slice(),
            pack.as_slice(),
            CaseSnapshotLimits::new(1024 * 1024, 1)
        ),
        Err(EvidenceError::CaseTooLarge { .. })
    ));
    Ok(())
}

fn case_with_shared_blob(bytes: &[u8]) -> Result<Case, EvidenceError> {
    let len = u64::try_from(bytes.len()).map_err(|_| EvidenceError::ArithmeticOverflow {
        field: "fixture source length",
    })?;
    let mut case = Case::with_blob_limit(bytes.len() + 1)?;
    let blob_id = case.add_blob(bytes)?;
    let source_id = case.add_source(
        "capture.bin",
        "capture",
        len,
        &sha256(bytes),
        Some(&blob_id),
    )?;
    let ranges = if bytes.is_empty() {
        Vec::new()
    } else {
        vec![range(&source_id, None, 0, len)]
    };
    let first = case.add_node(
        "raw_capture",
        Some(&blob_id),
        ranges,
        json!({"role":"exact fixture payload"}),
    )?;
    let second = case.add_node(
        "same_blob_reference",
        Some(&blob_id),
        Vec::new(),
        json!({"role":"shared content id"}),
    )?;
    case.add_edge(edge(
        first,
        second,
        "same_bytes",
        Observed,
        "both nodes reference one content-addressed blob",
    ))?;
    Ok(case)
}

fn count_json_bytes(case: &Case) -> Result<u64, EvidenceError> {
    struct Counter(u64);
    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(u64::try_from(bytes.len()).map_err(io::Error::other)?)
                .ok_or_else(|| io::Error::other("fixture JSON count overflow"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    case.write_json(&mut counter)?;
    Ok(counter.0)
}

fn decode_graph_records(graph: &[u8]) -> TestResult<Vec<Value>> {
    io::BufReader::new(flate2::read::GzDecoder::new(graph))
        .lines()
        .map(|line| Ok(serde_json::from_str(&line?)?))
        .collect()
}

fn encode_graph_records(records: &[Value]) -> TestResult<Vec<u8>> {
    let mut raw = Vec::new();
    for record in records {
        serde_json::to_writer(&mut raw, record)?;
        raw.push(b'\n');
    }
    gzip_bytes(&raw)
}

fn gzip_bytes(bytes: &[u8]) -> TestResult<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}
