use super::*;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn record_stream(
    records: &[(&[u8], u16, &[u8])],
    with_count: bool,
) -> TestResult<Vec<u8>> {
    let mut bytes = if with_count {
        vec![u8::try_from(records.len())?]
    } else {
        Vec::new()
    };
    for (id, seq, payload) in records {
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
        bytes.extend_from_slice(payload);
    }
    Ok(bytes)
}

pub(super) fn default_schema() -> Value {
    json!({
        "records_offset":1,
        "count":{"kind":"field","field":{"offset":0,"width":1,"byte_order":"big_endian"}},
        "identifier":{"offset":0,"width":2},
        "sequence":{"offset":2,"width":2,"byte_order":"big_endian"},
        "length":{"offset":4,"width":2,"byte_order":"big_endian"},
        "data_offset":6,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":1
    })
}

pub(super) fn until_end_schema() -> Value {
    let mut s = default_schema();
    if let Some(obj) = s.as_object_mut() {
        obj.insert("records_offset".to_owned(), json!(0));
        obj.insert("count".to_owned(), json!({"kind":"until_end"}));
    }
    s
}

pub(super) fn run_records(
    case: &Case,
    nodes: &[u64],
    schema: &Value,
    extra: &[&str],
) -> TestResult<Output> {
    let dir = tempfile::tempdir()?;
    let schema_path = dir.path().join("schema.json");
    fs::write(&schema_path, serde_json::to_vec(schema)?)?;
    let mut owned = vec!["records".to_owned(), "-".to_owned()];
    for node in nodes {
        owned.push("--node".to_owned());
        owned.push(node.to_string());
    }
    owned.push("--schema".to_owned());
    owned.push(path_arg(&schema_path)?.to_owned());
    owned.extend(extra.iter().map(|s| (*s).to_owned()));
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    run(&args, &case.to_json()?)
}

pub(super) fn run_records_ok(
    case: &Case,
    nodes: &[u64],
    schema: &Value,
    extra: &[&str],
) -> TestResult<Case> {
    let output = run_records(case, nodes, schema, extra)?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Case::from_json(&output.stdout)?)
}

pub(super) fn find_node<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("missing {kind} node").into())
}

pub(super) fn node_bytes<'a>(case: &'a Case, node: &Node) -> TestResult<&'a [u8]> {
    case.blobs()
        .iter()
        .find(|b| Some(&b.id) == node.blob.as_ref())
        .map(|b| b.bytes.as_slice())
        .ok_or_else(|| format!("missing bytes for {} node", node.kind).into())
}

pub(super) fn record_receipt(case: &Case) -> TestResult<(u64, Value)> {
    let receipt = find_node(case, "record_parse_receipt")?;
    Ok((
        receipt.id,
        serde_json::from_slice(node_bytes(case, receipt)?)?,
    ))
}
