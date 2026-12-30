use super::*;

pub(super) type RecoveredSnapshot = (Vec<Vec<u8>>, Vec<String>);

pub(super) fn recover_in_order(
    nodes: &[(&str, &[u8])],
) -> Result<RecoveredSnapshot, Box<dyn Error>> {
    let mut case = Case::new();
    for (kind, bytes) in nodes {
        source(&mut case, kind, bytes)?;
    }
    let outcome = execute(&mut case, &hex_plan(), &policy())?;
    let mut artifacts = validated_input_bytes(&case, &outcome.candidates);
    artifacts.sort();

    let node_keys = semantic_node_keys(&case)?;
    let mut edges = case
        .edges()
        .expect("read fixture relationships")
        .iter()
        .filter_map(|edge| {
            Some(format!(
                "{}>{}:{}:{:?}",
                node_keys.get(&edge.from)?,
                node_keys.get(&edge.to)?,
                edge.relation,
                edge.status
            ))
        })
        .collect::<Vec<_>>();
    edges.sort();
    Ok((artifacts, edges))
}

pub(super) fn semantic_node_keys(case: &Case) -> Result<HashMap<u64, String>, Box<dyn Error>> {
    let blobs = case
        .blobs()
        .iter()
        .map(|blob| (blob.id.as_str(), blob.bytes.as_slice()))
        .collect::<HashMap<_, _>>();
    let mut labels = HashMap::new();
    for node in case.nodes() {
        let is_receipt = node.kind.ends_with("_receipt")
            || node.kind.ends_with("_rejected")
            || node.kind == "artifact_parse_rejection";
        let label = if is_receipt {
            let value = node
                .blob
                .as_deref()
                .and_then(|blob_id| blobs.get(blob_id).copied())
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
                .unwrap_or_else(|| node.details.clone());
            let mut value = value;
            normalize_node_references(&mut value, &labels);
            format!("{}:{}", node.kind, serde_json::to_string(&value)?)
        } else {
            format!("{}:{}", node.kind, node.blob.as_deref().unwrap_or(""))
        };
        labels.insert(node.id, label);
    }
    Ok(labels)
}

pub(super) fn normalize_node_references(
    value: &mut serde_json::Value,
    labels: &HashMap<u64, String>,
) {
    match value {
        serde_json::Value::Object(fields) => {
            for (field, value) in fields {
                if let Some(label) = value
                    .as_u64()
                    .and_then(|id| labels.get(&id))
                    .filter(|_| field.ends_with("_node") || field == "node")
                {
                    *value = serde_json::Value::String(label.clone());
                    continue;
                }
                normalize_node_references(value, labels);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                normalize_node_references(value, labels);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

pub(super) fn source(case: &mut Case, kind: &str, bytes: &[u8]) -> Result<u64, Box<dyn Error>> {
    Ok(case.add_bytes_node(kind, bytes, Vec::new(), json!({}))?)
}

pub(in super::super) fn mapped_tcp_run(
    case: &mut Case,
    bytes: &[u8],
    capture_fingerprint: &[u8],
) -> Result<u64, Box<dyn Error>> {
    let source_length = bytes.len().max(capture_fingerprint.len());
    let source_id = case.add_source(
        "synthetic.pcap",
        "capture",
        u64::try_from(source_length)?,
        &l2_workbench::sha256(capture_fingerprint),
        None,
    )?;
    let mapping = ByteMapping {
        offset: 0,
        range: SourceRange {
            source: source_id,
            packet: Some(1),
            offset: 0,
            length: u64::try_from(bytes.len())?,
        },
    };
    Ok(case.add_mapped_bytes_node("tcp_byte_run", bytes, &[mapping], json!({}))?)
}

pub(super) fn framed_record_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    for (sequence, payload) in [(0_u16, b'x'), (1_u16, b'y')] {
        bytes.push(1);
        bytes.extend_from_slice(b"A1");
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.push(payload);
    }
    bytes
}

pub(super) fn base64_hex_framed_record_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
    use base64::Engine as _;

    let mut bytes = Vec::new();
    for record_part in framed_record_bytes().as_chunks::<8>().0 {
        let hexadecimal = hexadecimal_bytes(record_part)?;
        bytes.extend_from_slice(
            base64::engine::general_purpose::STANDARD
                .encode(hexadecimal)
                .as_bytes(),
        );
    }
    Ok(bytes)
}

pub(super) fn hexadecimal_bytes(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let capacity = bytes
        .len()
        .checked_mul(2)
        .ok_or("hexadecimal fixture length overflowed")?;
    let mut hexadecimal = Vec::with_capacity(capacity);
    for byte in bytes {
        hexadecimal.push(
            *HEX_DIGITS
                .get(usize::from(byte >> 4))
                .ok_or("high hexadecimal digit is out of range")?,
        );
        hexadecimal.push(
            *HEX_DIGITS
                .get(usize::from(byte & 0x0f))
                .ok_or("low hexadecimal digit is out of range")?,
        );
    }
    Ok(hexadecimal)
}

pub(super) fn framed_record_schema() -> Result<l2_workbench::protocol::RecordSchema, Box<dyn Error>>
{
    Ok(serde_json::from_value(json!({
        "records_offset":1,
        "count":{"kind":"field","field":{"offset":0,"width":1,"byte_order":"big_endian"}},
        "identifier":{"offset":0,"width":2},
        "sequence":{"offset":2,"width":2,"byte_order":"big_endian"},
        "length":{"offset":4,"width":2,"byte_order":"big_endian"},
        "data_offset":6,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":1
    }))?)
}

pub(super) fn candidate_record_schema()
-> Result<l2_workbench::protocol::RecordSchema, Box<dyn Error>> {
    Ok(serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":1,"width":1,"byte_order":"big_endian"},
        "length":{"offset":2,"width":1,"byte_order":"big_endian"},
        "data_offset":3,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":null
    }))?)
}

pub(super) fn framing_receipt_for_view(case: &Case, view_id: u64) -> Option<u64> {
    let source_input = case
        .nodes()
        .iter()
        .find(|node| node.id == view_id)?
        .details
        .get("source_input_node")?
        .as_u64()?;
    case.edges()
        .expect("read fixture relationships")
        .iter()
        .filter(|edge| edge.from == source_input && edge.relation == "derived_from")
        .find_map(|edge| {
            case.nodes()
                .iter()
                .find(|node| node.id == edge.to)
                .filter(|node| node.kind == "custom_protocol_framing_receipt")
                .map(|_| edge.to)
        })
}

pub(super) fn stored_zip(name: &[u8], content: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    stored_zip_entries(&[(name, content)])
}

pub(in super::super) fn stored_zip_entries(
    entries: &[(&[u8], &[u8])],
) -> Result<Vec<u8>, Box<dyn Error>> {
    super::super::test_support::stored_zip_entries(entries)
}

pub(super) fn hex_plan() -> RecoveryPlan {
    RecoveryPlan {
        recipes: vec![hex_recipe()],
        ..RecoveryPlan::default()
    }
}

pub(super) fn hex_recipe() -> Recipe {
    Recipe {
        steps: vec![Operation::HexDecode {}],
        constraints: Vec::new(),
    }
}

pub(super) fn base64_decode_recipe() -> Recipe {
    super::super::test_support::base64_decode_recipe()
}

pub(super) fn only_transform<'a>(
    candidates: &'a [RecoveryCandidate],
    recipe: &Recipe,
    input_blob_id: &str,
) -> Result<&'a RecoveryCandidate, Box<dyn Error>> {
    let mut matches = candidates.iter().filter(|candidate| {
        candidate.task() == &RecoveryTask::Transform(recipe.clone())
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.blob_id() == input_blob_id)
    });
    let candidate = matches.next().ok_or("transform candidate is missing")?;
    if matches.next().is_some() {
        return Err("transform candidate was executed more than once".into());
    }
    Ok(candidate)
}

pub(super) fn is_terminal(candidate: &RecoveryCandidate) -> bool {
    matches!(candidate.state(), RecoveryCandidateState::Finished { .. })
}

pub(super) fn validated_input_bytes(case: &Case, candidates: &[RecoveryCandidate]) -> Vec<Vec<u8>> {
    candidates
        .iter()
        .filter_map(|candidate| {
            let RecoveryCandidateState::Finished {
                result: RecoveryResult::ObservedValidation { .. },
                ..
            } = candidate.state()
            else {
                return None;
            };
            let input = candidate.inputs().first()?;
            case.blobs()
                .iter()
                .find(|blob| blob.id == input.blob_id())
                .map(|blob| blob.bytes.clone())
        })
        .collect()
}
