use super::*;

pub(super) type TestResult<T> = Result<T, Box<dyn Error>>;

pub(super) fn unique_observed_parent(
    case: &Case,
    child_id: u64,
    relation: &str,
) -> TestResult<u64> {
    let parents = case
        .edges()?
        .iter()
        .filter(|edge| {
            edge.to == child_id
                && edge.relation == relation
                && edge.status == EvidenceStatus::Observed
        })
        .map(|edge| edge.from)
        .collect::<Vec<_>>();
    require(
        parents.len() == 1,
        "raw run does not have exactly one observed containment ancestor",
    )?;
    parents
        .first()
        .copied()
        .ok_or_else(|| evidence_error("raw run containment ancestor is missing"))
}

pub(super) fn required_u64_set(value: Option<&Value>, label: &str) -> TestResult<BTreeSet<u64>> {
    let ids = required_u64_array(value, label)?;
    let set = ids.iter().copied().collect::<BTreeSet<_>>();
    require(
        set.len() == ids.len(),
        "session partition contains duplicate ids",
    )?;
    Ok(set)
}

pub(super) fn json_blob(case: &Case, node: &Node) -> TestResult<Value> {
    let blob_id = node
        .blob
        .as_deref()
        .ok_or_else(|| evidence_error("evidence node has no JSON blob"))?;
    let blob = case
        .blob(blob_id)
        .ok_or_else(|| evidence_error("evidence JSON blob is unavailable"))?;
    serde_json::from_slice(&blob.bytes).map_err(Into::into)
}

pub(super) fn node_bytes<'case>(case: &'case Case, node: &Node) -> Option<&'case [u8]> {
    node.blob
        .as_deref()
        .and_then(|blob_id| case.blob(blob_id))
        .map(|blob| blob.bytes.as_slice())
}

pub(super) fn required_node<'case>(
    case: &'case Case,
    node_id: u64,
    kind: &str,
) -> TestResult<&'case Node> {
    case.node(node_id)
        .filter(|node| node.kind == kind)
        .ok_or_else(|| evidence_error(format!("evidence node {node_id} is not a {kind}")))
}

pub(super) fn required_u64(value: &Value, key: &str) -> TestResult<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| evidence_error(format!("evidence field {key} is missing or invalid")))
}

pub(super) fn required_string<'value>(value: &'value Value, key: &str) -> TestResult<&'value str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error(format!("evidence field {key} is missing or invalid")))
}

pub(super) fn required_u64_array(value: Option<&Value>, label: &str) -> TestResult<Vec<u64>> {
    value
        .and_then(Value::as_array)
        .ok_or_else(|| evidence_error(format!("{label} are missing")))?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| evidence_error(format!("{label} contain an invalid id")))
        })
        .collect()
}

pub(super) fn require(condition: bool, message: &str) -> TestResult<()> {
    if condition {
        Ok(())
    } else {
        Err(evidence_error(message))
    }
}

pub(super) fn evidence_error(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::other(message.into()))
}
