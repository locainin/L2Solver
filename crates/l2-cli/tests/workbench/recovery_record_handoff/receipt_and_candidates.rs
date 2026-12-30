use super::*;

pub(super) fn assert_parse_receipt(
    case: &Case,
    receipt: &Value,
    frame_ids: &[u64],
) -> TestResult<Value> {
    let inputs = receipt
        .get("inputs")
        .and_then(Value::as_array)
        .ok_or_else(|| evidence_error("record parse receipt omitted its inputs"))?;
    require(
        inputs.len() == frame_ids.len(),
        "record parse receipt does not cover every decoded frame",
    )?;
    let mut selected_schema: Option<Value> = None;
    for (input, frame_id) in inputs.iter().zip(frame_ids) {
        require(
            input.get("input_node").and_then(Value::as_u64) == Some(*frame_id),
            "record receipt input order differs from the assembled frame order",
        )?;
        let frame = required_node(case, *frame_id, "relational_decoded_frame")?;
        let frame_blob_id = frame
            .blob
            .as_deref()
            .ok_or_else(|| evidence_error("decoded frame has no retained blob identity"))?;
        let frame_blob = case
            .blob(frame_blob_id)
            .ok_or_else(|| evidence_error("decoded frame blob is unavailable"))?;
        let frame_sha256 = frame_blob_id
            .strip_prefix("sha256:")
            .ok_or_else(|| evidence_error("decoded frame blob id is not a SHA-256 identity"))?;
        require(
            input.get("input_length").and_then(Value::as_u64)
                == u64::try_from(frame_blob.bytes.len()).ok()
                && input.get("input_sha256").and_then(Value::as_str) == Some(frame_sha256)
                && frame.details.get("sha256").and_then(Value::as_str) == Some(frame_sha256),
            "record parse receipt does not bind the exact decoded frame bytes",
        )?;
        let schema = input
            .pointer("/parse/schema")
            .cloned()
            .ok_or_else(|| evidence_error("record parse receipt omitted the strict schema"))?;
        if let Some(expected_schema) = &selected_schema {
            require(
                &schema == expected_schema,
                "record parse receipt applies different schemas to sibling frames",
            )?;
        } else {
            selected_schema = Some(schema);
        }
    }
    selected_schema.ok_or_else(|| evidence_error("record parse receipt has no selected schema"))
}

pub(super) fn assert_schema_selected_from_gate(
    case: &Case,
    receipt_node_id: u64,
    report_node_id: u64,
) -> TestResult<()> {
    let selected_report_ids = case
        .edges()?
        .iter()
        .filter(|edge| edge.to == receipt_node_id && edge.relation == "record_schema_selected_from")
        .map(|edge| edge.from)
        .collect::<BTreeSet<_>>();
    // The accepted gate already froze the schema, so assembly must use that receipt
    require(
        selected_report_ids == BTreeSet::from([report_node_id]),
        "record parse receipt does not select its exact accepted relational schema report",
    )
}

pub(super) fn assert_gate_input_partition(
    case: &Case,
    report: &Value,
    frame_ids: &[u64],
) -> TestResult<()> {
    let discovery_sessions = required_u64_set(
        report.get("discovery_sessions"),
        "relational discovery sessions",
    )?;
    let heldout_sessions = required_u64_set(
        report.get("heldout_sessions"),
        "relational held-out sessions",
    )?;
    require(
        !discovery_sessions.is_empty()
            && !heldout_sessions.is_empty()
            && discovery_sessions.is_disjoint(&heldout_sessions),
        "relational discovery and held-out sessions are empty or overlap",
    )?;

    let mut frame_sessions = BTreeSet::new();
    let mut original_input_ids = BTreeSet::new();
    for frame_id in frame_ids {
        let frame = required_node(case, *frame_id, "relational_decoded_frame")?;
        let session_id = required_u64(&frame.details, "session_node_id")?;
        frame_sessions.insert(session_id);
        original_input_ids.insert(required_u64(&frame.details, "input_frame_node_id")?);
    }
    let all_relational_sessions = discovery_sessions
        .union(&heldout_sessions)
        .copied()
        .collect::<BTreeSet<_>>();
    let report_input_ids = required_u64_set(
        report.get("input_sample_node_ids"),
        "relational gate input samples",
    )?;
    require(
        frame_sessions == all_relational_sessions && original_input_ids == report_input_ids,
        "assembly inputs differ from the frozen gate inputs or training and held-out sessions",
    )
}

pub(super) fn assert_candidate_and_validation(
    case: &Case,
    output: &Node,
    candidate: &Node,
    receipt_node_id: u64,
    frame_ids: &[u64],
    expected_blob_id: &str,
    expected_length: usize,
) -> TestResult<()> {
    assert_candidate_contains_exact_artifact(
        case,
        candidate,
        receipt_node_id,
        expected_blob_id,
        expected_length,
    )?;
    assert_candidate_preserves_frame_ancestry(case, output, candidate, frame_ids)?;
    assert_candidate_has_exact_validation(case, output, candidate, expected_length)
}

fn assert_candidate_contains_exact_artifact(
    case: &Case,
    candidate: &Node,
    receipt_node_id: u64,
    expected_blob_id: &str,
    expected_length: usize,
) -> TestResult<()> {
    require(
        candidate.blob.as_deref() == Some(expected_blob_id)
            && node_bytes(case, candidate).is_some_and(|bytes| bytes.len() == expected_length)
            && candidate
                .details
                .get("output_sha256")
                .and_then(Value::as_str)
                == expected_blob_id.strip_prefix("sha256:")
            && candidate
                .details
                .get("output_length")
                .and_then(Value::as_u64)
                == u64::try_from(expected_length).ok(),
        "record assembly candidate does not contain the exact expected artifact bytes",
    )?;
    require(
        candidate
            .details
            .get("receipt_node")
            .and_then(Value::as_u64)
            == Some(receipt_node_id)
            && candidate.details.get("group_complete") == Some(&Value::Bool(false))
            && candidate
                .details
                .get("terminal_sequence")
                .is_some_and(Value::is_null),
        "record assembly lost its receipt or claimed an unknown terminal sequence",
    )
}

fn assert_candidate_preserves_frame_ancestry(
    case: &Case,
    output: &Node,
    candidate: &Node,
    frame_ids: &[u64],
) -> TestResult<()> {
    let candidate_frame_ids = case
        .edges()?
        .iter()
        .filter(|edge| edge.to == candidate.id && edge.relation == "candidate_from")
        .map(|edge| edge.from)
        .filter(|node_id| {
            case.node(*node_id)
                .is_some_and(|node| node.kind == "relational_decoded_frame")
        })
        .collect::<BTreeSet<_>>();
    require(
        candidate_frame_ids == frame_ids.iter().copied().collect()
            && case.edges()?.iter().any(|edge| {
                edge.from == output.id
                    && edge.to == candidate.id
                    && edge.relation == "validated_record_assembly"
                    && edge.status == EvidenceStatus::Observed
            }),
        "record candidate does not preserve the exact decoded frame ancestry",
    )
}

fn assert_candidate_has_exact_validation(
    case: &Case,
    output: &Node,
    candidate: &Node,
    expected_length: usize,
) -> TestResult<()> {
    let validation = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "artifact_validation_receipt"
                && node.details.get("input_node").and_then(Value::as_u64) == Some(candidate.id)
                && node.details.get("status").and_then(Value::as_str) == Some("validated")
                && node.details.get("format").and_then(Value::as_str) == Some("png")
                && node.details.get("boundary").and_then(Value::as_str) == Some("png_iend")
                && node
                    .details
                    .pointer("/range/offset")
                    .and_then(Value::as_u64)
                    == Some(0)
                && node
                    .details
                    .pointer("/range/length")
                    .and_then(Value::as_u64)
                    == u64::try_from(expected_length).ok()
        })
        .ok_or_else(|| evidence_error("record candidate lacks exact whole-range PNG validation"))?;
    require(
        case.edges()?.iter().any(|edge| {
            edge.from == candidate.id
                && edge.to == validation.id
                && edge.relation == "validated_range"
                && edge.status == EvidenceStatus::Observed
        }),
        "whole-range validation is not linked to the assembled record candidate",
    )?;
    require(
        output
            .details
            .get("terminal_sequence")
            .and_then(Value::as_str)
            == Some("unknown"),
        "relational output did not preserve the unknown terminal sequence",
    )
}
