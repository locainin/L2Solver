use super::*;

pub(super) fn assert_relational_schema_handoff(
    case: &Case,
    report_node_id: u64,
    report: &Value,
    expected_artifact: &[u8],
) -> TestResult<()> {
    let accepted = exact_accepted_schema(report)?;
    let schema = accepted
        .get("schema")
        .ok_or("accepted record schema is missing")?;
    let frame_identities = accepted_frame_identities(accepted)?;
    let expected_sha256 = l2_workbench::sha256(expected_artifact);
    assert_exact_schema_artifact_receipt(accepted, &expected_sha256, expected_artifact.len())?;
    let expected_members = accepted_frame_members(frame_identities)?;
    let selected_receipts = selected_record_receipt_ids(case, report_node_id);
    assert!(
        !selected_receipts.is_empty(),
        "the frozen relational schema was not scheduled for final assembly"
    );
    for receipt_id in selected_receipts {
        let receipt_node = case
            .node(receipt_id)
            .ok_or("selected record receipt disappeared")?;
        assert_receipt_uses_accepted_schema(
            case,
            receipt_node,
            schema,
            &expected_members,
            &expected_sha256,
            expected_artifact.len(),
        )?;
    }
    Ok(())
}

pub(super) fn exact_accepted_schema(report: &Value) -> TestResult<&Value> {
    report
        .get("application_evidence_checks")
        .and_then(Value::as_array)
        .ok_or("relational report omitted application evidence")?
        .iter()
        .find(|check| {
            check.get("artifact_validated") == Some(&Value::Bool(true))
                && check
                    .get("accepted_record_schema")
                    .is_some_and(Value::is_object)
        })
        .and_then(|check| check.get("accepted_record_schema"))
        .ok_or_else(|| "relational report has no exact artifact acceptance".into())
}

pub(super) fn accepted_frame_identities(accepted: &Value) -> TestResult<&[Value]> {
    let strategy = accepted
        .get("strategy")
        .and_then(Value::as_str)
        .ok_or("accepted record schema omitted its discovery strategy")?;
    assert!(matches!(strategy, "fixed_layout" | "repeated_boundaries"));
    let frame_indices = accepted
        .get("frame_indices")
        .and_then(Value::as_array)
        .ok_or("accepted record schema omitted full frame membership")?;
    let identities = accepted
        .get("frame_identities")
        .and_then(Value::as_array)
        .ok_or("accepted record schema omitted frame identities")?;
    assert_ne!(frame_indices.len(), 0);
    assert_eq!(frame_indices.len(), identities.len());
    for (position, (index, identity)) in frame_indices.iter().zip(identities).enumerate() {
        let expected_index = u64::try_from(position).ok();
        assert_eq!(index.as_u64(), expected_index);
        assert_eq!(
            identity.get("frame_index").and_then(Value::as_u64),
            expected_index
        );
        assert!(
            identity
                .get("frame_byte_length")
                .and_then(Value::as_u64)
                .is_some_and(|length| length > 0)
        );
        assert!(
            identity
                .get("frame_bytes_sha256")
                .and_then(Value::as_str)
                .is_some_and(|digest| digest.len() == 64)
        );
    }
    Ok(identities)
}

pub(super) fn assert_exact_schema_artifact_receipt(
    accepted: &Value,
    expected_sha256: &str,
    expected_length: usize,
) -> TestResult<()> {
    let receipt = accepted
        .get("artifact_receipt")
        .ok_or("accepted schema omitted the exact assembled group receipt")?;
    assert_eq!(
        receipt.get("output_sha256").and_then(Value::as_str),
        Some(expected_sha256)
    );
    assert_eq!(
        receipt.get("output_length").and_then(Value::as_u64),
        u64::try_from(expected_length).ok()
    );
    Ok(())
}

pub(super) fn accepted_frame_members(
    identities: &[Value],
) -> TestResult<std::collections::BTreeSet<AcceptedFrameMember>> {
    identities
        .iter()
        .map(|identity| {
            Ok((
                identity
                    .get("input_node_id")
                    .and_then(Value::as_u64)
                    .ok_or("accepted frame omitted its input identity")?,
                identity
                    .pointer("/context/session")
                    .and_then(Value::as_u64)
                    .ok_or("accepted frame omitted its session identity")?,
                identity
                    .get("session_order")
                    .and_then(Value::as_u64)
                    .ok_or("accepted frame omitted its session order")?,
                identity
                    .get("stream_offset")
                    .and_then(Value::as_u64)
                    .ok_or("accepted frame omitted its stream offset")?,
                identity
                    .get("frame_byte_length")
                    .and_then(Value::as_u64)
                    .ok_or("accepted frame omitted its exact byte length")?,
                identity
                    .get("frame_bytes_sha256")
                    .and_then(Value::as_str)
                    .ok_or("accepted frame omitted its exact byte digest")?
                    .to_owned(),
            ))
        })
        .collect()
}

pub(super) fn selected_record_receipt_ids(case: &Case, report_node_id: u64) -> Vec<u64> {
    case.edges()
        .expect("read fixture relationships")
        .iter()
        .filter(|edge| {
            edge.from == report_node_id && edge.relation == "record_schema_selected_from"
        })
        .map(|edge| edge.to)
        .filter(|node_id| {
            case.node(*node_id)
                .is_some_and(|node| node.kind == "record_parse_receipt")
        })
        .collect()
}

pub(super) fn assert_receipt_uses_accepted_schema(
    case: &Case,
    receipt_node: &l2_workbench::evidence::Node,
    schema: &Value,
    expected_members: &std::collections::BTreeSet<AcceptedFrameMember>,
    expected_sha256: &str,
    expected_length: usize,
) -> TestResult<()> {
    let blob_id = receipt_node
        .blob
        .as_deref()
        .ok_or("selected record receipt has no serialized evidence")?;
    let blob = case
        .blob(blob_id)
        .ok_or("selected record receipt bytes are missing")?;
    let receipt: Value = serde_json::from_slice(&blob.bytes)?;
    let inputs = receipt
        .get("inputs")
        .and_then(Value::as_array)
        .ok_or("record receipt omitted its full input list")?;
    assert_eq!(inputs.len(), expected_members.len());
    assert_receipt_input_members(case, inputs, schema, expected_members)?;
    assert!(
        receipt_has_exact_artifact(&receipt, expected_sha256, expected_length),
        "record receipt omitted the exact expected artifact group"
    );
    Ok(())
}

pub(super) fn assert_receipt_input_members(
    case: &Case,
    inputs: &[Value],
    schema: &Value,
    expected_members: &std::collections::BTreeSet<AcceptedFrameMember>,
) -> TestResult<()> {
    let mut receipt_frame_ids = std::collections::BTreeSet::new();
    for input in inputs {
        let frame_node_id = input
            .get("input_node")
            .and_then(Value::as_u64)
            .ok_or("record receipt input omitted its frame node")?;
        assert!(receipt_frame_ids.insert(frame_node_id));
        let frame = case
            .node(frame_node_id)
            .filter(|node| node.kind == "relational_decoded_frame")
            .ok_or("record receipt did not retain a relational decoded frame")?;
        assert!(expected_members.contains(&accepted_frame_member(case, frame)?));
        let parse_schema = input
            .pointer("/parse/schema")
            .ok_or("final record parse did not retain its schema")?;
        assert_eq!(parse_schema, schema);
    }
    assert_eq!(receipt_frame_ids.len(), inputs.len());
    Ok(())
}

pub(super) fn accepted_frame_member(
    case: &Case,
    frame: &l2_workbench::evidence::Node,
) -> TestResult<AcceptedFrameMember> {
    let blob_id = frame
        .blob
        .as_deref()
        .ok_or("decoded frame bytes are missing")?;
    let blob = case
        .blob(blob_id)
        .ok_or("decoded frame bytes are missing")?;
    let digest = blob_id
        .strip_prefix("sha256:")
        .ok_or("decoded frame blob digest is missing")?;
    Ok((
        frame
            .details
            .get("input_frame_node_id")
            .and_then(Value::as_u64)
            .ok_or("decoded frame omitted its source input identity")?,
        frame
            .details
            .get("session_node_id")
            .and_then(Value::as_u64)
            .ok_or("decoded frame omitted its session identity")?,
        frame
            .details
            .get("session_order")
            .and_then(Value::as_u64)
            .ok_or("decoded frame omitted its session order")?,
        frame
            .details
            .get("stream_offset")
            .and_then(Value::as_u64)
            .ok_or("decoded frame omitted its stream offset")?,
        u64::try_from(blob.bytes.len())?,
        digest.to_owned(),
    ))
}

pub(super) fn receipt_has_exact_artifact(
    receipt: &Value,
    expected_sha256: &str,
    length: usize,
) -> bool {
    receipt
        .pointer("/assembly/groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups.iter().any(|group| {
                group.get("output_sha256").and_then(Value::as_str) == Some(expected_sha256)
                    && group.get("output_length").and_then(Value::as_u64)
                        == u64::try_from(length).ok()
            })
        })
}

pub(super) fn assert_decoded_frames_feed_record_parser(case: &Case) {
    let decoded_frames: std::collections::BTreeSet<u64> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "relational_decoded_frame")
        .map(|n| n.id)
        .collect();
    assert_ne!(decoded_frames.len(), 0);
    assert!(case.nodes().iter().any(|n| {
        matches!(n.kind.as_str(), "record_candidate" | "record_object")
            && case
                .edges()
                .expect("read fixture relationships")
                .iter()
                .any(|e| e.to == n.id && decoded_frames.contains(&e.from))
    }));
}
