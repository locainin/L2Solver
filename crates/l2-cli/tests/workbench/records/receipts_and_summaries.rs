use super::*;

#[test]
fn record_receipt_input_digest_matches_the_canonical_blob_digest() -> TestResult {
    let bytes = record_stream(&[(b"D1", 0, b"payload")], true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;
    let digest = case
        .blobs()
        .first()
        .and_then(|b| b.id.strip_prefix("sha256:"))
        .ok_or("canonical SHA-256 missing")?
        .to_owned();

    let result = run_records_ok(&case, &[input], &default_schema(), &[])?;
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt.pointer("/inputs/0/input_sha256"),
        Some(&json!(digest))
    );
    assert_eq!(receipt.pointer("/input_sha256"), Some(&json!(digest)));
    assert_eq!(
        receipt.pointer("/inputs/0/input_length"),
        Some(&json!(bytes.len()))
    );
    Ok(())
}

#[test]
fn command_complete_objects_explains_incomplete() -> TestResult {
    let bytes = record_stream(
        &[
            (b"P1", 0, b"alpha"),
            (b"Q2", 1, b"orphan"),
            (b"P1", 1, b"beta"),
        ],
        true,
    )?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;

    let result = run_records_ok(&case, &[input], &default_schema(), &[])?;
    let object = find_node(&result, "record_object")?;
    assert_eq!(node_bytes(&result, object)?, b"alphabeta");
    assert_eq!(object.details.get("input_node"), Some(&json!(input)));
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt.pointer("/assembly/groups/0/parts/0/input/start"),
        Some(&json!(7))
    );
    assert_eq!(
        receipt.pointer("/assembly/groups/0/parts/1/output/start"),
        Some(&json!(5))
    );
    assert_eq!(
        receipt.pointer("/assembly/terminal_sequence"),
        Some(&json!(1))
    );
    assert!(result.nodes().iter().any(|n| {
        n.kind == "record_group_issue"
            && n.details
                .get("missing_sequence_count")
                .and_then(Value::as_u64)
                == Some(1)
    }));
    assert!(
        result
            .edges()?
            .iter()
            .any(|e| e.from == input && e.to == object.id && e.relation == "assembled_from")
    );
    assert!(
        result
            .limitations()
            .iter()
            .any(|v| v.contains("Record field meanings and sequence bases are operator supplied"))
    );
    Ok(())
}

#[test]
fn command_prefix_without_complete_objects() -> TestResult {
    let mut schema = default_schema();
    schema
        .as_object_mut()
        .ok_or("schema")?
        .remove("terminal_sequence");
    let bytes = record_stream(&[(b"P1", 0, b"alpha"), (b"P1", 1, b"beta")], true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;

    let result = run_records_ok(&case, &[input], &schema, &[])?;
    assert!(!result.nodes().iter().any(|n| n.kind == "record_object"));
    let candidate = find_node(&result, "record_candidate")?;
    assert_eq!(node_bytes(&result, candidate)?, b"alphabeta");
    assert_eq!(
        candidate.details.get("completion_basis"),
        Some(&json!("observed_prefix_only"))
    );
    let issue = find_node(&result, "record_group_issue")?;
    assert_eq!(
        issue.details.get("completion_basis"),
        Some(&json!("observed_prefix_only"))
    );
    for field in [
        "missing_sequence_count",
        "duplicate_sequence_count",
        "sequences_before_base_count",
        "sequences_after_terminal_count",
    ] {
        assert_eq!(issue.details.get(field), Some(&json!(0)));
    }
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt.pointer("/assembly/terminal_sequence"),
        Some(&Value::Null)
    );
    assert_eq!(
        receipt.pointer("/assembly/groups/0/complete"),
        Some(&json!(false))
    );
    assert!(result.edges()?.iter().any(|e| {
        e.to == issue.id
            && e.reason
                .contains("No operator-supplied terminal sequence establishes an end")
    }));
    assert!(
        result
            .edges()?
            .iter()
            .any(|e| e.from == input && e.to == candidate.id && e.relation == "candidate_from")
    );
    Ok(())
}

#[test]
fn command_deduplicates_input_provenance_stable() -> TestResult {
    let bytes = record_stream(&[(b"D1", 0, b"payload")], true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;

    let result = run_records_ok(&case, &[input, input], &default_schema(), &[])?;
    let issue = find_node(&result, "record_group_issue")?;
    assert_eq!(issue.details.get("input_node"), Some(&json!(input)));
    assert_eq!(issue.details.get("input_count"), Some(&json!(1)));
    assert_eq!(
        issue.details.get("completion_basis"),
        Some(&json!("operator_terminal_sequence"))
    );
    Ok(())
}

#[test]
fn command_summarizes_without_copying_examples() -> TestResult {
    let mut schema = default_schema();
    let obj = schema.as_object_mut().ok_or("schema")?;
    obj.insert("sequence_base".to_owned(), json!(2));
    obj.insert("terminal_sequence".to_owned(), json!(3));
    let recs: Vec<_> = [0, 1, 2, 2, 2, 3, 3, 4, 5]
        .into_iter()
        .map(|s| (&b"D1"[..], s, &b"x"[..]))
        .collect();
    let bytes = record_stream(&recs, true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;

    let result = run_records_ok(&case, &[input], &schema, &["--max-issue-examples", "1"])?;
    let issue = find_node(&result, "record_group_issue")?;
    for (field, expected) in [
        ("missing_sequence_count", 0),
        ("duplicate_sequence_count", 2),
        ("sequences_before_base_count", 2),
        ("sequences_after_terminal_count", 2),
    ] {
        assert_eq!(issue.details.get(field), Some(&json!(expected)));
    }
    for field in [
        "missing_sequences",
        "duplicate_sequences",
        "sequences_before_base",
        "sequences_after_terminal",
    ] {
        assert!(issue.details.get(field).is_none());
    }
    let (_, receipt) = record_receipt(&result)?;
    for field in [
        "duplicate_sequences",
        "sequences_before_base",
        "sequences_after_terminal",
    ] {
        assert_eq!(
            receipt
                .pointer(&format!("/assembly/groups/0/{field}"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
    }
    Ok(())
}

#[test]
fn command_large_selection_and_examples_stay_in_receipt_blob() -> TestResult {
    // 2048 repeated input selections
    let bytes = record_stream(&[(b"R1", 0, b"x")], true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;
    let result = run_records_ok(&case, &[input; 2_048], &default_schema(), &[])?;
    let receipt_node = find_node(&result, "record_parse_receipt")?;
    assert_eq!(receipt_node.details.get("input_count"), Some(&json!(2_048)));
    assert!(receipt_node.details.get("input_nodes").is_none());
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt
            .get("inputs")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2_048)
    );

    // 2048 missing sequence examples
    let mut schema = default_schema();
    schema
        .as_object_mut()
        .ok_or("schema")?
        .insert("terminal_sequence".to_owned(), json!(2_048));
    let bytes = record_stream(&[(b"R2", 0, b"x")], true)?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_stream", &bytes, Vec::new(), json!({}))?;
    let result = run_records_ok(&case, &[input], &schema, &["--max-issue-examples", "2048"])?;
    let issue = find_node(&result, "record_group_issue")?;
    assert_eq!(
        issue.details.get("missing_sequence_count"),
        Some(&json!(2_048))
    );
    assert!(issue.details.get("missing_sequences").is_none());
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt
            .pointer("/assembly/groups/0/missing_sequences")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2_048)
    );
    Ok(())
}
