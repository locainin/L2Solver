use l2_workbench::evidence::{ByteMapping, Case, SourceRange};

pub fn exercise(input: &[u8]) {
    if let Ok(case) = Case::from_json(input) {
        assert!(case.validate().is_ok());
        let encoded = case.to_json();
        assert!(encoded.is_ok());
        if let Ok(encoded) = encoded {
            assert!(Case::from_json(&encoded).is_ok());
        }
    }

    let mut case = Case::new();
    let blob_id = case
        .add_blob(input)
        .unwrap_or_else(|_| panic!("bounded input did not fit an empty evidence case"));
    let Ok(length) = u64::try_from(input.len()) else {
        return;
    };
    let source_id = case.add_source(
        "fuzz-input.bin",
        "fuzz_input",
        length,
        &l2_workbench::sha256(input),
        Some(&blob_id),
    );
    let source_id = source_id
        .unwrap_or_else(|_| panic!("known source metadata was rejected for its retained blob"));
    exercise_mapped_evidence(&mut case, &source_id, input);
    assert!(case.validate().is_ok());

    let encoded = case.to_json();
    assert!(encoded.is_ok());
    if let Ok(encoded) = encoded {
        let restored = Case::from_json(&encoded);
        assert!(
            restored
                .as_ref()
                .is_ok_and(|loaded| loaded.validate().is_ok())
        );
    }
}

fn exercise_mapped_evidence(case: &mut Case, source_id: &str, input: &[u8]) {
    let Some((output, mappings)) = reordered_mapping(source_id, input) else {
        return;
    };
    let node_id = case
        .add_mapped_bytes_node(
            "fuzz-reordered-bytes",
            &output,
            &mappings,
            serde_json::json!({"mapping":"two reordered input ranges"}),
        )
        .unwrap_or_else(|_| panic!("valid bounded mapping was rejected"));
    check_mapped_receipt(case, node_id, source_id, &output, &mappings, input.len());

    // Keep an independent snapshot to check that rejected mappings leave no changes
    let before_failure = match case.try_clone() {
        Ok(snapshot) => snapshot,
        Err(error) => panic!("bounded evidence snapshot was rejected: {error}"),
    };
    let Some(invalid_range) = mappings.first().map(|mapping| mapping.range.clone()) else {
        return;
    };
    let invalid_mapping = [ByteMapping {
        offset: output.len().saturating_add(1),
        range: invalid_range,
    }];
    assert!(
        case.add_mapped_bytes_node(
            "invalid-fuzz-mapping",
            &output,
            &invalid_mapping,
            serde_json::json!({})
        )
        .is_err()
    );
    assert_eq!(case, &before_failure);
}

fn reordered_mapping(source_id: &str, input: &[u8]) -> Option<(Vec<u8>, [ByteMapping; 2])> {
    if input.len() < 2 {
        return None;
    }
    let split = input.len() / 2;
    let later = input.get(split..)?;
    let earlier = input.get(..split)?;
    let split_offset = u64::try_from(split).ok()?;
    let later_length = u64::try_from(later.len()).ok()?;
    let earlier_length = u64::try_from(earlier.len()).ok()?;

    // Reordering two input slices forces a receipt with distinct output offsets
    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(later);
    output.extend_from_slice(earlier);
    let mappings = [
        ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source_id.to_owned(),
                packet: None,
                offset: split_offset,
                length: later_length,
            },
        },
        ByteMapping {
            offset: later.len(),
            range: SourceRange {
                source: source_id.to_owned(),
                packet: None,
                offset: 0,
                length: earlier_length,
            },
        },
    ];
    Some((output, mappings))
}

fn check_mapped_receipt(
    case: &Case,
    node_id: u64,
    source_id: &str,
    output: &[u8],
    mappings: &[ByteMapping; 2],
    input_length: usize,
) {
    let output_node = case
        .nodes()
        .iter()
        .find(|node| node.id == node_id)
        .unwrap_or_else(|| panic!("mapped output node was not retained"));
    let output_blob_id = output_node
        .blob
        .as_deref()
        .unwrap_or_else(|| panic!("mapped output node has no blob"));
    let output_blob = case
        .blobs()
        .iter()
        .find(|blob| blob.id == output_blob_id)
        .unwrap_or_else(|| panic!("mapped output blob was not retained"));
    assert_eq!(output_blob.bytes, output);

    let receipt_id = case
        .edges()
        .expect("mapped evidence edges must be readable")
        .iter()
        .find(|edge| edge.from == node_id && edge.relation == "mapped_by")
        .unwrap_or_else(|| panic!("reordered mapping has no receipt edge"))
        .to;
    let receipt_node = case
        .nodes()
        .iter()
        .find(|node| node.id == receipt_id)
        .unwrap_or_else(|| panic!("mapping receipt node was not retained"));
    assert_eq!(receipt_node.kind, "byte_mapping_receipt");
    assert_eq!(
        receipt_node
            .details
            .get("output_node")
            .and_then(serde_json::Value::as_u64),
        Some(node_id)
    );
    let receipt_blob_id = receipt_node
        .blob
        .as_deref()
        .unwrap_or_else(|| panic!("mapping receipt has no blob"));
    let receipt_blob = case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_blob_id)
        .unwrap_or_else(|| panic!("mapping receipt blob was not retained"));
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_blob.bytes)
        .unwrap_or_else(|_| panic!("mapping receipt is not valid JSON"));
    let entries = receipt
        .as_array()
        .unwrap_or_else(|| panic!("mapping receipt is not an array"));
    assert_eq!(entries.len(), mappings.len());
    let input_length =
        u64::try_from(input_length).unwrap_or_else(|_| panic!("generated input length is invalid"));
    let output_length = u64::try_from(output.len())
        .unwrap_or_else(|_| panic!("generated output length is invalid"));
    for (entry, expected) in entries.iter().zip(mappings) {
        assert!(receipt_entry_matches(
            entry,
            expected,
            source_id,
            output_length,
            input_length
        ));
    }
}

fn receipt_entry_matches(
    entry: &serde_json::Value,
    expected: &ByteMapping,
    source_id: &str,
    output_length: u64,
    input_length: u64,
) -> bool {
    let Some(output_offset) = entry.get("offset").and_then(serde_json::Value::as_u64) else {
        return false;
    };
    let Ok(expected_offset) = u64::try_from(expected.offset) else {
        return false;
    };
    let Some(range) = entry.get("range") else {
        return false;
    };
    let Some(receipt_source) = range.get("source").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let Some(source_offset) = range.get("offset").and_then(serde_json::Value::as_u64) else {
        return false;
    };
    let Some(length) = range.get("length").and_then(serde_json::Value::as_u64) else {
        return false;
    };

    output_offset == expected_offset
        && receipt_source == source_id
        && range.get("packet").is_some_and(serde_json::Value::is_null)
        && source_offset == expected.range.offset
        && length == expected.range.length
        && output_offset
            .checked_add(length)
            .is_some_and(|end| end <= output_length)
        && source_offset
            .checked_add(length)
            .is_some_and(|end| end <= input_length)
}
