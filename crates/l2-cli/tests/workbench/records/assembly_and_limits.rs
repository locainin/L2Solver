use super::*;

#[test]
fn command_assembles_nodes_with_source_mapping() -> TestResult {
    // Multi-node assembly with out-of-order sequences & incomplete sibling
    let mut case = Case::new();
    let first = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&[(b"S1", 1, b"second")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let second = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&[(b"S1", 0, b"first"), (b"T2", 1, b"incomplete")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let result = run_records_ok(&case, &[first, second], &default_schema(), &[])?;
    let object = find_node(&result, "record_object")?;
    assert_eq!(node_bytes(&result, object)?, b"firstsecond");
    assert_eq!(object.details.get("input_count"), Some(&json!(2)));
    let (_, receipt) = record_receipt(&result)?;
    assert_eq!(receipt.pointer("/inputs/0/input_node"), Some(&json!(first)));
    assert_eq!(
        receipt.pointer("/inputs/1/input_node"),
        Some(&json!(second))
    );
    assert_eq!(
        receipt.pointer("/assembly/groups/0/parts/0/input_index"),
        Some(&json!(1))
    );
    assert_eq!(
        receipt.pointer("/assembly/groups/0/parts/1/input_index"),
        Some(&json!(0))
    );
    for input in [first, second] {
        assert!(
            result
                .edges()?
                .iter()
                .any(|e| e.from == input && e.to == object.id && e.relation == "assembled_from")
        );
    }
    assert!(
        result
            .nodes()
            .iter()
            .any(|n| n.kind == "record_group_issue")
    );
    Ok(())
}

#[test]
fn command_assembles_interleaved_complete_groups_across_parts() -> TestResult {
    let mut case = Case::new();
    let p1 = case.add_bytes_node(
        "part",
        &record_stream(&[(b"A1", 0, b"a0"), (b"B2", 1, b"b1")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let p2 = case.add_bytes_node(
        "part",
        &record_stream(&[(b"B2", 0, b"b0"), (b"A1", 1, b"a1")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let result = run_records_ok(&case, &[p1, p2], &default_schema(), &[])?;
    let objects: Vec<_> = result
        .nodes()
        .iter()
        .filter(|n| n.kind == "record_object")
        .collect();
    assert_eq!(objects.len(), 2);
    let g1 = objects
        .iter()
        .find(|n| n.details.get("identifier_preview") == Some(&json!([65, 49])))
        .ok_or("group A1")?;
    let g2 = objects
        .iter()
        .find(|n| n.details.get("identifier_preview") == Some(&json!([66, 50])))
        .ok_or("group B2")?;
    assert_eq!(node_bytes(&result, g1)?, b"a0a1");
    assert_eq!(node_bytes(&result, g2)?, b"b0b1");
    assert!(
        !result
            .nodes()
            .iter()
            .any(|n| n.kind == "record_group_issue")
    );
    Ok(())
}

#[test]
fn command_uses_sources_per_part() -> TestResult {
    let mut case = Case::new();
    let first = case.add_bytes_node(
        "part",
        &record_stream(&[(b"U3", 0, b"left")], false)?,
        Vec::new(),
        json!({}),
    )?;
    let second = case.add_bytes_node(
        "part",
        &record_stream(&[(b"U3", 1, b"right")], false)?,
        Vec::new(),
        json!({}),
    )?;
    let c1 = case.add_bytes_node("count_field", &[0xaa, 1, 0xbb], Vec::new(), json!({}))?;
    let c2 = case.add_bytes_node("count_field", &[0xcc, 1, 0, 0xdd], Vec::new(), json!({}))?;
    let s1 = format!("node={c1},offset=1,width=1,byte_order=big_endian");
    let s2 = format!("node={c2},offset=1,width=2,byte_order=little_endian");

    let result = run_records_ok(
        &case,
        &[first, second],
        &until_end_schema(),
        &["--count-source", &s1, "--count-source", &s2],
    )?;
    assert_eq!(
        node_bytes(&result, find_node(&result, "record_object")?)?,
        b"leftright"
    );
    let (receipt_node, receipt) = record_receipt(&result)?;
    assert_eq!(
        receipt.pointer("/inputs/0/count_source/value"),
        Some(&json!(1))
    );
    assert_eq!(
        receipt.pointer("/inputs/0/count_source/range_sha256"),
        Some(&json!(l2_workbench::sha256(&[1])))
    );
    assert_eq!(
        receipt.pointer("/inputs/1/count_source/range/end"),
        Some(&json!(3))
    );
    assert_eq!(
        receipt.pointer("/inputs/1/count_source/byte_order"),
        Some(&json!("little_endian"))
    );
    assert_eq!(
        receipt.pointer("/inputs/1/count_source/range_sha256"),
        Some(&json!(l2_workbench::sha256(&[1, 0])))
    );
    for source in [c1, c2] {
        assert!(result.edges()?.iter().any(|e| e.from == source
            && e.to == receipt_node
            && e.relation == "supplied_record_count"));
    }
    Ok(())
}

#[test]
fn command_rejects_budget_count_source_and_trailing_byte_errors() -> TestResult {
    let schema = default_schema();

    // Receipt exceeds aggregate budget
    let recs: Vec<_> = (0..40_u16).map(|s| (&b"R3"[..], s, &b"x"[..])).collect();
    let mut case = Case::new();
    let input = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&recs, true)?,
        Vec::new(),
        json!({}),
    )?;
    let out = run_records(&case, &[input], &schema, &["--max-report-bytes", "8192"])?;
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("record metadata needs"));

    // Preflights exhausted aggregate record budget before malformed part
    let mut case = Case::new();
    let first = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&[(b"R3", 0, b"valid")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let second = case.add_bytes_node("candidate_stream", &[1, b'R'], Vec::new(), json!({}))?;
    let out = run_records(&case, &[first, second], &schema, &["--max-records", "1"])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && stderr.contains("record count 2 exceeds 1")
            && !stderr.contains("truncated record")
    );

    // Partial external count sources & out-of-range external count source
    let mut case = Case::new();
    let bytes = record_stream(&[(b"V4", 0, b"payload")], true)?;
    let n1 = case.add_bytes_node("part", &bytes, Vec::new(), json!({}))?;
    let n2 = case.add_bytes_node("part", &bytes, Vec::new(), json!({}))?;
    let cnt = case.add_bytes_node("count", &[1], Vec::new(), json!({}))?;
    let src_ok = format!("node={cnt},offset=0,width=1,byte_order=big_endian");
    let out = run_records(&case, &[n1, n2], &schema, &["--count-source", &src_ok])?;
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr)
                .contains("count source count must be zero or match the 2 selected input nodes")
    );

    let src_oob = format!("node={cnt},offset=1,width=1,byte_order=big_endian");
    let out = run_records(&case, &[n1], &schema, &["--count-source", &src_oob])?;
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && String::from_utf8_lossy(&out.stderr)
                .contains("range 1..2 exceeds its 1 retained bytes")
    );

    // Unconsumed bytes in independent second part
    let mut case = Case::new();
    let p1 = case.add_bytes_node(
        "part",
        &record_stream(&[(b"W5", 0, b"valid")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let mut b2 = record_stream(&[(b"W5", 1, b"valid")], true)?;
    b2.push(0xff);
    let p2 = case.add_bytes_node("part", &b2, Vec::new(), json!({}))?;
    let out = run_records(&case, &[p1, p2], &schema, &[])?;
    assert!(
        !out.status.success()
            && out.stdout.is_empty()
            && String::from_utf8_lossy(&out.stderr).contains("unconsumed bytes")
    );
    Ok(())
}

#[test]
fn candidate_artifact_stays_incomplete() -> TestResult {
    let mut schema = default_schema();
    schema
        .as_object_mut()
        .ok_or("schema")?
        .remove("terminal_sequence");
    let mut payload = Vec::new();
    let mut encoder = png::Encoder::new(&mut payload, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&[1, 2, 3])?;

    let mut case = Case::new();
    let input = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&[(b"P1", 0, &payload)], true)?,
        Vec::new(),
        json!({}),
    )?;
    let records_case = run_records_ok(&case, &[input], &schema, &[])?;
    let candidate = find_node(&records_case, "record_candidate")?;
    assert_eq!(node_bytes(&records_case, candidate)?, payload);
    assert_eq!(
        candidate.details.get("completion_basis"),
        Some(&json!("observed_prefix_only"))
    );
    assert!(
        !records_case
            .nodes()
            .iter()
            .any(|n| n.kind == "record_object")
    );

    let expanded = run(
        &["expand", "-", "--node", &candidate.id.to_string()],
        &records_case.to_json()?,
    )?;
    assert!(
        expanded.status.success(),
        "{}",
        String::from_utf8_lossy(&expanded.stderr)
    );
    let expanded_case = Case::from_json(&expanded.stdout)?;
    let structure = find_node(&expanded_case, "png_structure")?;
    assert!(
        expanded_case
            .edges()?
            .iter()
            .any(|e| e.from == candidate.id && e.to == structure.id && e.relation == "parsed_as")
    );
    assert!(
        !expanded_case
            .nodes()
            .iter()
            .any(|n| n.kind == "record_object")
    );
    Ok(())
}

#[test]
fn command_limits_unknown_schema_fields() -> TestResult {
    let dir = tempfile::tempdir()?;
    let schema_path = dir.path().join("schema.json");
    fs::write(&schema_path, serde_json::to_vec(&default_schema())?)?;
    let mut case = Case::new();
    let input = case.add_bytes_node(
        "candidate_stream",
        &record_stream(&[(b"R3", 0, b"one"), (b"R3", 1, b"two")], true)?,
        Vec::new(),
        json!({}),
    )?;
    let case_path = save_case(dir.path(), "case.json", &case)?;

    let limited = run(
        &[
            "records",
            path_arg(&case_path)?,
            "--node",
            &input.to_string(),
            "--schema",
            path_arg(&schema_path)?,
            "--max-records",
            "1",
        ],
        &[],
    )?;
    assert!(
        !limited.status.success()
            && String::from_utf8_lossy(&limited.stderr).contains("record count 2 exceeds 1")
    );

    let invalid_path = dir.path().join("invalid-schema.json");
    let mut value = default_schema();
    value
        .as_object_mut()
        .ok_or("schema")?
        .insert("guessed_cipher".to_owned(), json!(true));
    fs::write(&invalid_path, serde_json::to_vec(&value)?)?;
    let rejected = run(
        &[
            "records",
            path_arg(&case_path)?,
            "--node",
            &input.to_string(),
            "--schema",
            path_arg(&invalid_path)?,
        ],
        &[],
    )?;
    assert!(
        !rejected.status.success()
            && String::from_utf8_lossy(&rejected.stderr).contains("unknown field")
    );
    Ok(())
}
