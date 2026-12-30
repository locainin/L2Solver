use super::*;

#[test]
fn carrier_plan_source_mapping_replays() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = save_case_with_packets(directory.path(), &[b"abcd"])?;
    let node_id = *fixture
        .node_ids
        .first()
        .ok_or("packet fixture has no selected node")?;
    let source_path = fixture
        .source_paths
        .first()
        .ok_or("packet fixture has no source file")?;
    let generated = run(
        &[
            "carrier-plan",
            path_arg(&fixture.case_path)?,
            "--node",
            &node_id.to_string(),
            "--view",
            "payload",
            "--source",
            path_arg(source_path)?,
        ],
        b"",
    )?;
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let plan: Value = serde_json::from_slice(&generated.stdout)?;
    let expected_source_path = source_path.canonicalize()?;
    assert_eq!(
        plan.pointer("/sources/0/path"),
        Some(&json!(
            expected_source_path
                .to_str()
                .ok_or("source path is not Unicode")?
        ))
    );
    assert_eq!(plan.pointer("/samples/0/id"), Some(&json!(node_id)));
    assert_eq!(plan.pointer("/samples/0/length"), Some(&json!(4)));
    assert_eq!(
        plan.pointer("/samples/0/mappings/0/range/offset"),
        Some(&json!(54))
    );
    assert_eq!(
        plan.pointer("/samples/0/mappings/0/range/length"),
        Some(&json!(4))
    );
    assert_eq!(plan.pointer("/rules/0/kind"), Some(&json!("bytes")));

    let plan_path = directory.path().join("carrier-plan.json");
    fs::write(&plan_path, generated.stdout)?;
    let replay = run(&["carrier", path_arg(&plan_path)?], b"")?;
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let report: Value = serde_json::from_slice(&replay.stdout)?;
    assert_eq!(
        report.pointer("/extraction/observations/0/value/bytes"),
        Some(&json!([97, 98, 99, 100]))
    );
    assert_eq!(
        report.pointer("/extraction/observations/0/ranges/0/offset"),
        Some(&json!(54))
    );
    Ok(())
}

#[test]
fn carrier_plan_counts_distinct_episodes_across_pages() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = save_case_with_packets(directory.path(), &[b"abcd", b"efgh"])?;
    let [first, second] = fixture.node_ids.as_slice() else {
        return Err("expected two selected packets".into());
    };
    let mut case = Case::from_json(&fs::read(&fixture.case_path)?)?;
    let mut link = case
        .edges()?
        .first()
        .map(Edge::from)
        .ok_or("missing session")?;
    let first_episode = link.to;
    for _ in 0..1_024 {
        case.add_edge(link.clone())?;
    }
    // The same episode is an additional distinct assignment for the second packet
    link.from = *second;
    case.add_edge(link)?;
    let source = fixture.source_paths.first().ok_or("missing capture")?;
    let output = run(
        &[
            "carrier-plan",
            "-",
            "--node",
            &first.to_string(),
            "--node",
            &second.to_string(),
            "--view",
            "payload",
            "--source",
            path_arg(source)?,
        ],
        &case.to_json()?,
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plan: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        plan.pointer("/samples/0/event_id"),
        Some(&json!(format!("tcp_episode:{first_episode}")))
    );
    assert_eq!(plan.pointer("/samples/0/ambiguity"), Some(&json!("none")));
    assert_eq!(
        plan.pointer("/samples/1/event_id"),
        Some(&json!(format!("ambiguous_episode_membership:{second}")))
    );
    assert_eq!(
        plan.pointer("/samples/1/ambiguity"),
        Some(&json!("multiple_candidates"))
    );
    Ok(())
}

#[test]
fn carrier_plan_without_publishing() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = save_case_with_packets(directory.path(), &[b"abcd"])?;
    let node_id = *fixture
        .node_ids
        .first()
        .ok_or("packet fixture has no selected node")?;
    let wrong_path = directory.path().join("wrong.bin");
    fs::write(&wrong_path, b"other input")?;

    let generated = run(
        &[
            "carrier-plan",
            path_arg(&fixture.case_path)?,
            "--node",
            &node_id.to_string(),
            "--view",
            "payload",
            "--source",
            path_arg(&wrong_path)?,
        ],
        b"",
    )?;

    assert!(!generated.status.success());
    assert_eq!(generated.stdout.len(), 0);
    Ok(())
}

#[test]
fn carrier_plan_disagree_retained_bytes() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = save_case_with_packets(directory.path(), &[b"abcd", b"later"])?;
    let node_id = *fixture
        .node_ids
        .first()
        .ok_or("packet fixture has no selected node")?;
    let source_path = fixture
        .source_paths
        .first()
        .ok_or("packet fixture has no source file")?;
    let mut case: Value = serde_json::from_slice(&fs::read(&fixture.case_path)?)?;
    let selected = case
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .and_then(|nodes| {
            nodes
                .iter_mut()
                .find(|node| node.get("id") == Some(&json!(node_id)))
        })
        .ok_or("selected packet node is missing")?;
    let offset = selected
        .get_mut("ranges")
        .and_then(Value::as_array_mut)
        .and_then(|ranges| ranges.first_mut())
        .and_then(|range| range.get_mut("offset"))
        .ok_or("selected packet range offset is missing")?;
    *offset = json!(1);
    let contradictory_case = directory.path().join("contradictory-case.json");
    fs::write(&contradictory_case, serde_json::to_vec(&case)?)?;

    let generated = run(
        &[
            "carrier-plan",
            path_arg(&contradictory_case)?,
            "--node",
            &node_id.to_string(),
            "--view",
            "bytes",
            "--source",
            path_arg(source_path)?,
        ],
        b"",
    )?;

    assert!(!generated.status.success());
    assert_eq!(generated.stdout.len(), 0);
    assert!(
        String::from_utf8_lossy(&generated.stderr).contains("do not match retained node bytes")
    );
    Ok(())
}

#[test]
fn carrier_discovery_controls_partial_budgets() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = save_case_with_packets(directory.path(), &[b"abcd", b"wxyz"])?;
    let plan_path = directory.path().join("discovery-plan.json");
    write_discovery_plan(&plan_path)?;
    let mut args = vec![
        "carrier-discover".to_owned(),
        path_arg(&fixture.case_path)?.to_owned(),
        "--view".to_owned(),
        "payload".to_owned(),
        "--plan".to_owned(),
        path_arg(&plan_path)?.to_owned(),
    ];
    for node_id in &fixture.node_ids {
        args.push("--node".to_owned());
        args.push(node_id.to_string());
    }
    let borrowed: Vec<_> = args.iter().map(String::as_str).collect();

    let output = run(&borrowed, b"")?;

    assert_eq!(output.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.pointer("/input_bytes"), Some(&json!(8)));
    assert_eq!(report.pointer("/input_budget_bytes"), Some(&json!(1024)));
    assert_eq!(report.pointer("/work_budget_bytes"), Some(&json!(4096)));
    assert_eq!(report.pointer("/candidate_budget"), Some(&json!(1)));
    assert_eq!(report.pointer("/parameter_space_size"), Some(&json!(4)));
    assert_eq!(report.pointer("/attempted_parameters"), Some(&json!(1)));
    assert_eq!(report.pointer("/enumeration_complete"), Some(&json!(false)));
    assert_eq!(report.pointer("/limits/0"), Some(&json!("candidate_count")));
    assert_eq!(report.pointer("/candidates/0/width"), Some(&json!(7)));
    assert_eq!(
        report.pointer("/candidates/0/source_byte_offset"),
        Some(&json!(0))
    );
    assert_eq!(
        report.pointer("/candidates/0/control/unit_count"),
        Some(&json!(1))
    );
    assert_eq!(
        report.pointer("/sample_receipts/0/mappings/0/range/offset"),
        Some(&json!(54))
    );
    Ok(())
}
