use super::*;

#[test]
fn help_shows_framing_rule_syntax() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["workbench", "materialize-frames", "--help"])
        .output()?;

    assert!(output.status.success());
    let help = String::from_utf8(output.stdout)?;
    for flag in [
        "--delimiter-byte",
        "--fixed-size",
        "--length-prefix",
        "--rule-json",
        "--discovery-report",
    ] {
        assert!(help.contains(flag), "missing {flag} from help:\n{help}");
    }
    Ok(())
}

#[test]
fn discovered_rule_selection_records_report_provenance() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"aabb")?;
    let run_id = tcp_run_id(&input_case)?;
    let report_bytes = serde_json::to_vec(&json!({
        "version":1,
        "case_scope":"current_case",
        "source_id":"fixture-source",
        "cohort":{"scope":"fixture"},
        "bootstrap":{"hypotheses":[{"kind":"fixed_size","bytes":2}]}
    }))?;
    let mut input_case = input_case;
    let report_id = input_case.add_bytes_node(
        "recovery_framing_discovery_report",
        &report_bytes,
        Vec::new(),
        json!({"report_schema_version":1}),
    )?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--fixed-size",
            "2",
            "--discovery-report",
            &report_id.to_string(),
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let materialized_case = Case::from_json(&output.stdout)?;
    let basis = json!({"kind":"caller_and_discovered","report_node":report_id});
    let receipt = materialized_case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_receipt")
        .ok_or("framing receipt is missing")?;
    assert_eq!(receipt.details.get("selection_basis"), Some(&basis));
    assert!(materialized_case.edges()?.iter().any(|edge| {
        edge.from == report_id
            && edge.to == receipt.id
            && edge.relation == "framing_rule_selected_from"
    }));
    assert!(materialized_case.validate().is_ok());
    Ok(())
}

#[test]
fn discovery_report_must_contain_rule_selected_by_cli() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"aabb")?;
    let run_id = tcp_run_id(&input_case)?;
    let report_bytes = serde_json::to_vec(&json!({
        "version":1,
        "case_scope":"current_case",
        "source_id":"fixture-source",
        "cohort":{"scope":"fixture"},
        "bootstrap":{"hypotheses":[{"kind":"fixed_size","bytes":1}]}
    }))?;
    let mut input_case = input_case;
    let report_id = input_case.add_bytes_node(
        "recovery_framing_discovery_report",
        &report_bytes,
        Vec::new(),
        json!({"report_schema_version":1}),
    )?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--fixed-size",
            "2",
            "--discovery-report",
            &report_id.to_string(),
        ],
        &input_case.to_json()?,
    )?;

    assert!(!output.status.success());
    assert_eq!(output.stdout.len(), 0);
    Ok(())
}

#[test]
fn fixed_size_frames_expand_zip() -> Result<(), Box<dyn Error>> {
    let archive = empty_zip();
    let mut stream = archive.clone();
    stream.extend_from_slice(&archive);
    let input_case = tcp_run_case(&stream)?;
    let run_id = tcp_run_id(&input_case)?;
    let frame_size = archive.len().to_string();

    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--fixed-size",
            &frame_size,
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let materialized_case = Case::from_json(&output.stdout)?;
    let protocol_frames = materialized_case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .collect::<Vec<_>>();
    assert_eq!(protocol_frames.len(), 2);
    let archive_frame = protocol_frames
        .iter()
        .find(|node| node.details.get("frame_index") == Some(&json!(0)))
        .ok_or("first protocol frame is missing")?;
    let frame_bytes = blob_bytes(&materialized_case, archive_frame)?;
    assert_eq!(frame_bytes, archive.as_slice());

    let mapped =
        l2_workbench::carrier::discovery::mapped_node(&materialized_case, archive_frame.id)?;
    assert_eq!(mapped.bytes, frame_bytes);
    let [first_mapping, second_mapping] = mapped.mappings.as_slice() else {
        return Err("expected two source mappings".into());
    };
    assert_eq!(first_mapping.offset, 0);
    assert_eq!(first_mapping.range.offset, 100);
    assert_eq!(first_mapping.range.length, 14);
    assert_eq!(second_mapping.offset, 14);
    assert_eq!(second_mapping.range.offset, 1_000);
    assert_eq!(second_mapping.range.length, 8);

    assert!(materialized_case.edges()?.iter().any(|edge| {
        edge.from == run_id
            && edge.to == archive_frame.id
            && edge.relation == "candidate_framed_as"
            && edge.status == EvidenceStatus::Hypothesis
    }));
    assert!(materialized_case.validate().is_ok());

    let expanded_output = run(
        &["expand", "-", "--node", &archive_frame.id.to_string()],
        &materialized_case.to_json()?,
    )?;
    assert!(
        expanded_output.status.success(),
        "{}",
        String::from_utf8_lossy(&expanded_output.stderr)
    );
    let expanded_case = Case::from_json(&expanded_output.stdout)?;
    assert!(
        expanded_case
            .nodes()
            .iter()
            .any(|node| node.kind == "archive_structure")
    );
    Ok(())
}

#[test]
fn delimiter_materializes_complete_frames() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"one\ntwo\n")?;
    let run_id = tcp_run_id(&input_case)?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--delimiter-byte",
            "0x0a",
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let materialized_case = Case::from_json(&output.stdout)?;
    let frames = materialized_case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 2);
    let [first_frame, second_frame] = frames.as_slice() else {
        return Err("expected two materialized protocol frames".into());
    };
    assert_eq!(blob_bytes(&materialized_case, first_frame)?, b"one\n");
    assert_eq!(blob_bytes(&materialized_case, second_frame)?, b"two\n");
    Ok(())
}

#[test]
fn length_prefix_materializes_complete_frames() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"\x04one\x04two")?;
    let run_id = tcp_run_id(&input_case)?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--length-prefix",
            "0:1:big_endian:whole_message",
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let materialized_case = Case::from_json(&output.stdout)?;
    let frames = materialized_case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .collect::<Vec<_>>();
    let [first_frame, second_frame] = frames.as_slice() else {
        return Err("expected two length-prefixed frames".into());
    };
    assert_eq!(blob_bytes(&materialized_case, first_frame)?, b"\x04one");
    assert_eq!(blob_bytes(&materialized_case, second_frame)?, b"\x04two");
    Ok(())
}
