use super::*;

#[test]
fn incomplete_tail_is_materialized() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"first\nunfinished")?;
    let run_id = tcp_run_id(&input_case)?;

    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--rule-json",
            r#"{"kind":"delimiter","byte":10}"#,
        ],
        &input_case.to_json()?,
    )?;

    assert_eq!(output.status.code(), Some(3));
    let materialized_case = Case::from_json(&output.stdout)?;
    assert_eq!(
        node_bytes_by_kind(&materialized_case, "custom_protocol_frame")?,
        b"first\n"
    );
    assert_eq!(
        node_bytes_by_kind(&materialized_case, "custom_protocol_framing_tail")?,
        b"unfinished"
    );
    let tail = materialized_case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_tail")
        .ok_or("framing tail is missing")?;
    assert!(materialized_case.edges()?.iter().any(|edge| {
        edge.to == tail.id
            && edge.relation == "materialized"
            && materialized_case.node(edge.from).is_some_and(|receipt| {
                receipt.details.get("selection_basis") == Some(&json!({"kind":"caller_supplied"}))
            })
    }));
    let input_mappings = l2_workbench::carrier::discovery::mapped_node(&input_case, run_id)?
        .mappings
        .into_iter()
        .map(|mapping| ByteMapping {
            offset: mapping.offset,
            range: mapping.range,
        })
        .collect::<Vec<_>>();
    let tail_node = materialized_case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_tail")
        .ok_or("framing tail is missing")?;
    let tail_mappings =
        l2_workbench::carrier::discovery::mapped_node(&materialized_case, tail_node.id)?
            .mappings
            .into_iter()
            .map(|mapping| ByteMapping {
                offset: mapping.offset,
                range: mapping.range,
            })
            .collect::<Vec<_>>();
    assert_eq!(
        mapping_shapes(&tail_mappings),
        mapping_shapes(&clip_byte_mappings(
            &input_mappings,
            6..b"first\nunfinished".len()
        )?)
    );
    let receipt = materialized_case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_receipt")
        .ok_or("framing receipt is missing")?;
    assert_eq!(
        receipt.details.get("status"),
        Some(&json!("incomplete_tail"))
    );
    assert!(materialized_case.validate().is_ok());
    Ok(())
}

#[test]
fn invalid_rule_yields_tail() -> Result<(), Box<dyn Error>> {
    let input_case = tcp_run_case(b"invalid rule input")?;
    let run_id = tcp_run_id(&input_case)?;

    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--rule-json",
            r#"{"kind":"fixed_size","bytes":0}"#,
        ],
        &input_case.to_json()?,
    )?;

    assert_eq!(output.status.code(), Some(3));
    let materialized_case = Case::from_json(&output.stdout)?;
    assert_eq!(
        node_bytes_by_kind(&materialized_case, "custom_protocol_framing_tail")?,
        b"invalid rule input"
    );
    assert!(
        !materialized_case
            .nodes()
            .iter()
            .any(|node| node.kind == "custom_protocol_frame")
    );
    let receipt = materialized_case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_framing_receipt")
        .ok_or("framing receipt is missing")?;
    assert_eq!(
        receipt.details.get("status"),
        Some(&json!("invalid_candidate"))
    );
    assert!(materialized_case.validate().is_ok());
    Ok(())
}

#[test]
fn materializes_beyond_report_preview_count() -> Result<(), Box<dyn Error>> {
    let bytes = b"x\n".repeat(300);
    let input_case = tcp_run_case(&bytes)?;
    let run_id = tcp_run_id(&input_case)?;

    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--delimiter-byte",
            "10",
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let materialized_case = Case::from_json(&output.stdout)?;
    assert_eq!(
        materialized_case
            .nodes()
            .iter()
            .filter(|node| node.kind == "custom_protocol_frame")
            .count(),
        300
    );
    Ok(())
}

#[test]
fn framing_preserves_every_overlapping_retransmission_source() -> Result<(), Box<dyn Error>> {
    let source_bytes = b"abcdefghcdefefghcd";
    let input_case =
        overlapping_run_case(&[(2, 8, 4, 2), (0, 0, 8, 1), (4, 12, 4, 3), (2, 16, 2, 4)])?;
    let run_id = tcp_run_id(&input_case)?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--fixed-size",
            "2",
        ],
        &input_case.to_json()?,
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let case = Case::from_json(&output.stdout)?;
    let frames = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 4);
    for (frame, expected_packets) in
        frames
            .into_iter()
            .zip([&[1][..], &[1, 2, 4][..], &[1, 2, 3][..], &[1, 3][..]])
    {
        let receipt_id = case
            .edges()?
            .iter()
            .find(|edge| edge.from == frame.id && edge.relation == "mapped_by")
            .map(|edge| edge.to);
        let mappings: Vec<ByteMapping> = if let Some(receipt_id) = receipt_id {
            let receipt = case.node(receipt_id).ok_or("mapping receipt is missing")?;
            serde_json::from_slice(blob_bytes(&case, receipt)?)?
        } else {
            let range = frame
                .ranges
                .first()
                .ok_or("single frame range is missing")?;
            assert_eq!(frame.ranges.len(), 1);
            vec![ByteMapping {
                offset: 0,
                range: range.clone(),
            }]
        };
        let mut packets = mappings
            .iter()
            .filter_map(|mapping| mapping.range.packet)
            .collect::<Vec<_>>();
        packets.sort_unstable();
        assert_eq!(packets, expected_packets);
        let bytes = blob_bytes(&case, frame)?;
        // Every reported witness must match the retained frame bytes
        for mapping in mappings {
            let source_start = usize::try_from(mapping.range.offset)?;
            let length = usize::try_from(mapping.range.length)?;
            assert_eq!(
                bytes
                    .get(mapping.offset..mapping.offset + length)
                    .ok_or("frame range is invalid")?,
                source_bytes
                    .get(source_start..source_start + length)
                    .ok_or("source range is invalid")?
            );
        }
    }
    assert_eq!(case.node(run_id).ok_or("input is missing")?.ranges.len(), 4);
    case.validate()?;
    Ok(())
}

#[test]
fn framing_rejects_overlapping_mappings_with_a_gap() -> Result<(), Box<dyn Error>> {
    let input_case = overlapping_run_case(&[(0, 0, 3, 1), (1, 1, 2, 2), (4, 4, 4, 3)])?;
    let run_id = tcp_run_id(&input_case)?;
    let output = run(
        &[
            "materialize-frames",
            "-",
            "--node",
            &run_id.to_string(),
            "--fixed-size",
            "4",
        ],
        &input_case.to_json()?,
    )?;

    assert!(!output.status.success());
    assert_eq!(output.stdout.len(), 0);
    Ok(())
}
