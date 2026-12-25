use super::support::{TestResult, classic, cooked, first_frame, ipv4, ipv6, pcapng, run, tcp};
use serde_json::{Value, json};

#[test]
fn cooked_tcp_range_keeps_fixed_header_offsets() -> TestResult {
    for (link_type, header_len) in [(113, 16), (276, 20)] {
        let first = cooked(link_type, 7, &ipv4(6, &tcp(10, b"ab"))?);
        let second = cooked(link_type, 7, &ipv4(6, &tcp(12, b"cd"))?);
        let capture = classic(
            link_type,
            &[
                (&first, u32::try_from(first.len())?),
                (&second, u32::try_from(second.len())?),
            ],
        )?;
        let output = run(
            &[
                "capture",
                "tcp-range",
                "-",
                "--packet",
                "1",
                "--length",
                "4",
                "--format",
                "json",
            ],
            &capture,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(result.pointer("/complete"), Some(&json!(true)));
        assert_eq!(result.pointer("/matching_packets"), Some(&json!(2)));
        assert_eq!(
            result.pointer("/range/spans/0/bytes"),
            Some(&json!(b"abcd"))
        );
        assert_eq!(
            result.pointer("/range/observations/0/payload_frame_offset"),
            Some(&json!(header_len + 40))
        );
        assert_eq!(
            result.pointer("/range/observations/1/payload_frame_offset"),
            Some(&json!(header_len + 40))
        );
        if link_type == 276 {
            assert_eq!(
                result.pointer("/flow/scope/cooked_ifindex"),
                Some(&json!(7))
            );
        } else {
            assert!(result.pointer("/flow/scope/cooked_ifindex").is_none());
        }
        let text = run(
            &[
                "capture",
                "tcp-range",
                "-",
                "--packet",
                "1",
                "--length",
                "4",
            ],
            &capture,
        )?;
        assert!(text.status.success());
        let text = String::from_utf8(text.stdout)?;
        assert!(text.contains("VLAN membership unavailable"), "{text}");
        assert!(
            text.contains("SLL1 may combine multiple interfaces"),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn cooked_ipv6_tcp_payload_offsets_follow_each_link_header() -> TestResult {
    for (link_type, header_len, protocol_offset) in [(113, 16, 14), (276, 20, 0)] {
        let mut frame = cooked(link_type, 7, &ipv6(6, &tcp(10, b"v6"))?);
        frame
            .get_mut(protocol_offset..protocol_offset + 2)
            .ok_or("missing cooked protocol")?
            .copy_from_slice(&0x86dd_u16.to_be_bytes());
        let capture = classic(link_type, &[(&frame, u32::try_from(frame.len())?)])?;
        let output = run(
            &[
                "capture",
                "tcp-range",
                "-",
                "--packet",
                "1",
                "--length",
                "2",
                "--format",
                "json",
            ],
            &capture,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(result.pointer("/range/spans/0/bytes"), Some(&json!(b"v6")));
        assert_eq!(
            result.pointer("/range/observations/0/payload_frame_offset"),
            Some(&json!(header_len + 40 + 20))
        );
        let dump = run(&["capture", "dump", "-", "--format", "ndjson"], &capture)?;
        assert!(dump.status.success());
        let record = first_frame(&dump.stdout)?;
        assert_eq!(
            record.pointer("/ip/transport/payload/offset"),
            Some(&json!(header_len + 60))
        );
    }
    Ok(())
}

#[test]
fn pcapng_cooked_scope_excludes_other_ifindices_and_interfaces() -> TestResult {
    let first = cooked(276, 7, &ipv4(6, &tcp(10, b"ab"))?);
    let other_index = cooked(276, 8, &ipv4(6, &tcp(12, b"XY"))?);
    let other_index_header = other_index.get(..20).ok_or("missing SLL2 header")?;
    let second = cooked(276, 7, &ipv4(6, &tcp(12, b"cd"))?);
    let other_interface = cooked(113, 0, &ipv4(6, &tcp(12, b"ZZ"))?);
    let other_capture_interface = cooked(276, 7, &ipv4(6, &tcp(12, b"XX"))?);
    let capture = pcapng(&[
        (0, 276, &first, first.len()),
        (0, 276, &other_index, other_index.len()),
        (0, 276, other_index_header, other_index.len()),
        (1, 113, &other_interface, other_interface.len()),
        (
            2,
            276,
            &other_capture_interface,
            other_capture_interface.len(),
        ),
        (0, 276, &second, second.len()),
    ])?;
    let output = run(
        &[
            "capture",
            "tcp-range",
            "-",
            "--packet",
            "1",
            "--length",
            "4",
            "--format",
            "json",
        ],
        &capture,
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result.pointer("/matching_packets"), Some(&json!(2)));
    assert_eq!(result.pointer("/unresolved_packets"), Some(&json!(0)));
    assert_eq!(
        result.pointer("/range/spans/0/bytes"),
        Some(&json!(b"abcd"))
    );
    assert_eq!(result.pointer("/flow/scope/interface"), Some(&json!(0)));
    assert_eq!(
        result.pointer("/flow/scope/cooked_ifindex"),
        Some(&json!(7))
    );
    Ok(())
}

#[test]
fn cooked_truncation_and_malformed_header_keep_range_incomplete() -> TestResult {
    let first = cooked(276, 7, &ipv4(6, &tcp(10, b"ab"))?);
    let truncated = cooked(276, 7, &ipv4(6, &tcp(12, b"cd"))?);
    let truncated_bytes = truncated.get(..40).ok_or("missing truncated IP header")?;
    let malformed = [0_u8; 8];
    let capture = pcapng(&[
        (0, 276, &first, first.len()),
        (0, 276, truncated_bytes, truncated.len()),
        (0, 276, &malformed, malformed.len()),
    ])?;
    let output = run(
        &[
            "capture",
            "tcp-range",
            "-",
            "--packet",
            "1",
            "--length",
            "2",
            "--format",
            "json",
        ],
        &capture,
    )?;
    assert_eq!(output.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result.pointer("/complete"), Some(&json!(false)));
    assert_eq!(result.pointer("/unresolved_packets"), Some(&json!(2)));
    assert_eq!(
        result.pointer("/unresolved_sources/0/reason"),
        Some(&json!("truncated_capture"))
    );
    assert_eq!(
        result.pointer("/unresolved_sources/1/reason"),
        Some(&json!("cooked_layout"))
    );
    let dump = run(&["capture", "dump", "-", "--format", "ndjson"], &capture)?;
    assert_eq!(dump.status.code(), Some(3));
    let records: Vec<Value> = String::from_utf8(dump.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        records.get(1).and_then(|v| v.pointer("/truncated")),
        Some(&json!(true))
    );
    assert_eq!(
        records.get(1).and_then(|v| v.pointer("/ip")),
        Some(&Value::Null)
    );
    Ok(())
}

#[test]
fn cooked_unknown_protocol_in_selected_scope_remains_unresolved() -> TestResult {
    let first = cooked(276, 7, &ipv4(6, &tcp(10, b"ab"))?);
    let mut vlan = cooked(276, 7, &ipv4(6, &tcp(12, b"cd"))?);
    vlan.get_mut(..2)
        .ok_or("missing SLL2 protocol")?
        .copy_from_slice(&0x8100_u16.to_be_bytes());
    let capture = classic(
        276,
        &[
            (&first, u32::try_from(first.len())?),
            (&vlan, u32::try_from(vlan.len())?),
        ],
    )?;
    let output = run(
        &[
            "capture",
            "tcp-range",
            "-",
            "--packet",
            "1",
            "--length",
            "2",
            "--format",
            "json",
        ],
        &capture,
    )?;
    assert_eq!(output.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result.pointer("/complete"), Some(&json!(false)));
    assert_eq!(result.pointer("/unresolved_packets"), Some(&json!(1)));
    assert_eq!(
        result.pointer("/unresolved_sources/0/reason"),
        Some(&json!("unsupported_protocol"))
    );
    Ok(())
}

#[test]
fn cooked_qinq_packet_in_selected_scope_keeps_tcp_range_incomplete() -> TestResult {
    for link_type in [113, 276] {
        for protocol in [0x9100_u16, 0x9200, 0x9300] {
            let first = cooked(link_type, 7, &ipv4(6, &tcp(10, b"ab"))?);
            // The inner tuple and sequence could conflict with the selected range
            let mut vlan_payload = vec![0, 7, 0x08, 0x00];
            vlan_payload.extend_from_slice(&ipv4(6, &tcp(10, b"XY"))?);
            let mut vlan = cooked(link_type, 7, &vlan_payload);
            let protocol_offset = if link_type == 113 { 14 } else { 0 };
            vlan.get_mut(protocol_offset..protocol_offset + 2)
                .ok_or("missing cooked protocol")?
                .copy_from_slice(&protocol.to_be_bytes());
            let capture = classic(
                link_type,
                &[
                    (&first, u32::try_from(first.len())?),
                    (&vlan, u32::try_from(vlan.len())?),
                ],
            )?;
            let output = run(
                &[
                    "capture",
                    "tcp-range",
                    "-",
                    "--packet",
                    "1",
                    "--length",
                    "2",
                    "--format",
                    "json",
                ],
                &capture,
            )?;
            assert_eq!(
                output.status.code(),
                Some(3),
                "link {link_type}, protocol {protocol:#06x}"
            );
            let result: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(result.pointer("/complete"), Some(&json!(false)));
            assert_eq!(result.pointer("/matching_packets"), Some(&json!(1)));
            assert_eq!(result.pointer("/unresolved_packets"), Some(&json!(1)));
            assert_eq!(
                result.pointer("/unresolved_sources/0/reason"),
                Some(&json!("unsupported_protocol"))
            );
            assert_eq!(result.pointer("/range/spans/0/bytes"), Some(&json!(b"ab")));
        }
    }
    Ok(())
}
