use super::support::{
    TestResult, classic, cooked, dns_query, first_frame, ipv4, pcapng, run, tcp, udp,
};
use serde_json::{Value, json};

#[test]
fn classic_cooked_dns_reports_header_metadata_and_exact_payload_location() -> TestResult {
    let dns = dns_query();
    for (link_type, version, header_len, ifindex) in
        [(113, "v1", 16, None), (276, "v2", 20, Some(7))]
    {
        let bytes = cooked(link_type, 7, &ipv4(17, &udp(&dns)?)?);
        let capture = classic(link_type, &[(&bytes, u32::try_from(bytes.len())?)])?;
        let output = run(&["capture", "dump", "-", "--format", "ndjson"], &capture)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let record = first_frame(&output.stdout)?;
        assert_eq!(record.pointer("/status"), Some(&json!("parsed")));
        assert_eq!(record.pointer("/cooked/version"), Some(&json!(version)));
        assert_eq!(record.pointer("/cooked/packet_type"), Some(&json!("host")));
        assert_eq!(record.pointer("/cooked/hardware_type"), Some(&json!(1)));
        assert_eq!(record.pointer("/cooked/protocol"), Some(&json!(0x0800)));
        assert_eq!(record.pointer("/cooked/address_length"), Some(&json!(6)));
        assert_eq!(
            record.pointer("/cooked/address"),
            Some(&json!([2, 3, 4, 5, 6, 7]))
        );
        assert_eq!(
            record.pointer("/cooked/interface_index"),
            Some(&json!(ifindex))
        );
        assert_eq!(
            record.pointer("/ip/transport/dns/status"),
            Some(&json!("decoded"))
        );
        assert_eq!(
            record.pointer("/ip/transport/dns/message/id"),
            Some(&json!(0x1234))
        );
        assert_eq!(
            record.pointer("/ip/transport/payload/offset"),
            Some(&json!(header_len + 20 + 8))
        );
        assert_eq!(
            record.pointer("/ip/transport/payload/length"),
            Some(&json!(dns.len()))
        );
        assert_eq!(record.pointer("/raw_bytes"), Some(&json!(&bytes)));
        assert_eq!(bytes.get(header_len + 20 + 8..), Some(dns.as_slice()));

        assert_cooked_inspection(&capture, ifindex)?;
    }
    Ok(())
}

fn assert_cooked_inspection(capture: &[u8], ifindex: Option<u32>) -> TestResult {
    let text = run(&["capture", "inspect", "-"], capture)?;
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout)?;
    assert!(text.contains("Linux cooked"), "{text}");
    assert!(text.contains("hardware_type=1"), "{text}");
    assert!(text.contains("protocol=0x0800"), "{text}");
    assert!(text.contains("address=02:03:04:05:06:07"), "{text}");
    assert!(text.contains("IP 192.0.2.1 -> 198.51.100.2"), "{text}");
    assert!(!text.contains("tags="), "{text}");
    assert_eq!(text.contains("ifindex=7"), ifindex.is_some(), "{text}");
    Ok(())
}

#[test]
fn malformed_cooked_and_unsupported_link_types_remain_distinct() -> TestResult {
    let malformed = [0_u8; 8];
    let unknown = [0_u8; 32];
    let mut bad_reserved = cooked(276, 7, &[]);
    *bad_reserved.get_mut(3).ok_or("missing reserved byte")? = 1;
    let capture = pcapng(&[
        (0, 113, &malformed, malformed.len()),
        (1, 999, &unknown, unknown.len()),
        (2, 276, &bad_reserved, bad_reserved.len()),
    ])?;
    let output = run(&["capture", "dump", "-", "--format", "ndjson"], &capture)?;
    assert_eq!(output.status.code(), Some(3));
    let records: Vec<Value> = String::from_utf8(output.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        records.first().and_then(|v| v.pointer("/status")),
        Some(&json!("malformed"))
    );
    assert_eq!(
        records.get(1).and_then(|v| v.pointer("/status")),
        Some(&json!("unsupported"))
    );
    assert_eq!(
        records.get(1).and_then(|v| v.pointer("/link_type_raw")),
        Some(&json!(999))
    );
    assert!(
        records
            .get(1)
            .and_then(|v| v.pointer("/diagnostic"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("unsupported link type"))
    );
    assert_eq!(
        records.get(2).and_then(|v| v.pointer("/status")),
        Some(&json!("malformed"))
    );
    Ok(())
}

#[test]
fn cooked_address_length_and_packet_type_preserve_header_claims() -> TestResult {
    let mut frame = cooked(113, 0, &ipv4(6, &tcp(10, b"a"))?);
    frame
        .get_mut(..2)
        .ok_or("missing packet type")?
        .copy_from_slice(&4_u16.to_be_bytes());
    frame
        .get_mut(4..6)
        .ok_or("missing address length")?
        .copy_from_slice(&12_u16.to_be_bytes());
    let capture = classic(113, &[(&frame, u32::try_from(frame.len())?)])?;
    let output = run(&["capture", "dump", "-", "--format", "ndjson"], &capture)?;
    assert!(output.status.success());
    let result = first_frame(&output.stdout)?;
    assert_eq!(
        result.pointer("/cooked/packet_type"),
        Some(&json!("outgoing"))
    );
    assert_eq!(result.pointer("/cooked/address_length"), Some(&json!(12)));
    assert_eq!(
        result.pointer("/cooked/address"),
        Some(&json!([2, 3, 4, 5, 6, 7, 0, 0]))
    );
    Ok(())
}

#[test]
fn observation_distinguishes_unsupported_cooked_protocol_from_link_type() -> TestResult {
    let mut frame = cooked(276, 7, &[]);
    frame
        .get_mut(..2)
        .ok_or("missing SLL2 protocol")?
        .copy_from_slice(&0x8100_u16.to_be_bytes());
    let capture = classic(276, &[(&frame, u32::try_from(frame.len())?)])?;
    let output = run(&["capture", "observe", "-"], &capture)?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("unsupported Linux cooked protocol"), "{text}");
    assert!(text.contains("unsupported_link=0"), "{text}");
    assert!(text.contains("unsupported_protocol=1"), "{text}");
    Ok(())
}
