use serde_json::Value;
use std::{
    error::Error,
    io::Write,
    process::{Command, Output},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn capture(packets: &[&[u8]]) -> Result<Vec<u8>> {
    let mut bytes = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    for packet in packets {
        let len = u32::try_from(packet.len())?.to_le_bytes();
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&len);
        bytes.extend_from_slice(&len);
        bytes.extend_from_slice(packet);
    }
    Ok(bytes)
}

fn run(bytes: &[u8], args: &[&str]) -> Result<Output> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(bytes)?;
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["capture", "fields"])
        .arg(file.path())
        .args(args)
        .output()?)
}

fn success(output: Output) -> Result<String> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn arp(operation: u8) -> Vec<u8> {
    let mut frame = b"privateMACs!".to_vec();
    frame.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, operation]);
    frame.extend_from_slice(&[0xab; 20]);
    frame.extend_from_slice(b"private-padding");
    frame
}

#[test]
fn compares_in_requested_order() -> Result {
    let bytes = capture(&[&arp(1), &arp(2)])?;
    let json = success(run(
        &bytes,
        &["--packet", "2", "--compare", "1", "--format", "json"],
    )?)?;
    let report: Value = serde_json::from_str(&json)?;
    assert_eq!(report.pointer("/packet/index"), Some(&Value::from(2)));
    assert_eq!(
        report.pointer("/packet/fields/arp.operation"),
        Some(&Value::from(2))
    );
    assert_eq!(
        report.pointer("/compare/fields/arp.operation"),
        Some(&Value::from(1))
    );
    assert_eq!(
        report.get("differences"),
        Some(&serde_json::json!(["arp.operation"]))
    );
    assert!(!json.contains("private") && !json.contains("ab:ab") && !json.contains("171.171"));
    Ok(())
}

#[test]
fn handles_missing_fields_and_same_packet() -> Result {
    let bytes = capture(&[&arp(1), &[0]])?;
    let text = success(run(&bytes, &["--packet", "2", "--compare", "1"])?)?;
    assert!(
        text.contains("malformed") && text.contains("arp.operation: absent -> 1"),
        "{text}"
    );
    let json = success(run(
        &bytes,
        &["--packet", "1", "--compare", "1", "--format", "json"],
    )?)?;
    let report: Value = serde_json::from_str(&json)?;
    assert_eq!(report.get("differences"), Some(&serde_json::json!([])));
    Ok(())
}

#[test]
fn exposes_udp_structure_only() -> Result {
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[
        8, 0, 0x45, 0, 0, 34, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ]);
    frame.extend_from_slice(&[0x12, 0x34, 0x12, 0x34, 0, 14, 0, 0]);
    frame.extend_from_slice(b"secret");
    let text = success(run(&capture(&[&frame])?, &["--packet", "1"])?)?;
    assert!(
        text.contains("ip.protocol=17") && text.contains("transport.payload_length=6"),
        "{text}"
    );
    assert!(!text.contains("secret") && !text.contains("192.0") && !text.contains("4660"));
    Ok(())
}

#[test]
fn rejects_invalid_selection_and_damaged_tail_before_output() -> Result {
    let mut bytes = capture(&[&arp(1)])?;
    for args in [&["--packet", "0"][..], &["--packet", "1", "--compare", "2"]] {
        let result = run(&bytes, args)?;
        assert!(!result.status.success() && result.stdout.is_empty());
    }
    bytes.push(1);
    let result = run(&bytes, &["--packet", "1"])?;
    assert!(!result.status.success() && result.stdout.is_empty());
    Ok(())
}

#[test]
fn compares_lldp_and_topology_change_without_identifiers() -> Result {
    let mut lldp = vec![0; 12];
    lldp.extend_from_slice(b"\x88\xcc\x02\x07\x04ABCDEF\x04\x07\x05uplink\x06\x02\x00\x78\x00\x00");
    let mut stp = vec![0; 12];
    stp.extend_from_slice(&[0, 7, 0x42, 0x42, 3, 0, 0, 0, 0x80]);
    let text = success(run(
        &capture(&[&lldp, &stp])?,
        &["--packet", "1", "--compare", "2"],
    )?)?;
    assert!(
        text.contains("lldp.ttl_seconds: 120 -> absent")
            && text.contains("stp.bpdu_type: absent -> 128"),
        "{text}"
    );
    assert!(!text.contains("stp.flags") && !text.contains("uplink") && !text.contains("ABCDEF"));
    Ok(())
}

#[test]
fn respects_link_type_and_truncation() -> Result {
    let mut bytes = capture(&[&arp(1)])?;
    // Mark Ethernet-shaped bytes as a truncated IEEE 802.11 record
    bytes
        .get_mut(20..24)
        .ok_or("missing link type")?
        .copy_from_slice(&105_u32.to_le_bytes());
    bytes
        .get_mut(36..40)
        .ok_or("missing original length")?
        .copy_from_slice(&128_u32.to_le_bytes());
    let json = success(run(&bytes, &["--packet", "1", "--format", "json"])?)?;
    let report: Value = serde_json::from_str(&json)?;
    let fields = report.pointer("/packet/fields").ok_or("missing fields")?;
    assert_eq!(fields.get("capture.truncated"), Some(&Value::Bool(true)));
    assert_eq!(fields.get("status"), Some(&Value::from("unsupported")));
    assert!(fields.get("arp.operation").is_none());
    assert!(report.get("differences").is_none());
    Ok(())
}

#[test]
fn identifies_saved_redundancy_versions_without_addresses() -> Result {
    // Synthetic, offline Ethernet records with no device addresses
    let mut hsrp = vec![0; 12];
    hsrp.extend_from_slice(&[8, 0, 0x45, 0, 0, 70, 0, 0, 0, 0, 1, 17]);
    hsrp.extend_from_slice(&[0; 10]);
    hsrp.extend_from_slice(&[7, 193, 7, 193, 0, 50, 0, 0, 1, 40, 2, 0, 6, 4, 0, 1]);
    hsrp.extend_from_slice(&[0; 34]);
    let mut vrrp = vec![0; 12];
    vrrp.extend_from_slice(&[8, 0, 0x45, 0, 0, 32, 0, 0, 0, 0, 1, 112]);
    vrrp.extend_from_slice(&[0; 10]);
    vrrp.extend_from_slice(&[0x31, 1, 100, 1, 0, 0, 0, 0, 192, 0, 2, 4]);
    let text = success(run(
        &capture(&[&hsrp, &vrrp])?,
        &["--packet", "1", "--compare", "2"],
    )?)?;
    assert!(text.contains("hsrp.version: 2 -> absent"), "{text}");
    assert!(text.contains("vrrp.version: absent -> 3"), "{text}");
    assert!(!text.contains("192.0") && !text.contains("priority") && !text.contains("group"));
    hsrp.pop();
    let truncated = success(run(&capture(&[&hsrp])?, &["--packet", "1"])?)?;
    assert!(!truncated.contains("hsrp.version"));
    Ok(())
}

#[test]
fn cross_capture_projection_and_batch() -> Result {
    let mut other = tempfile::NamedTempFile::new()?;
    other.write_all(&capture(&[&arp(2)])?)?;
    let source = capture(&[&arp(1), &arp(2)])?;
    let args = [
        "--packet",
        "1",
        "--also",
        "2",
        "--compare",
        "1",
        "--compare-capture",
        other.path().to_str().ok_or("path")?,
        "--field",
        "arp.operation",
        "--format",
        "json",
    ];
    let text = success(run(&source, &args)?)?;
    let value: Value = serde_json::from_str(&text)?;
    assert_eq!(
        value.pointer("/differences"),
        Some(&serde_json::json!(["arp.operation"]))
    );
    assert_eq!(
        value.pointer("/additional/0/fields/arp.operation"),
        Some(&Value::from(2))
    );
    assert!(!text.contains("capture.") && !text.contains("private"));
    Ok(())
}

#[test]
fn missing_or_repeated_selection_writes_nothing() -> Result {
    let source = capture(&[&arp(1)])?;
    for extra in [
        ["--also", "1"],
        ["--also", "2"],
        ["--field", "invalid"],
        ["--compare-capture", "file"],
    ] {
        let output = run(&source, &["--packet", "1", extra[0], extra[1]])?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn classifies_field_changes_and_exports_offsets() -> Result {
    let bytes = capture(&[&arp(1), &arp(2)])?;
    let text = success(run(
        &bytes,
        &[
            "--packet",
            "1",
            "--compare",
            "2",
            "--format",
            "json",
            "--field",
            "arp.*",
        ],
    )?)?;
    let report: Value = serde_json::from_str(&text)?;
    assert_eq!(
        report.pointer("/changes/arp.operation"),
        Some(&Value::from("changed"))
    );
    assert_eq!(
        report.pointer("/packet/ranges/arp.operation/offset"),
        Some(&Value::from(20))
    );
    let csv = success(run(
        &bytes,
        &[
            "--packet",
            "1",
            "--compare",
            "2",
            "--format",
            "csv",
            "--field",
            "arp.*",
        ],
    )?)?;
    assert!(csv.contains("arp.operation,1,2,changed,20,2"));
    assert!(!csv.contains("private"));
    Ok(())
}

#[test]
fn redaction_applies_before_selecting_and_comparing() -> Result {
    let bytes = capture(&[&arp(1), &arp(2)])?;
    for format in ["text", "csv", "html", "json"] {
        let text = success(run(
            &bytes,
            &[
                "--packet",
                "1",
                "--compare",
                "2",
                "--redaction",
                "metadata",
                "--format",
                format,
            ],
        )?)?;
        assert!(
            text.contains("capture.") && !text.contains("arp.") && !text.contains("ethertype"),
            "{text}"
        );
    }
    let result = run(
        &bytes,
        &[
            "--packet",
            "1",
            "--field",
            "arp.*",
            "--redaction",
            "metadata",
        ],
    )?;
    assert!(!result.status.success() && result.stdout.is_empty());
    Ok(())
}

#[test]
fn compares_additional_packets_and_explains_malformed_input() -> Result {
    let bytes = capture(&[&arp(1), &arp(2), &arp(1), &[0]])?;
    let args = [
        "--packet",
        "1",
        "--compare",
        "2",
        "--also",
        "3",
        "--also",
        "4",
        "--format",
        "json",
    ];
    let report: Value = serde_json::from_str(&success(run(&bytes, &args)?)?)?;
    assert_eq!(
        report.pointer("/additional_changes/3/arp.operation"),
        Some(&Value::from("changed"))
    );
    assert_eq!(
        report.pointer("/additional_changes/4/arp.operation"),
        Some(&Value::from("added"))
    );
    assert!(
        report
            .pointer("/additional/1/fields/diagnostic")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("header"))
    );
    Ok(())
}

#[test]
fn omits_ttl_from_semantically_invalid_lldp() -> Result {
    let mut frame = vec![1, 0x80, 0xc2, 0, 0, 0x0e, 2, 1, 2, 3, 0, 1, 0x88, 0xcc];
    // Duplicate mandatory TTL TLV makes the LLDP frame semantically invalid
    frame.extend_from_slice(&[2, 2, 7, 65, 4, 2, 5, 66, 6, 2, 0, 120, 6, 2, 0, 120, 0, 0]);
    let bytes = capture(&[&frame])?;
    let report: Value = serde_json::from_str(&success(run(
        &bytes,
        &["--packet", "1", "--format", "json"],
    )?)?)?;
    assert_eq!(
        report.pointer("/packet/fields/status"),
        Some(&Value::from("invalid"))
    );
    assert_eq!(report.pointer("/packet/fields/lldp.ttl_seconds"), None);
    Ok(())
}

#[test]
fn missing_comparison_field_is_removed_only_where_present() -> Result {
    let bytes = capture(&[&arp(1), &[0], &[1]])?;
    let args = [
        "--packet",
        "1",
        "--compare",
        "2",
        "--also",
        "3",
        "--field",
        "arp.operation",
        "--format",
        "json",
    ];
    let report: Value = serde_json::from_str(&success(run(&bytes, &args)?)?)?;
    assert_eq!(
        report.get("changes"),
        Some(&serde_json::json!({"arp.operation": "removed"}))
    );
    assert_eq!(
        report.get("differences"),
        Some(&serde_json::json!(["arp.operation"]))
    );
    assert_eq!(
        report.get("additional_changes"),
        Some(&serde_json::json!({"3": {}}))
    );
    Ok(())
}
