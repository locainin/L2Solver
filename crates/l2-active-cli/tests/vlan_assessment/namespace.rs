use std::{
    error::Error,
    ffi::OsStr,
    fmt::Write as _,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Output},
};

const CANARY_MAC: &str = "02:00:00:00:00:09";
const CANARY_MAC_BYTES: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x09];
const TARGET_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

#[test]
fn vlan_canary_registers_only_its_parent_as_an_ordinary_test() -> Result<(), Box<dyn Error>> {
    let output = Command::new(std::env::current_exe()?)
        .arg("--list")
        .output()?;
    assert!(output.status.success());
    let listed = String::from_utf8(output.stdout)?;
    assert!(listed.contains("namespace_tests::real_vlan_canary_assessment_observes_forwarding_and_keeps_silence_inconclusive"));
    assert!(!listed.contains("owned_vlan_canary_assessment_child"));
    let output = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--list"])
        .output()?;
    assert!(output.status.success());
    assert!(
        !String::from_utf8(output.stdout)?.contains(
            "namespace_tests::real_vlan_canary_assessment_observes_forwarding_and_keeps_silence_inconclusive"
        )
    );
    Ok(())
}

#[test]
fn real_vlan_canary_assessment_observes_forwarding_and_keeps_silence_inconclusive()
-> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("vlan_canary")? {
        return owned_vlan_canary_assessment_child();
    }
    let helper = crate::namespace::matching_helper()?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vlan_assessment/namespace.py");
    let output = Command::new("python3")
        .arg(script)
        .arg(std::env::current_exe()?)
        .arg(helper)
        .output()?;
    assert!(
        output.status.success(),
        "isolated VLAN canary fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::str::from_utf8(&output.stdout)?;
    assert!(text.contains("forwarded_case=true"));
    assert!(text.contains("forwarded_raw_case=true"));
    assert!(text.contains("isolated_case=true"));
    assert!(text.contains("cleanup_confirmed=true"));
    Ok(())
}

fn owned_vlan_canary_assessment_child() -> Result<(), Box<dyn Error>> {
    let helper = std::env::var_os("L2_TEST_ACTIVE_HELPER").ok_or("missing helper")?;
    let case = std::env::var("L2_TEST_VLAN_ASSESSMENT_CASE")?;
    let output = run_cli(&case, &helper)?;
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    check_status(&report, output.status.code(), &case)?;
    check_scope(&report)?;
    check_phases(&report, &case)
}

fn run_cli(case: &str, helper: &OsStr) -> Result<Output, Box<dyn Error>> {
    let mut command = crate::namespace::command();
    command
        .args([
            "vlan",
            "assess",
            "--control-interface",
            "l2ctrl0",
            "--interface",
            "l2test0",
            "--target",
            "192.0.2.3",
            "--expected-mac",
            CANARY_MAC,
            "--control-source-ip",
            "192.0.2.1",
            "--source-ip",
            "192.0.2.2",
            "--timeout-ms",
            "3600",
            "--max-received-packets",
            "128",
            "--max-received-bytes",
            "65536",
            "--format",
            "json",
            "--helper",
        ])
        .arg(helper);
    if case == "forwarded_raw" {
        command.arg("--include-raw");
    }
    Ok(command.output()?)
}

fn check_status(
    report: &serde_json::Value,
    exit: Option<i32>,
    case: &str,
) -> Result<(), Box<dyn Error>> {
    let status = report.get("status").and_then(serde_json::Value::as_str);
    match case {
        "forwarded" | "forwarded_raw" => {
            assert_eq!(status, Some("expected_claim_observed"), "{report}");
            assert_eq!(exit, Some(4), "{report}");
        }
        "isolated" => {
            assert_eq!(status, Some("inconclusive"), "{report}");
            assert_eq!(exit, Some(3), "{report}");
            assert_eq!(
                report.get("completion").and_then(serde_json::Value::as_str),
                Some("incomplete")
            );
        }
        _ => return Err("unknown private fixture case".into()),
    }
    assert_eq!(
        report
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        report
            .get("control_claims_observed")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "{report}"
    );
    Ok(())
}

fn check_scope(report: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        report
            .pointer("/scope/control/vlan/id")
            .and_then(serde_json::Value::as_u64),
        Some(37)
    );
    assert_eq!(
        report
            .pointer("/scope/test/vlan/id")
            .and_then(serde_json::Value::as_u64),
        Some(38)
    );
    let control_index = std::fs::read_to_string("/sys/class/net/l2ctrl0/ifindex")?
        .trim()
        .parse::<u64>()?;
    let test_index = std::fs::read_to_string("/sys/class/net/l2test0/ifindex")?
        .trim()
        .parse::<u64>()?;
    assert_ne!(control_index, test_index);
    assert_eq!(
        report
            .pointer("/scope/control/ifindex")
            .and_then(serde_json::Value::as_u64),
        Some(control_index)
    );
    assert_eq!(
        report
            .pointer("/scope/test/ifindex")
            .and_then(serde_json::Value::as_u64),
        Some(test_index)
    );
    Ok(())
}

fn parse_mac(text: &str) -> Result<[u8; 6], Box<dyn Error>> {
    let mut bytes = [0_u8; 6];
    let mut parts = text.split(':');
    for slot in &mut bytes {
        let part = parts.next().ok_or("short MAC address")?;
        *slot = u8::from_str_radix(part, 16)?;
    }
    if parts.next().is_some() {
        return Err("trailing MAC address octet".into());
    }
    Ok(bytes)
}

fn expected_reply_hex(report: &serde_json::Value, phase: &str) -> Result<String, Box<dyn Error>> {
    let endpoint = if phase == "test" { "test" } else { "control" };
    let source_mac = report
        .pointer(&format!("/scope/{endpoint}/source_mac"))
        .and_then(serde_json::Value::as_str)
        .ok_or("missing endpoint source MAC")?;
    let source_ip = report
        .pointer(&format!("/scope/{endpoint}/source_ip"))
        .and_then(serde_json::Value::as_str)
        .ok_or("missing endpoint source IP")?
        .parse::<Ipv4Addr>()?;
    let host_mac = parse_mac(source_mac)?;
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&host_mac);
    frame.extend_from_slice(&CANARY_MAC_BYTES);
    frame.extend_from_slice(&[0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
    frame.extend_from_slice(&CANARY_MAC_BYTES);
    frame.extend_from_slice(&TARGET_IP.octets());
    frame.extend_from_slice(&host_mac);
    frame.extend_from_slice(&source_ip.octets());
    let mut hex = String::with_capacity(frame.len() * 2);
    for byte in frame {
        write!(&mut hex, "{byte:02x}")?;
    }
    Ok(hex)
}

fn check_reply(
    reply: &serde_json::Value,
    case: &str,
    phase: &str,
    expected_hex: &str,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        reply.get("mac").and_then(serde_json::Value::as_str),
        Some(CANARY_MAC),
        "{case} {phase}"
    );
    assert_eq!(
        reply
            .get("matches_expected")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "{case} {phase}"
    );
    let raw = reply.get("frame_hex");
    if case == "forwarded_raw" {
        let hex = raw
            .and_then(serde_json::Value::as_str)
            .ok_or("missing raw frame hex")?;
        assert!(
            hex.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{phase} frame_hex must be lowercase hex"
        );
        assert_eq!(hex, expected_hex, "{phase}");
    } else {
        assert!(raw.is_none(), "{case} {phase}");
    }
    Ok(())
}

fn check_phases(report: &serde_json::Value, case: &str) -> Result<(), Box<dyn Error>> {
    for phase in ["control_before", "test", "control_after"] {
        let value = report.get(phase).ok_or("missing assessment phase")?;
        assert_eq!(
            value.get("state").and_then(serde_json::Value::as_str),
            Some("collected"),
            "{report}"
        );
        assert_eq!(
            value
                .pointer("/tx/accepted_packets")
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "{report}"
        );
        let replies = value
            .get("replies")
            .and_then(serde_json::Value::as_array)
            .ok_or("missing replies")?;
        // Both controls still receive a reply when the test interface is isolated
        assert_eq!(
            replies.is_empty(),
            case == "isolated" && phase == "test",
            "unexpected reply count for {case} {phase}"
        );
        let expected_hex = expected_reply_hex(report, phase)?;
        for reply in replies {
            check_reply(reply, case, phase, &expected_hex)?;
        }
        assert_eq!(
            value
                .pointer("/cleanup/confirmed")
                .and_then(serde_json::Value::as_bool),
            Some(true),
            "{report}"
        );
    }
    for (field, limit) in [("total_packets", 128_u64), ("total_bytes", 65_536)] {
        let before = report
            .pointer(&format!("/control_before/rx/{field}"))
            .and_then(serde_json::Value::as_u64)
            .ok_or("missing control usage")?;
        let after = report
            .pointer(&format!("/control_after/rx/{field}"))
            .and_then(serde_json::Value::as_u64)
            .ok_or("missing control usage")?;
        assert!(
            before
                .checked_add(after)
                .is_some_and(|total| total <= limit)
        );
    }
    Ok(())
}
