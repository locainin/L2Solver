#![cfg(target_os = "linux")]

use std::{error::Error, io::ErrorKind, process::Command};

use l2_active_cli::{Error as ActiveError, OutputFormat, write_error};
use l2_active_linux::{InterfaceSelector, discover};

#[test]
fn json_errors_preserve_runtime_error_categories() -> Result<(), Box<dyn Error>> {
    for (kind, expected) in [
        (ErrorKind::PermissionDenied, "permission_denied"),
        (ErrorKind::Unsupported, "unsupported"),
        (ErrorKind::TimedOut, "timeout"),
        (ErrorKind::Interrupted, "cancelled"),
        (ErrorKind::NetworkUnreachable, "network_unreachable"),
        (ErrorKind::HostUnreachable, "host_unreachable"),
    ] {
        let error = ActiveError::Helper(std::io::Error::new(kind, "detail"));
        let mut output = Vec::new();
        write_error(&error, OutputFormat::Json, &mut output)?;
        let value: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(
            value.get("code").and_then(serde_json::Value::as_str),
            Some(expected)
        );
        assert_eq!(
            value.get("stage").and_then(serde_json::Value::as_str),
            Some("helper")
        );
        if kind == ErrorKind::PermissionDenied {
            let message = value
                .get("message")
                .and_then(serde_json::Value::as_str)
                .ok_or("missing error message")?;
            assert!(message.contains("CAP_NET_RAW"), "{message}");
        }
    }
    Ok(())
}

#[test]
fn typed_vlan_scope_change_is_reported_distinctly_from_generic_invalid_data()
-> Result<(), Box<dyn Error>> {
    let changed = ActiveError::Helper(std::io::Error::new(
        ErrorKind::InvalidData,
        l2_active_linux::VlanScopeChanged,
    ));
    let mut output = Vec::new();
    write_error(&changed, OutputFormat::Json, &mut output)?;
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("code").and_then(serde_json::Value::as_str),
        Some("scope_changed")
    );
    let generic = ActiveError::Helper(std::io::Error::new(
        ErrorKind::InvalidData,
        "invalid metadata",
    ));
    assert_eq!(generic.code(), "io_error");
    let changed_during_discovery = ActiveError::Discovery(std::io::Error::new(
        ErrorKind::InvalidData,
        l2_active_linux::VlanScopeChanged,
    ));
    assert_eq!(changed_during_discovery.code(), "scope_changed");
    Ok(())
}

#[test]
fn missing_interface_produces_a_structured_not_found_error_without_transmitting()
-> Result<(), Box<dyn Error>> {
    let mut selected = None;
    for number in 0..100 {
        let name = format!("l2s-test-{number}");
        let selector = InterfaceSelector::new(&name)?;
        match discover(&selector) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                selected = Some(name);
                break;
            }
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let name = selected.ok_or("could not select an absent test interface")?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver-active"))
        .args(["capabilities", "--interface", &name, "--format", "json"])
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let error: serde_json::Value = serde_json::from_slice(&output.stderr)?;
    assert_eq!(
        error.get("status").and_then(serde_json::Value::as_str),
        Some("error")
    );
    assert_eq!(
        error.get("code").and_then(serde_json::Value::as_str),
        Some("not_found")
    );
    assert!(
        error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
    assert_eq!(output.stdout, [] as [u8; 0]);
    Ok(())
}

fn assert_error_shape(
    error: &ActiveError,
    code: &str,
    stage: &str,
    has_source: bool,
    snippet: &str,
) {
    assert_eq!(error.code(), code, "{error}");
    assert_eq!(error.stage(), stage, "{error}");
    assert_eq!(error.source().is_some(), has_source, "{error}");
    assert!(
        error.to_string().contains(snippet),
        "missing {snippet:?} in {error}"
    );
}

#[test]
fn error_code_stage_mapping() {
    assert_error_shape(
        &ActiveError::Allocation,
        "allocation_failed",
        "output",
        false,
        "report storage",
    );
    assert_error_shape(
        &ActiveError::Discovery(std::io::Error::new(ErrorKind::NotFound, "no iface")),
        "not_found",
        "discovery",
        true,
        "interface discovery failed",
    );
    assert_error_shape(
        &ActiveError::Scope(std::io::Error::new(ErrorKind::InvalidInput, "bad scope")),
        "invalid_input",
        "scope",
        true,
        "interface scope is invalid",
    );
    assert_error_shape(
        &ActiveError::Plan(l2_active::PlanError::InvalidTimeout),
        "invalid_scope",
        "preparation",
        true,
        "probe plan failed",
    );
    assert_error_shape(
        &ActiveError::DhcpPlan(l2_active::dhcp::DhcpError::Allocation),
        "allocation_failed",
        "preparation",
        true,
        "DHCP plan failed",
    );
    assert_error_shape(
        &ActiveError::DhcpPlan(l2_active::dhcp::DhcpError::InvalidServerAllowlist),
        "invalid_scope",
        "preparation",
        true,
        "DHCP plan failed",
    );
    assert_error_shape(
        &ActiveError::DhcpPlan(l2_active::dhcp::DhcpError::Encoding),
        "preparation_failed",
        "preparation",
        true,
        "DHCP plan failed",
    );
}

#[test]
fn error_variant_formatting() -> Result<(), Box<dyn Error>> {
    let json_err = serde_json::from_str::<serde_json::Value>("{")
        .err()
        .ok_or("expected JSON parse error")?;
    let addr_err = l2_core::MacAddress::new([0xff; 6])
        .err()
        .ok_or("expected multicast MAC rejection")?;
    assert_error_shape(
        &ActiveError::Address(addr_err),
        "invalid_scope",
        "scope",
        true,
        "interface address is invalid",
    );
    assert_error_shape(
        &ActiveError::Json(json_err),
        "output_failed",
        "output",
        true,
        "could not write JSON",
    );
    assert_error_shape(
        &ActiveError::Entropy(std::io::Error::other("rng unavailable")),
        "entropy_unavailable",
        "preparation",
        true,
        "transaction entropy failed",
    );
    assert_error_shape(
        &ActiveError::Encoding(std::io::Error::other("bad frame")),
        "preparation_failed",
        "preparation",
        true,
        "request encoding failed",
    );
    assert_error_shape(
        &ActiveError::Run(l2_active::RunError::Allocation),
        "preparation_failed",
        "preparation",
        true,
        "probe preparation failed",
    );
    assert_error_shape(
        &ActiveError::Cleanup {
            preparation: l2_active::RunError::DeadlineOverflow,
            close: std::io::Error::other("unclosed"),
        },
        "cleanup_unconfirmed",
        "helper",
        true,
        "helper cleanup was not confirmed: unclosed",
    );
    assert_error_shape(
        &ActiveError::Output(std::io::Error::new(ErrorKind::BrokenPipe, "pipe")),
        "io_error",
        "output",
        true,
        "could not write output",
    );
    assert_error_shape(
        &ActiveError::Unsupported("canary_assess"),
        "unsupported_platform",
        "platform",
        false,
        "canary_assess is unsupported on this platform",
    );
    assert_error_shape(
        &ActiveError::CodesOnly {
            code: "not_found",
            stage: "discovery",
        },
        "not_found",
        "discovery",
        false,
        "active operation failed (not_found)",
    );
    Ok(())
}

#[test]
fn error_text_and_json_escaping() -> Result<(), Box<dyn Error>> {
    // Both text and JSON escape terminal controls, C1 controls, and Unicode bidi overrides
    let dirty = ActiveError::Scope(std::io::Error::other(
        "bad\u{1b}[31m\n\u{0085}\u{202e}detail",
    ));
    let mut text = Vec::new();
    write_error(&dirty, OutputFormat::Text, &mut text)?;
    let rendered = String::from_utf8(text)?;
    assert!(rendered.starts_with("error: "));
    assert!(rendered.ends_with('\n'));
    assert_eq!(rendered.lines().count(), 1);
    for control in ['\u{1b}', '\u{0085}', '\u{202e}'] {
        assert!(!rendered.contains(control), "raw {control:?} in {rendered}");
    }

    let mut json_bytes = Vec::new();
    write_error(&dirty, OutputFormat::Json, &mut json_bytes)?;
    let json_text = String::from_utf8(json_bytes)?;
    assert_eq!(json_text.lines().count(), 1);
    for control in ['\u{1b}', '\u{0085}', '\u{202e}'] {
        assert!(
            !json_text.contains(control),
            "raw {control:?} leaked in JSON {json_text}"
        );
    }
    assert!(json_text.contains("\\u202e"), "{json_text}");
    assert!(json_text.contains("\\u0085"), "{json_text}");
    let decoded: serde_json::Value = serde_json::from_str(&json_text)?;
    assert!(
        decoded
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|msg| msg.contains('\u{202e}'))
    );
    Ok(())
}
