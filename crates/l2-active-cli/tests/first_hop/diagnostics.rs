use std::{error::Error as StdError, io, sync::atomic::AtomicBool};

use super::fixture::SECRET;
use crate::{Error, OutputFormat, write_error};

#[test]
fn discovery_timeout_before_open() -> Result<(), Box<dyn StdError>> {
    let cancelled = AtomicBool::new(false);
    let stop = crate::preflight::discovery_failure(io::ErrorKind::TimedOut.into(), &cancelled)?;
    let selector = l2_active_linux::InterfaceSelector::new("test0")?;
    let mut output = Vec::new();
    let outcome = crate::preflight::write_stopped(
        "vrrp_observe",
        &selector,
        None,
        OutputFormat::Json,
        &mut output,
        stop,
        crate::preflight::HelperStage::NotStarted,
    )?;
    assert_eq!(outcome, crate::ActiveOutcome::Incomplete);
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("stop_reason").and_then(serde_json::Value::as_str),
        Some("discovery_timeout")
    );
    assert_eq!(
        value
            .pointer("/cleanup/state")
            .and_then(serde_json::Value::as_str),
        Some("not_started")
    );
    assert_eq!(
        value.pointer("/tx/attempted"),
        Some(&serde_json::Value::Bool(false))
    );
    let unexpected =
        crate::preflight::discovery_failure(io::ErrorKind::PermissionDenied.into(), &cancelled);
    assert!(matches!(unexpected, Err(Error::Discovery(_))));
    Ok(())
}

#[test]
fn redacted_error_code_and_stage() -> Result<(), Box<dyn StdError>> {
    let failure = Error::Helper(io::Error::other(SECRET)).codes_only();
    assert_eq!(failure.code(), "io_error");
    assert_eq!(failure.stage(), "helper");
    assert!(!format!("{failure:?}").contains(SECRET));
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let mut output = Vec::new();
        write_error(&failure, format, &mut output)?;
        let text = String::from_utf8(output)?;
        super::fixture::assert_no_secrets(&text);
        assert!(
            text.contains("io_error"),
            "missing safe diagnostic category"
        );
        if format == OutputFormat::Json {
            let value: serde_json::Value = serde_json::from_str(&text)?;
            assert_eq!(
                value.get("stage").and_then(serde_json::Value::as_str),
                Some("helper")
            );
            assert_eq!(
                value.get("code").and_then(serde_json::Value::as_str),
                Some("io_error")
            );
        }
    }
    Ok(())
}

#[test]
fn hsrp_authentication_file_validates_bounds_and_redacts_io_errors() -> Result<(), Box<dyn StdError>>
{
    use std::{fs, path::PathBuf};

    assert_eq!(
        crate::hsrp_probe::authentication_file(None)?,
        *b"cisco\0\0\0"
    );

    let missing = PathBuf::from("/nonexistent-hsrp-auth-secret-path");
    let Err(Error::Scope(missing_err)) = crate::hsrp_probe::authentication_file(Some(&missing))
    else {
        return Err("expected Scope error for missing file".into());
    };
    assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);
    assert!(!missing_err.to_string().contains("secret"));

    let dir = std::env::temp_dir().join(format!("l2s-hsrp-auth-{}", std::process::id()));
    fs::create_dir_all(&dir)?;

    let valid_path = dir.join("valid");
    fs::write(&valid_path, b"lab42")?;
    let parsed = crate::hsrp_probe::authentication_file(Some(&valid_path))?;
    assert_eq!(parsed, *b"lab42\0\0\0");

    for (name, content) in [
        ("empty", &b""[..]),
        ("too_long", &b"ninebytes"[..]),
        ("non_printable", &b"ab\ncd"[..]),
    ] {
        let path = dir.join(name);
        fs::write(&path, content)?;
        let result = crate::hsrp_probe::authentication_file(Some(&path));
        assert!(
            matches!(result, Err(Error::Scope(ref err)) if err.kind() == io::ErrorKind::InvalidInput),
            "expected InvalidInput for {name}, got {result:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn hsrp_claim_active_requires_acknowledgements_at_runtime() -> Result<(), Box<dyn StdError>> {
    use clap::Parser;

    let running = AtomicBool::new(false);
    // HSRP claim-active checks acknowledgements at runtime because clap allows omitting them
    for extra in [
        &[][..],
        &["--allow-active-claim"][..],
        &["--dedicated-interface"][..],
    ] {
        let cli = crate::Cli::try_parse_from(
            [
                "l2solver-active",
                "hsrp",
                "claim-active",
                "--interface",
                "lo",
                "--virtual-ip",
                "192.0.2.1",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )?;
        let result = crate::execute(&cli.active, &running, &mut Vec::new());
        assert!(
            matches!(result, Err(Error::Scope(ref err)) if err.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied for {extra:?}, got {result:?}"
        );
    }
    Ok(())
}

const SAME_SCOPE_CLI_CASES: &[&[&str]] = &[
    &[
        "l2solver-active",
        "vlan",
        "provider-qinq",
        "--source-interface",
        "eth0",
        "--receive-interface",
        "eth0",
        "--cell",
        "service:100:0:0/customer:10:0:0",
        "--allow-provider-qinq",
        "--dedicated-interfaces",
    ],
    &[
        "l2solver-active",
        "dot1x",
        "relay",
        "--authenticator-interface",
        "eth0",
        "--supplicant-interface",
        "eth0",
        "--allow-eap-relay",
        "--dedicated-interfaces",
    ],
    &[
        "l2solver-active",
        "dot1x",
        "key-relay",
        "--authenticator-interface",
        "eth0",
        "--supplicant-interface",
        "eth0",
        "--authenticator-mac",
        "02:00:00:00:00:01",
        "--supplicant-mac",
        "02:00:00:00:00:02",
        "--allow-eapol-key-relay",
        "--dedicated-interfaces",
    ],
    &[
        "l2solver-active",
        "dot1x",
        "key-relay",
        "--authenticator-interface",
        "eth0",
        "--supplicant-interface",
        "eth1",
        "--authenticator-mac",
        "02:00:00:00:00:01",
        "--supplicant-mac",
        "02:00:00:00:00:01",
        "--allow-eapol-key-relay",
        "--dedicated-interfaces",
    ],
];

const PRE_CANCELLED_TWO_IFACE_CASES: &[&[&str]] = &[
    &[
        "l2solver-active",
        "vlan",
        "provider-qinq",
        "--source-interface",
        "l2s-no-a",
        "--receive-interface",
        "l2s-no-b",
        "--cell",
        "service:100:0:0/customer:10:0:0",
        "--allow-provider-qinq",
        "--dedicated-interfaces",
        "--format",
        "json",
    ],
    &[
        "l2solver-active",
        "dot1x",
        "key-relay",
        "--authenticator-interface",
        "l2s-no-a",
        "--supplicant-interface",
        "l2s-no-b",
        "--authenticator-mac",
        "02:00:00:00:00:01",
        "--supplicant-mac",
        "02:00:00:00:00:02",
        "--allow-eapol-key-relay",
        "--dedicated-interfaces",
        "--format",
        "json",
    ],
];

#[test]
fn multi_interface_commands_reject_identical_scopes_and_honor_cancellation()
-> Result<(), Box<dyn StdError>> {
    use clap::Parser;

    let running = AtomicBool::new(false);
    for &args in SAME_SCOPE_CLI_CASES {
        let cli = crate::Cli::try_parse_from(args)?;
        let result = crate::execute(&cli.active, &running, &mut Vec::new());
        assert!(
            matches!(result, Err(Error::Scope(ref err)) if err.kind() == io::ErrorKind::InvalidInput),
            "expected InvalidInput for {args:?}, got {result:?}"
        );
    }

    let cancelled = AtomicBool::new(true);
    for &args in PRE_CANCELLED_TWO_IFACE_CASES {
        let cli = crate::Cli::try_parse_from(args)?;
        let mut out = Vec::new();
        assert_eq!(
            crate::execute(&cli.active, &cancelled, &mut out)?,
            crate::ActiveOutcome::Cancelled
        );
        let value: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(
            value.pointer("/tx/attempted"),
            Some(&serde_json::Value::Bool(false))
        );
    }
    Ok(())
}
