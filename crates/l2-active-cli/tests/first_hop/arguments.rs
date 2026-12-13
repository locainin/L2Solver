use std::{error::Error, sync::atomic::AtomicBool};

use clap::Parser;

use crate::{ActiveCommand, Cli, HsrpCommand, VrrpCommand};

fn parse(protocol: &str, interface: &str, flags: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(
        [
            "l2solver-active",
            protocol,
            "observe",
            "--interface",
            interface,
        ]
        .into_iter()
        .chain(flags.iter().copied()),
    )
}

#[test]
fn cancellation_precedes_discovery() -> Result<(), Box<dyn Error>> {
    for protocol in ["vrrp", "hsrp"] {
        let cli = parse(protocol, "l2s-no-test", &["--format", "json"])?;
        let mut output = Vec::new();
        let outcome = crate::execute(&cli.active, &AtomicBool::new(true), &mut output)?;
        assert_eq!(outcome, crate::ActiveOutcome::Cancelled);
        let value: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(
            value.pointer("/tx/attempted"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            value
                .pointer("/cleanup/state")
                .and_then(serde_json::Value::as_str),
            Some("not_started")
        );
    }
    Ok(())
}

#[test]
fn discovery_error_redaction() -> Result<(), Box<dyn Error>> {
    for protocol in ["vrrp", "hsrp"] {
        let cli = parse(protocol, "l2s-no-test", &["--format", "json"])?;
        let mut output = Vec::new();
        let Err(error) = crate::execute(&cli.active, &AtomicBool::new(false), &mut output) else {
            return Err("missing interface must fail".into());
        };
        assert_eq!(error.code(), "not_found");
        assert_eq!(error.stage(), "discovery");
        assert!(!error.to_string().contains("l2s-no-test"));
        assert!(!format!("{error:?}").contains("l2s-no-test"));
    }
    Ok(())
}

#[test]
fn interface_and_limits() {
    for operation in ["vrrp", "hsrp"] {
        assert!(Cli::try_parse_from(["l2solver-active", operation, "observe"]).is_err());
        for flag in [
            "--timeout-ms",
            "--max-received-packets",
            "--max-received-bytes",
        ] {
            assert!(
                parse(operation, "test0", &[flag, "0"]).is_err(),
                "{operation} accepted {flag}=0"
            );
        }
    }
}

#[test]
fn vrrp_id_and_default_disclosure() -> Result<(), Box<dyn Error>> {
    let cli = parse("vrrp", "test0", &["--vrid", "42"])?;
    let ActiveCommand::Vrrp {
        command: VrrpCommand::Observe(options),
    } = cli.active.command
    else {
        return Err("expected VRRP observation".into());
    };
    assert_eq!(options.vrid.map(std::num::NonZeroU8::get), Some(42));
    assert!(!options.observe.include_raw);
    for invalid in ["0", "256"] {
        assert!(
            parse("vrrp", "test0", &["--vrid", invalid]).is_err(),
            "VRRP accepted VRID {invalid}"
        );
    }
    Ok(())
}

#[test]
fn hsrp_group_and_raw_opt_in() -> Result<(), Box<dyn Error>> {
    for group in ["0", "255"] {
        let cli = parse("hsrp", "test0", &["--group", group, "--include-raw"])?;
        let ActiveCommand::Hsrp {
            command: HsrpCommand::Observe(options),
        } = cli.active.command
        else {
            return Err("expected HSRP observation".into());
        };
        assert_eq!(options.group, Some(group.parse()?));
        assert!(options.observe.include_raw);
    }
    assert!(parse("hsrp", "test0", &["--group", "256"]).is_err());
    let cli = parse("hsrp", "test0", &[])?;
    let ActiveCommand::Hsrp {
        command: HsrpCommand::Observe(options),
    } = cli.active.command
    else {
        return Err("expected HSRP observation".into());
    };
    assert!(options.group.is_none());
    assert!(!options.observe.include_raw);
    Ok(())
}
