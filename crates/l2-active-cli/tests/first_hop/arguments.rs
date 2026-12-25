use std::{error::Error, net::Ipv4Addr, path::Path, sync::atomic::AtomicBool};

use clap::Parser;

use crate::{ActiveCommand, Cli, GlbpCommand, HsrpCommand, VrrpCommand};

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
fn cancellation_and_discovery_redaction() -> Result<(), Box<dyn Error>> {
    for protocol in ["vrrp", "hsrp"] {
        let cli = parse(protocol, "l2s-no-test", &["--format", "json"])?;
        let mut output = Vec::new();
        assert_eq!(
            crate::execute(&cli.active, &AtomicBool::new(true), &mut output)?,
            crate::ActiveOutcome::Cancelled
        );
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

        let Err(error) = crate::execute(&cli.active, &AtomicBool::new(false), &mut Vec::new())
        else {
            return Err("missing interface must fail".into());
        };
        assert_eq!((error.code(), error.stage()), ("not_found", "discovery"));
        assert!(!error.to_string().contains("l2s-no-test"));
        assert!(!format!("{error:?}").contains("l2s-no-test"));
    }
    Ok(())
}

#[test]
fn observer_arguments_and_limits() -> Result<(), Box<dyn Error>> {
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

    let ActiveCommand::Vrrp {
        command: VrrpCommand::Observe(vrrp),
    } = parse("vrrp", "test0", &["--vrid", "42"])?.active.command
    else {
        return Err("expected VRRP observation".into());
    };
    assert_eq!(vrrp.vrid.map(std::num::NonZeroU8::get), Some(42));
    assert!(!vrrp.observe.include_raw);
    for invalid in ["0", "256"] {
        assert!(parse("vrrp", "test0", &["--vrid", invalid]).is_err());
    }

    for group in ["0", "255"] {
        let ActiveCommand::Hsrp {
            command: HsrpCommand::Observe(hsrp),
        } = parse("hsrp", "test0", &["--group", group, "--include-raw"])?
            .active
            .command
        else {
            return Err("expected HSRP observation".into());
        };
        assert_eq!(hsrp.group, Some(group.parse()?));
        assert!(hsrp.observe.include_raw);
    }
    assert!(parse("hsrp", "test0", &["--group", "256"]).is_err());
    let ActiveCommand::Hsrp {
        command: HsrpCommand::Observe(hsrp),
    } = parse("hsrp", "test0", &[])?.active.command
    else {
        return Err("expected HSRP observation".into());
    };
    assert!(hsrp.group.is_none() && !hsrp.observe.include_raw);
    Ok(())
}

fn check_hsrp_claim_redaction() -> Result<(), Box<dyn Error>> {
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "hsrp",
        "claim-active",
        "--interface",
        "test0",
        "--virtual-ip",
        "192.0.2.1",
        "--authentication-file",
        "/run/secrets/hsrp",
        "--allow-active-claim",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Hsrp {
        command: HsrpCommand::ClaimActive(options),
    } = cli.active.command
    else {
        return Err("expected HSRP Active-role claim".into());
    };
    assert_eq!(
        options.authentication_file.as_deref(),
        Some(Path::new("/run/secrets/hsrp"))
    );
    let debug = format!("{options:?}");
    assert!(!debug.contains("/run/secrets/hsrp") && debug.contains("[REDACTED]"));
    Ok(())
}

fn parse_active(cmd: &str) -> Result<ActiveCommand, clap::Error> {
    let tokens = std::iter::once("l2solver-active").chain(cmd.split_whitespace());
    Cli::try_parse_from(tokens).map(|cli| cli.active.command)
}

#[test]
fn active_first_hop_commands_preserve_typed_scope() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Hsrp {
        command: HsrpCommand::ClaimActive(claim),
    } = parse_active(
        "hsrp claim-active --interface test0 --virtual-ip 192.0.2.1 --source-ip 192.0.2.10 \
         --group 255 --allow-active-claim --dedicated-interface",
    )?
    else {
        return Err("expected HSRP Active-role claim".into());
    };
    assert_eq!(claim.scope.interface.name(), "test0");
    assert_eq!(claim.virtual_ip, "192.0.2.1".parse::<Ipv4Addr>()?);
    assert_eq!(claim.source_ip, Some("192.0.2.10".parse::<Ipv4Addr>()?));
    assert_eq!(claim.group, 255);
    assert!(
        claim.authentication_file.is_none()
            && claim.allow_active_claim
            && claim.dedicated_interface
    );
    for value in ["labpass", "ninebytes"] {
        assert!(
            parse_active(&format!(
                "hsrp claim-active --interface test0 --virtual-ip 192.0.2.1 --authentication {value}"
            ))
            .is_err()
        );
    }
    check_hsrp_claim_redaction()?;

    assert!(matches!(
        parse_active(
            "hsrp advertise --interface test0 --virtual-ip 192.0.2.1 --source-ip 192.0.2.10 \
             --group 7 --opcode hello --state speak --allow-hsrp-advertisement \
             --dedicated-interface",
        )?,
        ActiveCommand::Hsrp {
            command: HsrpCommand::Advertise(_)
        }
    ));
    for virtual_ip in ["192.0.2.1", "2001:db8::1"] {
        assert!(matches!(
            parse_active(&format!(
                "vrrp advertise --interface test0 --virtual-ip {virtual_ip} --vrid 11 \
                 --allow-vrrp-advertisement --dedicated-interface"
            ))?,
            ActiveCommand::Vrrp {
                command: VrrpCommand::Advertise(_)
            }
        ));
    }
    for cmd in [
        "glbp observe --interface test0 --group 17",
        "glbp advertise --interface test0 --group 17 --virtual-ip 192.0.2.1 \
         --allow-glbp-advertisement --dedicated-interface",
    ] {
        assert!(matches!(
            parse_active(cmd)?,
            ActiveCommand::Glbp {
                command: GlbpCommand::Observe(_) | GlbpCommand::Advertise(_)
            }
        ));
    }
    Ok(())
}
