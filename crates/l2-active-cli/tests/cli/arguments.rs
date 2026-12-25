use std::{error::Error, process::Command};

use clap::Parser;
use l2_active_cli::{ActiveCommand, ArpCommand, Cli, OutputFormat};

fn run(arguments: &[&str]) -> Result<std::process::Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver-active"))
        .args(arguments)
        .output()?)
}

fn parse_err(arguments: &[&str]) -> Result<String, Box<dyn Error>> {
    let args = std::iter::once("l2solver-active").chain(arguments.iter().copied());
    match Cli::try_parse_from(args) {
        Ok(_) => Err(format!("expected parse failure for {arguments:?}").into()),
        Err(error) => Ok(error.to_string()),
    }
}

#[test]
fn binary_smoke_help_and_exit_two_rejection() -> Result<(), Box<dyn Error>> {
    let help_output = run(&["--help"])?;
    assert!(help_output.status.success());
    let help = String::from_utf8(help_output.stdout)?;
    for protocol in [
        "capabilities",
        "arp",
        "dhcp",
        "ndp",
        "stp",
        "discovery",
        "dot1x",
    ] {
        assert!(help.contains(protocol), "{help}");
    }

    let missing_interface = run(&["capabilities"])?;
    let error = String::from_utf8(missing_interface.stderr)?;
    assert_eq!(missing_interface.status.code(), Some(2));
    assert!(error.contains("--interface"), "{error}");
    Ok(())
}

#[test]
fn session_help_includes_discovery() -> Result<(), Box<dyn Error>> {
    let help = parse_err(&["arp", "probe", "--help"])?;
    assert!(help.contains("interface discovery"), "{help}");
    assert!(help.contains("helper startup"), "{help}");
    Ok(())
}

#[test]
fn rejects_missing_and_invalid_cli_arguments_before_execution() -> Result<(), Box<dyn Error>> {
    let cases: &[(&[&str], &str)] = &[
        (&["capabilities"], "--interface"),
        (&["arp", "probe", "--target", "192.0.2.10"], "--interface"),
        (&["arp", "probe", "--interface", "test0"], "--target"),
        (
            &[
                "arp",
                "probe",
                "--interface",
                "test0",
                "--target",
                "224.0.0.1",
            ],
            "target",
        ),
        (
            &[
                "arp",
                "probe",
                "--interface",
                "test0",
                "--target",
                "192.0.2.10",
                "--timeout-ms",
                "0",
            ],
            "timeout",
        ),
        (&["capabilities", "--interface", "bad/name"], "interface"),
    ];
    for &(arguments, expected) in cases {
        let error = parse_err(arguments)?;
        assert!(
            error.contains(expected),
            "expected {expected:?} in error for {arguments:?}: {error}"
        );
    }

    for mac in ["02:00:00:00:00", "01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff"] {
        let error = parse_err(&[
            "arp",
            "probe",
            "--interface",
            "test0",
            "--target",
            "192.0.2.10",
            "--expected-mac",
            mac,
        ])?;
        assert!(error.contains("expected-mac"), "MAC {mac}: {error}");
    }
    Ok(())
}

#[test]
fn explicit_probe_scope_and_finite_limits_parse_without_opening_a_network_interface()
-> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "arp",
        "probe",
        "--interface",
        "eth0",
        "--target",
        "192.0.2.10",
        "--source-ip",
        "192.0.2.2",
        "--timeout-ms",
        "250",
        "--max-received-packets",
        "12",
        "--max-received-bytes",
        "8192",
        "--helper",
        "tools/active-helper",
        "--format",
        "json",
    ])?;
    assert_eq!(parsed.active.format, OutputFormat::Json);
    let ActiveCommand::Arp {
        command: ArpCommand::Probe(probe),
    } = parsed.active.command
    else {
        return Err("expected ARP probe".into());
    };
    assert_eq!(probe.scope.interface.name(), "eth0");
    assert_eq!(probe.target.to_string(), "192.0.2.10");
    assert_eq!(
        probe.source_ip.map(|address| address.to_string()),
        Some("192.0.2.2".into())
    );
    assert_eq!(probe.scope.session.timeout_ms, 250);
    assert_eq!(probe.scope.session.max_received_packets, 12);
    assert_eq!(probe.scope.session.max_received_bytes, 8192);
    assert_eq!(
        probe.scope.session.helper.as_deref(),
        Some(std::path::Path::new("tools/active-helper"))
    );
    Ok(())
}

#[test]
fn arp_session_defaults_and_budget_boundaries_remain_unchanged() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "arp",
        "probe",
        "--interface",
        "test0",
        "--target",
        "192.0.2.10",
    ])?;
    let ActiveCommand::Arp {
        command: ArpCommand::Probe(probe),
    } = parsed.active.command
    else {
        return Err("expected ARP probe".into());
    };
    assert_eq!(probe.scope.session.timeout_ms, 2_000);
    assert_eq!(probe.scope.session.max_received_packets, 2_048);
    assert_eq!(probe.scope.session.max_received_bytes, 8_388_608);
    assert!(probe.scope.session.helper.is_none());
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "arp",
            "probe",
            "--interface",
            "test0",
            "--target",
            "192.0.2.10",
            "--timeout-ms",
            "30000",
            "--max-received-packets",
            "4096",
            "--max-received-bytes",
            "16777216",
        ])
        .is_ok()
    );
    for (flag, value) in [
        ("--timeout-ms", "0"),
        ("--timeout-ms", "30001"),
        ("--max-received-packets", "0"),
        ("--max-received-packets", "4097"),
        ("--max-received-bytes", "0"),
        ("--max-received-bytes", "16777217"),
    ] {
        assert!(
            Cli::try_parse_from([
                "l2solver-active",
                "arp",
                "probe",
                "--interface",
                "test0",
                "--target",
                "192.0.2.10",
                flag,
                value,
            ])
            .is_err()
        );
    }
    Ok(())
}
