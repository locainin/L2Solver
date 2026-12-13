use std::{error::Error as StdError, io, sync::atomic::AtomicBool, time::Instant};

use clap::Parser;
use serde_json::{Value, json};

use super::{finish, start};
use crate::{
    ActiveCommand, ActiveOutcome, ArpCommand, Cli, DhcpCommand, Dot1xCommand, Error, NdpCommand,
    OutputFormat, dhcp_probe, dot1x_probe, execute, ndp_probe, probe,
};

const PROBES: [(&str, &str, Option<&str>, &[&str]); 4] = [
    (
        "arp",
        "arp_probe",
        Some("192.0.2.1"),
        &["--target", "192.0.2.1"],
    ),
    ("dhcp", "dhcp_probe", None, &[]),
    (
        "ndp",
        "ndp_probe",
        Some("2001:db8::1"),
        &["--target", "2001:db8::1"],
    ),
    (
        "dot1x",
        "dot1x_probe",
        None,
        &["--allow-eapol-start", "--dedicated-interface"],
    ),
];

fn parse_probe(protocol: &str, extra: &[&str]) -> Result<Cli, Box<dyn StdError>> {
    Ok(Cli::try_parse_from(
        [
            "l2solver-active",
            protocol,
            "probe",
            "--interface",
            "l2s-no-test",
            "--timeout-ms",
            "500",
        ]
        .into_iter()
        .chain(extra.iter().copied()),
    )?)
}

fn run_expired_probe(
    command: &ActiveCommand,
    output: &mut Vec<u8>,
) -> Result<ActiveOutcome, Box<dyn StdError>> {
    let cancelled = AtomicBool::new(false);
    let now = Instant::now();
    let outcome = match command {
        ActiveCommand::Arp {
            command: ArpCommand::Probe(args),
        } => {
            let (limits, _) = start(&args.session)?;
            probe::run_until(args, limits, now, OutputFormat::Json, &cancelled, output)?
        }
        ActiveCommand::Dhcp {
            command: DhcpCommand::Probe(args),
        } => {
            let (limits, _) = start(&args.session)?;
            dhcp_probe::run_until(args, limits, now, OutputFormat::Json, &cancelled, output)?
        }
        ActiveCommand::Ndp {
            command: NdpCommand::Probe(args),
        } => {
            let (limits, _) = start(&args.session)?;
            ndp_probe::run_until(args, limits, now, OutputFormat::Json, &cancelled, output)?
        }
        ActiveCommand::Dot1x {
            command: Dot1xCommand::Probe(args),
        } => {
            let (limits, _) = start(&args.session)?;
            dot1x_probe::run_until(args, limits, now, OutputFormat::Json, &cancelled, output)?
        }
        _ => return Err("expected a probe".into()),
    };
    Ok(outcome)
}

#[test]
fn probe_budget_precedes_lookup() -> Result<(), Box<dyn StdError>> {
    for (protocol, _, _, args) in PROBES {
        let mut cli = parse_probe(protocol, args)?;
        // Embedded callers can bypass clap's bounds on the shared timeout
        let session = match &mut cli.active.command {
            ActiveCommand::Arp {
                command: ArpCommand::Probe(args),
            } => &mut args.session,
            ActiveCommand::Dhcp {
                command: DhcpCommand::Probe(args),
            } => &mut args.session,
            ActiveCommand::Ndp {
                command: NdpCommand::Probe(args),
            } => &mut args.session,
            ActiveCommand::Dot1x {
                command: Dot1xCommand::Probe(args),
            } => &mut args.session,
            _ => return Err("expected a probe".into()),
        };
        session.timeout_ms = 0;
        let result = execute(&cli.active, &AtomicBool::new(false), &mut Vec::new());
        assert!(
            matches!(
                result,
                Err(Error::Plan(l2_active::PlanError::InvalidTimeout))
            ),
            "{protocol} should reject the budget before discovery, got {result:?}"
        );
    }
    Ok(())
}

#[test]
fn probe_discovery_timeout_precedes_missing_interface() -> Result<(), Box<dyn StdError>> {
    // An already-expired window with a valid timeout must beat the missing interface without opening a helper
    for (protocol, operation, target, args) in PROBES {
        let cli = parse_probe(protocol, args)?;
        let mut output = Vec::new();
        let outcome = run_expired_probe(&cli.active.command, &mut output)?;
        assert_eq!(outcome, ActiveOutcome::Incomplete, "{protocol}");
        let report: Value = serde_json::from_slice(&output)?;
        for (pointer, expected) in [
            ("/operation", json!(operation)),
            ("/status", json!("inconclusive")),
            ("/completion", json!("incomplete")),
            ("/stop_reason", json!("discovery_timeout")),
            ("/stage", json!("preflight")),
            ("/scope/interface", json!("l2s-no-test")),
            ("/cleanup/state", json!("not_started")),
            ("/tx/attempted", json!(false)),
        ] {
            assert_eq!(
                report.pointer(pointer),
                Some(&expected),
                "{protocol} {pointer}"
            );
        }
        assert_eq!(
            report.pointer("/scope/target").and_then(Value::as_str),
            target,
            "{protocol} /scope/target"
        );
    }
    Ok(())
}

#[test]
fn unconfirmed_close_keeps_an_already_collected_report() -> Result<(), Box<dyn StdError>> {
    let (report, close) = finish(Ok(42), Err(io::Error::other("close missing")))?;
    assert_eq!(report, 42);
    assert_eq!(
        close.as_ref().map(ToString::to_string).as_deref(),
        Some("close missing")
    );
    Ok(())
}

#[test]
fn preparation_and_cleanup_failures_are_both_retained() -> Result<(), Box<dyn StdError>> {
    let result = finish::<()>(
        Err(l2_active::RunError::Allocation),
        Err(io::Error::other("close missing")),
    );
    let Err(Error::Cleanup { preparation, close }) = result else {
        return Err("expected combined failure".into());
    };
    assert_eq!(preparation, l2_active::RunError::Allocation);
    assert_eq!(close.to_string(), "close missing");
    Ok(())
}

#[test]
fn confirmed_close_keeps_the_preparation_failure() {
    let result = finish::<()>(Err(l2_active::RunError::DeadlineOverflow), Ok(()));
    assert!(matches!(
        result,
        Err(Error::Run(l2_active::RunError::DeadlineOverflow))
    ));
}
