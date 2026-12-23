use std::{
    error::Error as StdError,
    io,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use clap::Parser;
use l2_active::{Limits, PlanError};
use serde_json::{Value, json};

use super::{finish, helper, remaining_limits, start};
use crate::{
    ActiveCommand, ActiveOutcome, ArpCommand, Cli, DhcpCommand, Dot1xCommand, Error, NdpCommand,
    OutputFormat, SessionArgs, dhcp_probe, dot1x_probe, execute, ndp_probe, probe,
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

#[test]
fn confirmed_close_returns_report_with_no_cleanup_error() -> Result<(), Box<dyn StdError>> {
    let (report, close) = finish(Ok(7), Ok(()))?;
    assert_eq!(report, 7);
    assert!(close.is_none());
    Ok(())
}

#[test]
fn start_validates_all_session_bounds_and_computes_deadline() -> Result<(), Box<dyn StdError>> {
    let before = Instant::now();
    let valid = SessionArgs {
        helper: None,
        timeout_ms: 250,
        max_received_packets: 16,
        max_received_bytes: 4_096,
    };
    let (limits, deadline) = start(&valid)?;
    assert_eq!(limits.timeout(), Duration::from_millis(250));
    assert_eq!(limits.max_received_packets(), 16);
    assert_eq!(limits.max_received_bytes(), 4_096);
    assert!(deadline >= before + Duration::from_millis(250));

    let invalid_cases = [
        (0, 16, 4_096, PlanError::InvalidTimeout),
        (30_001, 16, 4_096, PlanError::InvalidTimeout),
        (250, 0, 4_096, PlanError::InvalidPacketLimit),
        (
            250,
            l2_active::MAX_RECEIVED_PACKETS + 1,
            4_096,
            PlanError::InvalidPacketLimit,
        ),
        (250, 16, 0, PlanError::InvalidByteLimit),
        (
            250,
            16,
            l2_active::MAX_RECEIVED_BYTES + 1,
            PlanError::InvalidByteLimit,
        ),
    ];
    for (timeout_ms, max_received_packets, max_received_bytes, expected) in invalid_cases {
        let options = SessionArgs {
            helper: None,
            timeout_ms,
            max_received_packets,
            max_received_bytes,
        };
        let Err(Error::Plan(actual)) = start(&options) else {
            return Err(format!("expected PlanError::{expected:?}").into());
        };
        assert_eq!(
            std::mem::discriminant(&actual),
            std::mem::discriminant(&expected),
            "got {actual:?}, expected {expected:?}"
        );
    }
    Ok(())
}

#[test]
fn helper_preserves_explicit_path_and_defaults_beside_current_exe() -> Result<(), Box<dyn StdError>>
{
    let explicit = Path::new("/opt/l2solver/custom-helper");
    assert_eq!(helper(Some(explicit))?, explicit);

    let default_helper = helper(None)?;
    assert_eq!(
        default_helper.file_name().and_then(std::ffi::OsStr::to_str),
        Some("l2solver-active-helper")
    );
    assert_eq!(default_helper.parent(), std::env::current_exe()?.parent());
    Ok(())
}

#[test]
fn remaining_limits_subtracts_usage_clamps_timeout_and_stops_when_exhausted()
-> Result<(), Box<dyn StdError>> {
    let limits = Limits::new(Duration::from_millis(500), 10, 1_000)?;
    let now = Instant::now();

    // Remaining time beyond limits.timeout() clamps to limits.timeout()
    let reduced = remaining_limits(limits, now + Duration::from_secs(5), 3, 250)?
        .ok_or("expected remaining limits")?;
    assert_eq!(reduced.timeout(), Duration::from_millis(500));
    assert_eq!(reduced.max_received_packets(), 7);
    assert_eq!(reduced.max_received_bytes(), 750);

    // Sub-millisecond nonzero remaining time clamps to 1ms instead of failing with InvalidTimeout
    let sub_ms = remaining_limits(limits, Instant::now() + Duration::from_micros(900), 0, 0)?;
    if let Some(clamped) = sub_ms {
        assert_eq!(clamped.timeout(), Duration::from_millis(1));
    }

    // Expired deadline, exhausted packets/bytes, and overdrawn counters return Ok(None)
    assert!(remaining_limits(limits, now, 0, 0)?.is_none());
    let future = Instant::now() + Duration::from_secs(2);
    for (used_packets, used_bytes) in [(10, 0), (11, 0), (0, 1_000), (0, 1_001)] {
        assert!(
            remaining_limits(limits, future, used_packets, used_bytes)?.is_none(),
            "expected exhaustion for packets={used_packets}, bytes={used_bytes}"
        );
    }
    Ok(())
}
