use std::time::Duration;

use clap::Parser;

use super::*;

#[derive(Parser)]
struct TestCli {
    #[command(subcommand)]
    command: crate::ActiveCommand,
}

fn relay_args() -> Result<Dot1xRelayArgs, Box<dyn std::error::Error>> {
    let parsed = TestCli::try_parse_from([
        "active",
        "dot1x",
        "relay",
        "--authenticator-interface",
        "eth0",
        "--supplicant-interface",
        "eth1",
        "--allow-eap-relay",
        "--dedicated-interfaces",
    ])?;
    let crate::ActiveCommand::Dot1x {
        command: crate::Dot1xCommand::Relay(args),
    } = parsed.command
    else {
        return Err("expected dot1x relay args".into());
    };
    Ok(*args)
}

#[test]
fn cancellation_takes_precedence_over_bidirectional_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let args = relay_args()?;
    let mut totals = PhaseTotals::new(&AtomicBool::new(true));
    totals.received_packets = 2;
    totals.received_bytes = 120;
    let mut output = Vec::new();
    let outcome = write_result(
        &args,
        Vec::new(),
        &totals,
        true,
        None,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Cancelled);
    let json: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        json.get("completion").and_then(serde_json::Value::as_str),
        Some("cancelled")
    );

    let mut degraded_totals = PhaseTotals::new(&AtomicBool::new(false));
    degraded_totals.received_packets = 2;
    degraded_totals.received_bytes = 120;
    degraded_totals.capture_loss = Some(3);
    degraded_totals.phase_errors = 1;
    let mut degraded_output = Vec::new();
    let degraded = write_result(
        &args,
        Vec::new(),
        &degraded_totals,
        true,
        None,
        OutputFormat::Json,
        &mut degraded_output,
    )?;
    assert_eq!(degraded, ActiveOutcome::Incomplete);
    let degraded_json: serde_json::Value = serde_json::from_slice(&degraded_output)?;
    assert_eq!(
        degraded_json
            .get("completion")
            .and_then(serde_json::Value::as_str),
        Some("incomplete")
    );
    assert_eq!(
        degraded_json
            .get("capture_loss")
            .and_then(serde_json::Value::as_u64),
        Some(3)
    );
    assert_eq!(
        degraded_json
            .get("phase_errors")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    Ok(())
}

#[test]
fn unavailable_capture_loss_serializes_as_null_and_marks_incomplete()
-> Result<(), Box<dyn std::error::Error>> {
    let args = relay_args()?;
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let monitor = monitor(
        false,
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        RelayDestination::PaeGroup,
        limits,
        RelayExpectation::Authenticator {
            source: None,
            terminal_identifier: None,
        },
    );
    let mut link = crate::test_support::Link::new(Vec::new(), None)?;
    let report = monitor.run_until(
        &mut link,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_millis(50),
    )?;
    let mut totals = PhaseTotals::new(&AtomicBool::new(false));
    totals.record(report.summary(), PhaseKind::Receive);
    assert_eq!(totals.capture_loss, None);
    assert_eq!(totals.phase_errors, 1);

    let mut output = Vec::new();
    let outcome = write_result(
        &args,
        Vec::new(),
        &totals,
        true,
        None,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    let json: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(json.get("capture_loss"), Some(&serde_json::Value::Null));
    Ok(())
}

#[test]
fn failed_send_phase_increments_phase_errors_and_prevents_false_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let args = relay_args()?;
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let probe = Dot1xRelayProbe::from_eap(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        RelayDestination::PaeGroup,
        1,
        &[1, 1, 0, 5, 1],
        limits,
    )?;
    let mut link = crate::test_support::Link::new(Vec::new(), Some(0))?;
    link.send_error = Some(io::ErrorKind::TimedOut);
    let summary = probe.run_until(
        &mut link,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_millis(50),
    )?;
    assert_eq!(summary.sent_packets(), 0);

    let mut totals = PhaseTotals::new(&AtomicBool::new(false));
    totals.record(&summary, PhaseKind::Send);
    assert_eq!(totals.phase_errors, 1);

    let mut output = Vec::new();
    let outcome = write_result(
        &args,
        Vec::new(),
        &totals,
        true,
        None,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    Ok(())
}

#[test]
fn preflight_cancellation_stops_before_discovery_with_cancelled_outcome()
-> Result<(), Box<dyn std::error::Error>> {
    let args = relay_args()?;
    let mut output = Vec::new();
    let outcome = super::super::run(
        &args,
        OutputFormat::Json,
        &AtomicBool::new(true),
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Cancelled);
    let json: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        json.get("operation").and_then(serde_json::Value::as_str),
        Some("dot1x_relay")
    );
    assert_eq!(
        json.get("stop_reason").and_then(serde_json::Value::as_str),
        Some("cancelled")
    );
    Ok(())
}
