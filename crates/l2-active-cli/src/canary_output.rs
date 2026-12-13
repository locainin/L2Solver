//! Render cryptographically verified two-interface `l2-canary` isolation results

use std::{fmt::Write as _, io::Write};

use l2_active_linux::InterfaceInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, CanaryAssessArgs, CanaryExpectation, Error, OutputFormat,
    canary_assess::CanaryAssessmentResult,
    format_mac,
    report_common::{CapturedFrameView, map_entries, stop_name},
    safe_json,
};

#[derive(Serialize)]
struct EndpointScope<'a> {
    interface: &'a str,
    mac: String,
    vlan_id: Option<u16>,
}

#[derive(Serialize)]
struct ArrivalView {
    source_mac: String,
    destination_mac: String,
    sequence: u64,
    wire_sha256: String,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct CanaryJsonReport<'a> {
    operation: &'static str,
    status: &'static str,
    outcome: &'static str,
    expected: &'static str,
    arrived: bool,
    authenticated: bool,
    run_id: String,
    destination_mac: String,
    source: EndpointScope<'a>,
    receiver: EndpointScope<'a>,
    tx_sent_bytes: u64,
    tx_status: &'static str,
    tx_close_error: Option<String>,
    rx_stop: &'static str,
    rx_close_error: Option<String>,
    rx_packets: u32,
    invalid_canary_frames: u32,
    unmatched_packets: u32,
    arrivals: Vec<ArrivalView>,
}

pub fn write(
    options: &CanaryAssessArgs,
    source_info: &InterfaceInfo,
    receive_info: &InterfaceInfo,
    result: &CanaryAssessmentResult,
    outcome: ActiveOutcome,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_label(options.expect, result.rx_report.arrived(), outcome);
    let outcome_label = match outcome {
        ActiveOutcome::Completed => "completed",
        ActiveOutcome::Incomplete => "incomplete",
        ActiveOutcome::Findings => "findings",
        ActiveOutcome::Cancelled => "cancelled",
    };
    let expected_label = match options.expect {
        CanaryExpectation::Isolated => "isolated",
        CanaryExpectation::Reachable => "reachable",
    };

    match format {
        OutputFormat::Text => write_text(
            options,
            result,
            status,
            expected_label,
            outcome_label,
            output,
        )?,
        OutputFormat::Json => write_json(
            options,
            source_info,
            receive_info,
            result,
            status,
            expected_label,
            outcome_label,
            output,
        )?,
    }
    Ok(outcome)
}

fn write_text(
    options: &CanaryAssessArgs,
    result: &CanaryAssessmentResult,
    status: &'static str,
    expected_label: &'static str,
    outcome_label: &'static str,
    output: &mut impl Write,
) -> Result<(), Error> {
    writeln!(
        output,
        "Canary assess: {} -> {}  status: {status}  expected: {expected_label}  arrived: {}  outcome: {outcome_label}",
        options.source_interface.name().escape_debug(),
        options.receive_interface.name().escape_debug(),
        result.rx_report.arrived(),
    )
    .map_err(Error::Output)?;
    writeln!(
        output,
        "Source MAC: {}  Receive MAC: {}  Destination MAC: {}  TX bytes: {}",
        format_mac(result.source_mac.bytes()),
        format_mac(result.receive_mac.bytes()),
        format_mac(result.destination_mac),
        result.tx_summary.sent_bytes(),
    )
    .map_err(Error::Output)?;
    for obs in result.rx_report.observations() {
        writeln!(
            output,
            "Verified canary arrival: src={} dst={} seq={} sha256={}",
            format_mac(obs.source_mac().bytes()),
            format_mac(obs.destination_mac()),
            obs.verified().as_canary().sequence(),
            hex_bytes(&obs.verified().wire_sha256()),
        )
        .map_err(Error::Output)?;
    }
    writeln!(
        output,
        "RX packets: {}  invalid canary frames: {}  unmatched: {}  RX stop: {}",
        result.rx_report.summary().received_packets(),
        result.rx_report.invalid_canary_frames(),
        result.rx_report.unmatched_packets(),
        stop_name(result.rx_report.summary().stop_reason()),
    )
    .map_err(Error::Output)?;
    if let Some(error) = &result.tx_close_error {
        writeln!(
            output,
            "TX helper close error: {}",
            error.to_string().escape_debug()
        )
        .map_err(Error::Output)?;
    }
    if let Some(error) = &result.rx_close_error {
        writeln!(
            output,
            "RX helper close error: {}",
            error.to_string().escape_debug()
        )
        .map_err(Error::Output)?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "JSON serializer receives precomputed labels alongside endpoint metadata"
)]
fn write_json(
    options: &CanaryAssessArgs,
    source_info: &InterfaceInfo,
    receive_info: &InterfaceInfo,
    result: &CanaryAssessmentResult,
    status: &'static str,
    expected_label: &'static str,
    outcome_label: &'static str,
    output: &mut impl Write,
) -> Result<(), Error> {
    let arrivals = map_entries(result.rx_report.observations(), |obs| {
        Ok(ArrivalView {
            source_mac: format_mac(obs.source_mac().bytes()),
            destination_mac: format_mac(obs.destination_mac()),
            sequence: obs.verified().as_canary().sequence(),
            wire_sha256: hex_bytes(&obs.verified().wire_sha256()),
            frame: CapturedFrameView::new(obs.frame())?,
        })
    })?;
    let report = CanaryJsonReport {
        operation: "canary_assess",
        status,
        outcome: outcome_label,
        expected: expected_label,
        arrived: result.rx_report.arrived(),
        authenticated: true,
        run_id: hex_bytes(result.run_id.as_bytes()),
        destination_mac: format_mac(result.destination_mac),
        source: EndpointScope {
            interface: options.source_interface.name(),
            mac: format_mac(result.source_mac.bytes()),
            vlan_id: source_info.vlan().map(l2_active_linux::VlanInfo::id),
        },
        receiver: EndpointScope {
            interface: options.receive_interface.name(),
            mac: format_mac(result.receive_mac.bytes()),
            vlan_id: receive_info.vlan().map(l2_active_linux::VlanInfo::id),
        },
        tx_sent_bytes: result.tx_summary.sent_bytes(),
        tx_status: tx_status_label(&result.tx_summary),
        tx_close_error: result.tx_close_error.as_ref().map(ToString::to_string),
        rx_stop: stop_name(result.rx_report.summary().stop_reason()),
        rx_close_error: result.rx_close_error.as_ref().map(ToString::to_string),
        rx_packets: result.rx_report.summary().received_packets(),
        invalid_canary_frames: result.rx_report.invalid_canary_frames(),
        unmatched_packets: result.rx_report.unmatched_packets(),
        arrivals,
    };
    safe_json::write_json(output, &report, serde_json::ser::CompactFormatter)
        .map_err(Error::Json)?;
    writeln!(output).map_err(Error::Output)
}

const fn tx_status_label(summary: &l2_active::RunSummary) -> &'static str {
    if summary.sent_bytes() > 0 && summary.transport_error().is_none() {
        "sent"
    } else {
        stop_name(summary.stop_reason())
    }
}

const fn status_label(
    expect: CanaryExpectation,
    arrived: bool,
    outcome: ActiveOutcome,
) -> &'static str {
    match outcome {
        ActiveOutcome::Cancelled => "cancelled",
        ActiveOutcome::Incomplete => "incomplete",
        ActiveOutcome::Completed | ActiveOutcome::Findings => match (expect, arrived) {
            (CanaryExpectation::Isolated, true) => "isolation_breach",
            (CanaryExpectation::Isolated, false) => "isolated",
            (CanaryExpectation::Reachable, true) => "reachable",
            (CanaryExpectation::Reachable, false) => "unreachable",
        },
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
