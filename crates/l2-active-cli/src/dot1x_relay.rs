//! Coordinate a finite EAP-only relay across two dedicated interfaces

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use l2_active::{
    Limits,
    dot1x::{
        Dot1xRelayFrame, Dot1xRelayMonitor, Dot1xRelayProbe, RelayDestination, RelayExpectation,
    },
};
use l2_onpath::MacAddress;
use serde::Serialize;

use crate::{ActiveOutcome, Dot1xRelayArgs, Error, MacText, OutputFormat, session_options};

const LIMITATION: &str = "Relayed EAP frames are unauthenticated protocol messages; preserving a captured peer MAC does not prove endpoint acceptance, kernel send acceptance does not prove peer receipt, successful authentication, authorization, or port-state change, and terminal EAP Success/Failure is reported only as a correlated observed claim";

#[derive(Clone, Copy)]
enum Direction {
    AuthenticatorToSupplicant,
    SupplicantToAuthenticator,
}

#[derive(Serialize)]
struct RelayEntry {
    direction: &'static str,
    ingress_source: MacText,
    egress_source: MacText,
    destination: MacText,
    eap_code: &'static str,
    identifier: u8,
    eap_type: Option<u8>,
    accepted_bytes: usize,
}

#[derive(Serialize)]
struct RelayResult<'a> {
    operation: &'static str,
    status: &'static str,
    completion: &'static str,
    authenticator_interface: &'a str,
    supplicant_interface: &'a str,
    relay_limit: u8,
    identity_mode: &'static str,
    relayed_frames: usize,
    bidirectional: bool,
    terminal_code: Option<&'static str>,
    rejected_frames: u32,
    received_packets: u32,
    received_bytes: u64,
    capture_loss: u64,
    phase_errors: u32,
    cleanup_errors: u32,
    entries: Vec<RelayEntry>,
    limitation: &'static str,
}

#[expect(
    clippy::too_many_lines,
    reason = "the two-link relay keeps alternating state, budgets, helper lifetime, and evidence in one auditable transaction"
)]
pub fn run(
    options: &Dot1xRelayArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    validate_scope(options)?;
    let helper = session_options::helper(options.session.helper.as_deref())?;
    let (limits, deadline) = session_options::start(&options.session)?;
    let auth_info =
        l2_active_linux::discover_until(&options.authenticator_interface, deadline, cancelled)
            .map_err(Error::Discovery)?;
    let supp_info =
        l2_active_linux::discover_until(&options.supplicant_interface, deadline, cancelled)
            .map_err(Error::Discovery)?;
    validate_endpoints(&auth_info, &supp_info)?;

    let auth_local = MacAddress::new(auth_info.mac()).map_err(Error::Address)?;
    let supp_local = MacAddress::new(supp_info.mac()).map_err(Error::Address)?;
    let mut direction = Direction::AuthenticatorToSupplicant;
    let mut auth_peer = None;
    let mut supp_peer = None;
    let mut expected_identifier = None;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(usize::from(options.max_relay_frames))
        .map_err(|_| Error::Allocation)?;
    let mut rejected = 0_u32;
    let mut received_packets = 0_u32;
    let mut received_bytes = 0_u64;
    let mut capture_loss = 0_u64;
    let mut phase_errors = 0_u32;
    let mut cleanup_errors = 0_u32;
    let mut saw_request = false;
    let mut saw_response = false;
    let mut terminal = None;
    let mut was_cancelled = cancelled.load(Ordering::Acquire);

    // Arm the authenticator-side capture before any relay transmission. Later
    // receive windows reuse the already-open sender socket, eliminating gaps
    // where a fast peer response could otherwise arrive between helpers.
    let Some(initial_limits) = remaining_limits(limits, deadline, 0, 0)? else {
        return write_result(
            options,
            entries,
            RelayTotals {
                rejected,
                received_packets,
                received_bytes,
                capture_loss,
                phase_errors,
                cleanup_errors,
                bidirectional: false,
                terminal,
                cancelled: was_cancelled || cancelled.load(Ordering::Acquire),
            },
            format,
            output,
        );
    };
    let initial_monitor = monitor(
        options.transparent_peer_identities,
        supp_local,
        RelayDestination::PaeGroup,
        initial_limits,
        RelayExpectation::Authenticator {
            source: None,
            terminal_identifier: None,
        },
    );
    let mut listener = l2_active_linux::HelperLink::open_dot1x_relay_listener(
        &helper,
        &options.authenticator_interface,
        &auth_info,
        initial_limits,
        deadline,
        cancelled,
    )
    .map_err(Error::Helper)?;
    let listener_deadline = listener.deadline();
    let initial_result = initial_monitor.run_until(&mut listener, cancelled, listener_deadline);
    cleanup_errors = cleanup_errors.saturating_add(u32::from(listener.close().is_err()));
    let initial = initial_result.map_err(Error::Run)?;
    rejected = rejected.saturating_add(initial.rejected_frames());
    received_packets = received_packets.saturating_add(initial.summary().received_packets());
    received_bytes = received_bytes.saturating_add(initial.summary().received_bytes());
    record_phase_quality(
        initial.summary(),
        true,
        &mut capture_loss,
        &mut phase_errors,
    );
    was_cancelled |= initial.summary().stop_reason() == l2_active::StopReason::Cancelled
        || cancelled.load(Ordering::Acquire);
    let mut current_relay = initial.into_relay();

    while entries.len() < usize::from(options.max_relay_frames)
        && !cancelled.load(Ordering::Acquire)
        && Instant::now() < deadline
    {
        let Some(relay) = current_relay.take() else {
            break;
        };
        let Some(phase_limits) =
            remaining_limits(limits, deadline, received_packets, received_bytes)?
        else {
            break;
        };
        if !valid_transition(direction, &relay, expected_identifier) {
            rejected = rejected.saturating_add(1);
            break;
        }
        match direction {
            Direction::AuthenticatorToSupplicant => {
                auth_peer.get_or_insert_with(|| relay.ingress_source());
                expected_identifier = Some(relay.identifier());
            }
            Direction::SupplicantToAuthenticator => {
                supp_peer.get_or_insert_with(|| relay.ingress_source());
                expected_identifier = Some(relay.identifier());
            }
        }
        let (egress_selector, egress_info) = match direction {
            Direction::AuthenticatorToSupplicant => (&options.supplicant_interface, &supp_info),
            Direction::SupplicantToAuthenticator => (&options.authenticator_interface, &auth_info),
        };
        let plan = if relay.is_transparent() {
            Dot1xRelayProbe::from_eap_transparent(
                relay.ingress_source(),
                relay.destination(),
                relay.version(),
                relay.eap(),
                phase_limits,
            )
        } else {
            Dot1xRelayProbe::from_eap(
                relay.ingress_source(),
                relay.egress_source(),
                relay.destination(),
                relay.version(),
                relay.eap(),
                phase_limits,
            )
        }
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        let mut sender = l2_active_linux::HelperLink::open_dot1x_relay(
            &helper,
            egress_selector,
            egress_info,
            &plan,
            options.dedicated_interfaces,
            deadline,
            cancelled,
        )
        .map_err(Error::Helper)?;
        let sender_deadline = sender.deadline();
        let send_result = plan.run_until(&mut sender, cancelled, sender_deadline);
        let summary = match send_result {
            Ok(summary) => summary,
            Err(error) => {
                let _ = sender.close();
                return Err(Error::Run(error));
            }
        };
        record_phase_quality(&summary, false, &mut capture_loss, &mut phase_errors);
        was_cancelled |= summary.stop_reason() == l2_active::StopReason::Cancelled
            || cancelled.load(Ordering::Acquire);
        if summary.sent_packets() != 1 {
            cleanup_errors = cleanup_errors.saturating_add(u32::from(sender.close().is_err()));
            break;
        }
        if let Some(usage) = summary.pre_send_usage() {
            received_packets = received_packets.saturating_add(usage.packets());
            received_bytes = received_bytes.saturating_add(usage.bytes());
        }
        match relay.eap_code() {
            1 => saw_request = true,
            2 => saw_response = true,
            3 => terminal = Some("success"),
            4 => terminal = Some("failure"),
            _ => {}
        }
        entries.push(entry(direction, &relay));
        if terminal.is_some() {
            cleanup_errors = cleanup_errors.saturating_add(u32::from(sender.close().is_err()));
            break;
        }
        let (next_direction, next_egress, next_destination) = match direction {
            Direction::AuthenticatorToSupplicant => (
                Direction::SupplicantToAuthenticator,
                auth_local,
                RelayDestination::Unicast(auth_peer.ok_or_else(|| {
                    Error::Scope(io::Error::other("missing authenticator relay identity"))
                })?),
            ),
            Direction::SupplicantToAuthenticator => (
                Direction::AuthenticatorToSupplicant,
                supp_local,
                RelayDestination::Unicast(supp_peer.ok_or_else(|| {
                    Error::Scope(io::Error::other("missing supplicant relay identity"))
                })?),
            ),
        };
        let Some(next_limits) =
            remaining_limits(limits, deadline, received_packets, received_bytes)?
        else {
            cleanup_errors = cleanup_errors.saturating_add(u32::from(sender.close().is_err()));
            break;
        };
        let expectation = match next_direction {
            Direction::AuthenticatorToSupplicant => RelayExpectation::Authenticator {
                source: auth_peer,
                terminal_identifier: expected_identifier,
            },
            Direction::SupplicantToAuthenticator => RelayExpectation::Supplicant {
                source: supp_peer,
                request_identifier: expected_identifier.ok_or_else(|| {
                    Error::Scope(io::Error::other("missing EAP request identifier"))
                })?,
            },
        };
        let next_monitor = monitor(
            options.transparent_peer_identities,
            next_egress,
            next_destination,
            next_limits,
            expectation,
        );
        let capture_result = next_monitor.run_until(&mut sender, cancelled, sender_deadline);
        cleanup_errors = cleanup_errors.saturating_add(u32::from(sender.close().is_err()));
        let capture = capture_result.map_err(Error::Run)?;
        rejected = rejected.saturating_add(capture.rejected_frames());
        received_packets = received_packets.saturating_add(capture.summary().received_packets());
        received_bytes = received_bytes.saturating_add(capture.summary().received_bytes());
        record_phase_quality(
            capture.summary(),
            true,
            &mut capture_loss,
            &mut phase_errors,
        );
        was_cancelled |= capture.summary().stop_reason() == l2_active::StopReason::Cancelled
            || cancelled.load(Ordering::Acquire);
        current_relay = capture.into_relay();
        direction = next_direction;
    }
    was_cancelled |= cancelled.load(Ordering::Acquire);
    write_result(
        options,
        entries,
        RelayTotals {
            rejected,
            received_packets,
            received_bytes,
            capture_loss,
            phase_errors,
            cleanup_errors,
            bidirectional: saw_request && saw_response,
            terminal,
            cancelled: was_cancelled,
        },
        format,
        output,
    )
}

fn validate_scope(options: &Dot1xRelayArgs) -> Result<(), Error> {
    if !options.allow_eap_relay || !options.dedicated_interfaces {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "802.1X relay requires explicit acknowledgement and two dedicated interfaces",
        )));
    }
    if options.authenticator_interface == options.supplicant_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authenticator and supplicant interfaces must be distinct",
        )));
    }
    Ok(())
}

fn validate_endpoints(
    auth: &l2_active_linux::InterfaceInfo,
    supp: &l2_active_linux::InterfaceInfo,
) -> Result<(), Error> {
    if auth.identity() == supp.identity() || auth.mac() == supp.mac() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relay selectors must resolve to distinct Ethernet interfaces",
        )));
    }
    if auth.vlan().is_some() || supp.vlan().is_some() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::Unsupported,
            "802.1X relay requires physical non-VLAN interfaces",
        )));
    }
    Ok(())
}

fn remaining_limits(
    limits: Limits,
    deadline: Instant,
    used_packets: u32,
    used_bytes: u64,
) -> Result<Option<Limits>, Error> {
    let packets = limits.max_received_packets().saturating_sub(used_packets);
    let bytes = limits.max_received_bytes().saturating_sub(used_bytes);
    let timeout = deadline.saturating_duration_since(Instant::now());
    if packets == 0 || bytes == 0 || timeout.is_zero() {
        return Ok(None);
    }
    Limits::new(timeout, packets, bytes)
        .map(Some)
        .map_err(Error::Plan)
}

fn valid_transition(
    direction: Direction,
    relay: &Dot1xRelayFrame,
    expected_identifier: Option<u8>,
) -> bool {
    match direction {
        Direction::AuthenticatorToSupplicant => {
            relay.eap_code() == 1
                || (matches!(relay.eap_code(), 3 | 4)
                    && expected_identifier == Some(relay.identifier()))
        }
        Direction::SupplicantToAuthenticator => {
            relay.eap_code() == 2 && expected_identifier == Some(relay.identifier())
        }
    }
}

const fn monitor(
    transparent: bool,
    interface_source: MacAddress,
    destination: RelayDestination,
    limits: Limits,
    expectation: RelayExpectation,
) -> Dot1xRelayMonitor {
    if transparent {
        Dot1xRelayMonitor::transparent(interface_source, destination, limits)
    } else {
        Dot1xRelayMonitor::new(interface_source, destination, limits)
    }
    .with_expectation(expectation)
}

fn entry(direction: Direction, relay: &Dot1xRelayFrame) -> RelayEntry {
    RelayEntry {
        direction: match direction {
            Direction::AuthenticatorToSupplicant => "authenticator_to_supplicant",
            Direction::SupplicantToAuthenticator => "supplicant_to_authenticator",
        },
        ingress_source: MacText(relay.ingress_source().bytes()),
        egress_source: MacText(relay.egress_source().bytes()),
        destination: MacText(match relay.destination() {
            RelayDestination::PaeGroup => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03],
            RelayDestination::Unicast(mac) => mac.bytes(),
        }),
        eap_code: match relay.eap_code() {
            1 => "request",
            2 => "response",
            3 => "success",
            4 => "failure",
            _ => "invalid",
        },
        identifier: relay.identifier(),
        eap_type: relay.eap_type(),
        accepted_bytes: relay.frame().len(),
    }
}

fn record_phase_quality(
    summary: &l2_active::RunSummary,
    receive_phase: bool,
    capture_loss: &mut u64,
    phase_errors: &mut u32,
) {
    if let Some(loss) = summary.capture_loss() {
        *capture_loss = capture_loss.saturating_add(loss);
    }
    let degraded = if receive_phase {
        crate::report_common::has_errors(summary)
            || summary.capture_loss() != Some(0)
            || summary.capture_backlog() != Some(false)
            || summary.truncated_packets() != 0
            || summary.unscoped_packets() != 0
            || !matches!(
                summary.stop_reason(),
                l2_active::StopReason::Deadline
                    | l2_active::StopReason::ObservationLimit
                    | l2_active::StopReason::Cancelled
            )
    } else {
        crate::report_common::has_errors(summary)
            || summary.total_received_packets().is_none()
            || summary.total_received_bytes().is_none()
            || !matches!(
                summary.stop_reason(),
                l2_active::StopReason::Deadline | l2_active::StopReason::Cancelled
            )
    };
    if degraded {
        *phase_errors = phase_errors.saturating_add(1);
    }
}

#[derive(Clone, Copy)]
struct RelayTotals {
    rejected: u32,
    received_packets: u32,
    received_bytes: u64,
    capture_loss: u64,
    phase_errors: u32,
    cleanup_errors: u32,
    bidirectional: bool,
    terminal: Option<&'static str>,
    cancelled: bool,
}

fn write_result(
    options: &Dot1xRelayArgs,
    entries: Vec<RelayEntry>,
    totals: RelayTotals,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let outcome = if totals.cancelled {
        ActiveOutcome::Cancelled
    } else if totals.bidirectional && totals.cleanup_errors == 0 && totals.phase_errors == 0 {
        ActiveOutcome::Completed
    } else {
        ActiveOutcome::Incomplete
    };
    let status = if totals.terminal.is_some() && totals.bidirectional {
        "terminal_eap_relayed"
    } else if totals.bidirectional {
        "bidirectional_eap_relayed"
    } else if entries.is_empty() {
        "inconclusive"
    } else {
        "partial_relay"
    };
    let result = RelayResult {
        operation: "dot1x_relay",
        status,
        completion: match outcome {
            ActiveOutcome::Completed => "complete",
            ActiveOutcome::Cancelled => "cancelled",
            ActiveOutcome::Incomplete | ActiveOutcome::Findings => "incomplete",
        },
        authenticator_interface: options.authenticator_interface.name(),
        supplicant_interface: options.supplicant_interface.name(),
        relay_limit: options.max_relay_frames,
        identity_mode: if options.transparent_peer_identities {
            "transparent_peer"
        } else {
            "interface"
        },
        relayed_frames: entries.len(),
        bidirectional: totals.bidirectional,
        terminal_code: totals.terminal,
        rejected_frames: totals.rejected,
        received_packets: totals.received_packets,
        received_bytes: totals.received_bytes,
        capture_loss: totals.capture_loss,
        phase_errors: totals.phase_errors,
        cleanup_errors: totals.cleanup_errors,
        entries,
        limitation: LIMITATION,
    };
    match format {
        OutputFormat::Json => {
            serde_json::to_writer(&mut *output, &result).map_err(Error::Json)?;
            writeln!(output).map_err(Error::Output)?;
        }
        OutputFormat::Text => write_text_result(&result, output)?,
    }
    Ok(outcome)
}

fn write_text_result(result: &RelayResult<'_>, output: &mut impl Write) -> Result<(), Error> {
    writeln!(
        output,
        "802.1X relay: {}  completion: {}  relayed: {}  bidirectional: {}  identity: {}",
        result.status,
        result.completion,
        result.relayed_frames,
        result.bidirectional,
        result.identity_mode,
    )
    .map_err(Error::Output)?;
    if result.phase_errors > 0 || result.capture_loss > 0 || result.cleanup_errors > 0 {
        writeln!(
            output,
            "Diagnostics: phase_errors {}  capture_loss {}  cleanup_errors {}",
            result.phase_errors, result.capture_loss, result.cleanup_errors,
        )
        .map_err(Error::Output)?;
    }
    for item in &result.entries {
        writeln!(
            output,
            "{}: {} id {} type {:?}  {} -> {}",
            item.direction,
            item.eap_code,
            item.identifier,
            item.eap_type,
            item.ingress_source,
            item.destination,
        )
        .map_err(Error::Output)?;
    }
    writeln!(output, "{LIMITATION}").map_err(Error::Output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: crate::ActiveCommand,
    }

    #[test]
    fn cancellation_takes_precedence_over_bidirectional_completion()
    -> Result<(), Box<dyn std::error::Error>> {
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
        let mut output = Vec::new();
        let outcome = write_result(
            &args,
            Vec::new(),
            RelayTotals {
                rejected: 0,
                received_packets: 2,
                received_bytes: 120,
                capture_loss: 0,
                phase_errors: 0,
                cleanup_errors: 0,
                bidirectional: true,
                terminal: None,
                cancelled: true,
            },
            OutputFormat::Json,
            &mut output,
        )?;
        assert_eq!(outcome, ActiveOutcome::Cancelled);
        let json: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(
            json.get("completion").and_then(serde_json::Value::as_str),
            Some("cancelled")
        );

        let mut degraded_output = Vec::new();
        let degraded = write_result(
            &args,
            Vec::new(),
            RelayTotals {
                rejected: 0,
                received_packets: 2,
                received_bytes: 120,
                capture_loss: 3,
                phase_errors: 1,
                cleanup_errors: 0,
                bidirectional: true,
                terminal: None,
                cancelled: false,
            },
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
}
