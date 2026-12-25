//! Coordinate a finite EAP-only relay across two dedicated interfaces

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, Dot1xRelayArgs, Error, OutputFormat};

const OPERATION: &str = "dot1x_relay";

pub fn run(
    options: &Dot1xRelayArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    validate_scope(options)?;
    if cancelled.load(Ordering::Acquire) {
        return crate::preflight::write_stopped(
            OPERATION,
            &options.authenticator_interface,
            None,
            format,
            output,
            crate::preflight::PreflightStop::Cancelled,
            crate::preflight::HelperStage::NotStarted,
        );
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(options, format, cancelled, output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (format, cancelled, output);
        Err(Error::Unsupported("802.1X relay"))
    }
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

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io::{self, Write},
        path::Path,
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    use l2_active::{
        Limits,
        dot1x::{
            Dot1xRelayFrame, Dot1xRelayMonitor, Dot1xRelayProbe, RelayDestination, RelayExpectation,
        },
    };
    use l2_active_linux::{HelperLink, InterfaceInfo};
    use l2_core::MacAddress;
    use serde::Serialize;

    use super::OPERATION;
    use crate::{
        ActiveOutcome, Dot1xRelayArgs, Error, MacText, OutputFormat,
        preflight::{self, HelperStage, PreflightStop, Step},
        session_options::{self, PairIdentityCheck, PhaseKind, PhaseTotals},
    };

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
        capture_loss: Option<u64>,
        phase_errors: u32,
        cleanup_errors: u32,
        entries: Vec<RelayEntry>,
        limitation: &'static str,
    }

    struct RelayContext<'a> {
        helper: &'a Path,
        options: &'a Dot1xRelayArgs,
        auth_info: &'a InterfaceInfo,
        supp_info: &'a InterfaceInfo,
        auth_local: MacAddress,
        supp_local: MacAddress,
        limits: Limits,
        deadline: Instant,
    }

    struct RelayState {
        direction: Direction,
        auth_peer: Option<MacAddress>,
        supp_peer: Option<MacAddress>,
        expected_identifier: Option<u8>,
        saw_request: bool,
        saw_response: bool,
        terminal: Option<&'static str>,
    }

    enum InitialStep {
        Stopped(PreflightStop, HelperStage),
        Frame(Option<Dot1xRelayFrame>),
    }

    fn write_stopped(
        options: &Dot1xRelayArgs,
        format: OutputFormat,
        output: &mut impl Write,
        stop: PreflightStop,
        stage: HelperStage,
    ) -> Result<ActiveOutcome, Error> {
        preflight::write_stopped(
            OPERATION,
            &options.authenticator_interface,
            None,
            format,
            output,
            stop,
            stage,
        )
    }

    pub(super) fn run(
        options: &Dot1xRelayArgs,
        format: OutputFormat,
        cancelled: &AtomicBool,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let helper = session_options::helper(options.session.helper.as_deref())?;
        let (limits, deadline) = session_options::start(&options.session)?;
        let lookup = preflight::lookup_deadline(deadline)?;
        let (auth_info, supp_info) = match preflight::discover_pair_or_stop(
            &options.authenticator_interface,
            &options.supplicant_interface,
            lookup,
            cancelled,
        )? {
            Step::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::NotStarted);
            }
            Step::Ready(pair) => *pair,
        };
        session_options::validate_distinct_physical_pair(
            &auth_info,
            &supp_info,
            PairIdentityCheck::DistinctInterfaceAndMac,
            "802.1X relay",
        )?;

        let context = RelayContext {
            helper: &helper,
            options,
            auth_info: &auth_info,
            supp_info: &supp_info,
            auth_local: MacAddress::new(auth_info.mac()).map_err(Error::Address)?,
            supp_local: MacAddress::new(supp_info.mac()).map_err(Error::Address)?,
            limits,
            deadline,
        };
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(usize::from(options.max_relay_frames))
            .map_err(|_| Error::Allocation)?;
        let mut totals = PhaseTotals::new(cancelled);
        let mut state = RelayState {
            direction: Direction::AuthenticatorToSupplicant,
            auth_peer: None,
            supp_peer: None,
            expected_identifier: None,
            saw_request: false,
            saw_response: false,
            terminal: None,
        };

        // Arm the authenticator-side capture before any relay transmission. Later
        // receive windows reuse the already-open sender socket, eliminating gaps
        // where a fast peer response could otherwise arrive between helpers.
        let mut current_relay = match capture_initial(&context, cancelled, &mut totals)? {
            InitialStep::Stopped(stop, helper_stage) => {
                return write_stopped(options, format, output, stop, helper_stage);
            }
            InitialStep::Frame(frame) => frame,
        };

        while entries.len() < usize::from(options.max_relay_frames)
            && !cancelled.load(Ordering::Acquire)
            && Instant::now() < deadline
        {
            let Some(relay) = current_relay.take() else {
                break;
            };
            current_relay = relay_one(
                &context,
                &relay,
                &mut state,
                &mut entries,
                cancelled,
                &mut totals,
            )?;
        }
        totals.cancelled |= cancelled.load(Ordering::Acquire);
        write_result(
            options,
            entries,
            &totals,
            state.saw_request && state.saw_response,
            state.terminal,
            format,
            output,
        )
    }

    fn capture_initial(
        context: &RelayContext<'_>,
        cancelled: &AtomicBool,
        totals: &mut PhaseTotals,
    ) -> Result<InitialStep, Error> {
        let Some(initial_limits) = totals.remaining_limits(context.limits, context.deadline)?
        else {
            return Ok(InitialStep::Stopped(
                PreflightStop::DiscoveryTimeout,
                HelperStage::NotStarted,
            ));
        };
        let initial_monitor = monitor(
            context.options.transparent_peer_identities,
            context.supp_local,
            RelayDestination::PaeGroup,
            initial_limits,
            RelayExpectation::Authenticator {
                source: None,
                terminal_identifier: None,
            },
        );
        let mut listener = match HelperLink::open_dot1x_relay_listener(
            context.helper,
            &context.options.authenticator_interface,
            context.auth_info,
            initial_limits,
            context.deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                let stop = preflight::open_failure(error, cancelled)?;
                return Ok(InitialStep::Stopped(stop, HelperStage::Opening));
            }
        };
        let listener_deadline = listener.deadline();
        let initial_result = initial_monitor.run_until(&mut listener, cancelled, listener_deadline);
        let (initial, close_error) = session_options::finish(initial_result, listener.close())?;
        totals.record_close_error(close_error.as_ref());
        totals.rejected = totals.rejected.saturating_add(initial.rejected_frames());
        totals.record(initial.summary(), PhaseKind::Receive);
        totals.cancelled |= cancelled.load(Ordering::Acquire);
        Ok(InitialStep::Frame(initial.into_relay()))
    }

    fn relay_one(
        context: &RelayContext<'_>,
        relay: &Dot1xRelayFrame,
        state: &mut RelayState,
        entries: &mut Vec<RelayEntry>,
        cancelled: &AtomicBool,
        totals: &mut PhaseTotals,
    ) -> Result<Option<Dot1xRelayFrame>, Error> {
        let Some(phase_limits) = totals.remaining_limits(context.limits, context.deadline)? else {
            return Ok(None);
        };
        if !valid_transition(state.direction, relay, state.expected_identifier) {
            totals.rejected = totals.rejected.saturating_add(1);
            return Ok(None);
        }
        match state.direction {
            Direction::AuthenticatorToSupplicant => {
                state
                    .auth_peer
                    .get_or_insert_with(|| relay.ingress_source());
                state.expected_identifier = Some(relay.identifier());
            }
            Direction::SupplicantToAuthenticator => {
                state
                    .supp_peer
                    .get_or_insert_with(|| relay.ingress_source());
                state.expected_identifier = Some(relay.identifier());
            }
        }
        let (egress_selector, egress_info) = match state.direction {
            Direction::AuthenticatorToSupplicant => {
                (&context.options.supplicant_interface, context.supp_info)
            }
            Direction::SupplicantToAuthenticator => {
                (&context.options.authenticator_interface, context.auth_info)
            }
        };
        let plan = build_probe(relay, phase_limits)?;
        let mut sender = match HelperLink::open_dot1x_relay(
            context.helper,
            egress_selector,
            egress_info,
            &plan,
            context.options.dedicated_interfaces,
            context.deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                let stop = preflight::open_failure(error, cancelled)?;
                totals.cancelled |= matches!(stop, PreflightStop::Cancelled);
                totals.phase_errors = totals.phase_errors.saturating_add(1);
                return Ok(None);
            }
        };
        let sender_deadline = sender.deadline();
        let summary = match plan.run_until(&mut sender, cancelled, sender_deadline) {
            Ok(summary) => summary,
            Err(preparation) => {
                return match sender.close() {
                    Ok(()) => Err(Error::Run(preparation)),
                    Err(close) => Err(Error::Cleanup { preparation, close }),
                };
            }
        };
        totals.record(&summary, PhaseKind::Send);
        totals.cancelled |= cancelled.load(Ordering::Acquire);
        if summary.sent_packets() != 1 {
            totals.record_close(sender.close());
            return Ok(None);
        }
        match relay.eap_code() {
            1 => state.saw_request = true,
            2 => state.saw_response = true,
            3 => state.terminal = Some("success"),
            4 => state.terminal = Some("failure"),
            _ => {}
        }
        entries.push(entry(state.direction, relay));
        // Stop immediately once a terminal EAP frame or the configured frame cap is reached
        if state.terminal.is_some()
            || entries.len() == usize::from(context.options.max_relay_frames)
            || cancelled.load(Ordering::Acquire)
        {
            totals.record_close(sender.close());
            return Ok(None);
        }
        collect_opposite(context, sender, state, sender_deadline, cancelled, totals)
    }

    fn collect_opposite(
        context: &RelayContext<'_>,
        mut sender: HelperLink,
        state: &mut RelayState,
        sender_deadline: Instant,
        cancelled: &AtomicBool,
        totals: &mut PhaseTotals,
    ) -> Result<Option<Dot1xRelayFrame>, Error> {
        let (next_direction, next_egress, next_destination) = match state.direction {
            Direction::AuthenticatorToSupplicant => {
                let Some(peer) = state.auth_peer else {
                    let _ = sender.close();
                    return Err(Error::Scope(io::Error::other(
                        "missing authenticator relay identity",
                    )));
                };
                (
                    Direction::SupplicantToAuthenticator,
                    context.auth_local,
                    RelayDestination::Unicast(peer),
                )
            }
            Direction::SupplicantToAuthenticator => {
                let Some(peer) = state.supp_peer else {
                    let _ = sender.close();
                    return Err(Error::Scope(io::Error::other(
                        "missing supplicant relay identity",
                    )));
                };
                (
                    Direction::AuthenticatorToSupplicant,
                    context.supp_local,
                    RelayDestination::Unicast(peer),
                )
            }
        };
        let next_limits = match totals.remaining_limits(context.limits, context.deadline) {
            Ok(Some(value)) => value,
            Ok(None) => {
                totals.record_close(sender.close());
                return Ok(None);
            }
            Err(error) => {
                let _ = sender.close();
                return Err(error);
            }
        };
        let expectation = match next_direction {
            Direction::AuthenticatorToSupplicant => RelayExpectation::Authenticator {
                source: state.auth_peer,
                terminal_identifier: state.expected_identifier,
            },
            Direction::SupplicantToAuthenticator => {
                let Some(request_identifier) = state.expected_identifier else {
                    let _ = sender.close();
                    return Err(Error::Scope(io::Error::other(
                        "missing EAP request identifier",
                    )));
                };
                RelayExpectation::Supplicant {
                    source: state.supp_peer,
                    request_identifier,
                }
            }
        };
        let next_monitor = monitor(
            context.options.transparent_peer_identities,
            next_egress,
            next_destination,
            next_limits,
            expectation,
        );
        let capture_result = next_monitor.run_until(&mut sender, cancelled, sender_deadline);
        let (capture, close_error) = session_options::finish(capture_result, sender.close())?;
        totals.record_close_error(close_error.as_ref());
        totals.rejected = totals.rejected.saturating_add(capture.rejected_frames());
        totals.record(capture.summary(), PhaseKind::Receive);
        totals.cancelled |= cancelled.load(Ordering::Acquire);
        state.direction = next_direction;
        Ok(capture.into_relay())
    }

    fn build_probe(
        relay: &Dot1xRelayFrame,
        phase_limits: Limits,
    ) -> Result<Dot1xRelayProbe, Error> {
        if relay.is_transparent() {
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
        .map_err(Error::encoding)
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

    fn write_result(
        options: &Dot1xRelayArgs,
        entries: Vec<RelayEntry>,
        totals: &PhaseTotals,
        bidirectional: bool,
        terminal: Option<&'static str>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let outcome = if totals.cancelled {
            ActiveOutcome::Cancelled
        } else if bidirectional && totals.cleanup_errors == 0 && totals.phase_errors == 0 {
            ActiveOutcome::Completed
        } else {
            ActiveOutcome::Incomplete
        };
        let status = if terminal.is_some() && bidirectional {
            "terminal_eap_relayed"
        } else if bidirectional {
            "bidirectional_eap_relayed"
        } else if entries.is_empty() {
            "inconclusive"
        } else {
            "partial_relay"
        };
        let result = RelayResult {
            operation: OPERATION,
            status,
            completion: crate::report_common::completion_name(outcome),
            authenticator_interface: options.authenticator_interface.name(),
            supplicant_interface: options.supplicant_interface.name(),
            relay_limit: options.max_relay_frames,
            identity_mode: if options.transparent_peer_identities {
                "transparent_peer"
            } else {
                "interface"
            },
            relayed_frames: entries.len(),
            bidirectional,
            terminal_code: terminal,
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
            OutputFormat::Json => crate::safe_json::write_compact_line(output, &result)?,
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
        if result.phase_errors > 0 || result.capture_loss != Some(0) || result.cleanup_errors > 0 {
            writeln!(
                output,
                "Diagnostics: phase_errors {}  capture_loss {:?}  cleanup_errors {}",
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
    }
}
