//! Coordinate a finite peer-pinned EAPOL-Key exchange across dedicated interfaces

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, EapolKeyRelayArgs, Error, OutputFormat};

const OPERATION: &str = "eapol_key_relay";

pub fn run(
    options: &EapolKeyRelayArgs,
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
        Err(Error::Unsupported("EAPOL-Key relay"))
    }
}

fn validate_scope(options: &EapolKeyRelayArgs) -> Result<(), Error> {
    if !options.allow_eapol_key_relay || !options.dedicated_interfaces {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "EAPOL-Key relay requires explicit acknowledgement and two dedicated interfaces",
        )));
    }
    if options.authenticator_interface == options.supplicant_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authenticator and supplicant interfaces must be distinct",
        )));
    }
    if options.authenticator_mac == options.supplicant_mac {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authenticator and supplicant identities must be distinct",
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
        Limits, RunSummary, StopReason,
        dot1x::{
            EapolKeyMonitor, EapolKeyRelay, EapolKeyRelayDirection, EapolKeyRelayFrame,
            EapolKeyRelayProbe,
        },
    };
    use l2_active_linux::{ActiveAssessmentAcknowledgement, HelperLink, InterfaceInfo};
    use serde::Serialize;

    use super::OPERATION;
    use crate::{
        ActiveOutcome, EapolKeyRelayArgs, Error, MacText, OutputFormat,
        preflight::{HelperStage, PreflightStop},
        session_options,
    };

    const LIMITATION: &str = "EAPOL-Key descriptors and peer roles are structurally validated, but the relay does not possess the negotiated key and cannot verify MIC authenticity; kernel send acceptance does not prove peer receipt, successful key installation, authorization, or port-state change";

    #[derive(Serialize)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "each serialized flag is a distinct EAPOL-Key descriptor bit or evidence property"
    )]
    struct KeyEntry {
        direction: &'static str,
        source: MacText,
        destination: MacText,
        descriptor_type: u8,
        descriptor_version: u8,
        key_length: u16,
        replay_counter: u64,
        key_data_length: u16,
        pairwise: bool,
        install: bool,
        acknowledgement: bool,
        mic_claimed: bool,
        mic_field_nonzero: bool,
        secure: bool,
        error: bool,
        request: bool,
        encrypted_key_data: bool,
        cryptographically_verified: bool,
        accepted_bytes: usize,
    }

    #[derive(Serialize)]
    struct KeyRelayResult<'a> {
        operation: &'static str,
        status: &'static str,
        completion: &'static str,
        authenticator_interface: &'a str,
        supplicant_interface: &'a str,
        authenticator: MacText,
        supplicant: MacText,
        relay_limit: u8,
        relayed_frames: usize,
        retransmissions: u8,
        bidirectional: bool,
        rejected_frames: u32,
        received_packets: u32,
        received_bytes: u64,
        capture_loss: Option<u64>,
        phase_errors: u32,
        cleanup_errors: u32,
        entries: Vec<KeyEntry>,
        limitation: &'static str,
    }

    #[derive(Default)]
    struct Totals {
        rejected_frames: u32,
        received_packets: u32,
        received_bytes: u64,
        capture_loss: Option<u64>,
        phase_errors: u32,
        cleanup_errors: u32,
        cancelled: bool,
    }

    struct RelayContext<'a> {
        helper: &'a Path,
        options: &'a EapolKeyRelayArgs,
        authenticator_info: &'a InterfaceInfo,
        supplicant_info: &'a InterfaceInfo,
        limits: Limits,
        deadline: Instant,
    }

    fn write_stopped(
        options: &EapolKeyRelayArgs,
        format: OutputFormat,
        output: &mut impl Write,
        stop: PreflightStop,
        stage: HelperStage,
    ) -> Result<ActiveOutcome, Error> {
        crate::preflight::write_stopped(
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
        options: &EapolKeyRelayArgs,
        format: OutputFormat,
        cancelled: &AtomicBool,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let helper = session_options::helper(options.session.helper.as_deref())?;
        let (limits, deadline) = session_options::start(&options.session)?;
        let lookup = crate::preflight::lookup_deadline(deadline)?;
        let (authenticator_info, supplicant_info) = match crate::preflight::discover_pair_or_stop(
            &options.authenticator_interface,
            &options.supplicant_interface,
            lookup,
            cancelled,
        )? {
            crate::preflight::Step::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::NotStarted);
            }
            crate::preflight::Step::Ready(pair) => *pair,
        };
        validate_endpoints(options, &authenticator_info, &supplicant_info)?;

        let mut relay = EapolKeyRelay::new(
            options.authenticator_mac,
            options.supplicant_mac,
            options.max_relay_frames,
        )
        .map_err(Error::encoding)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(usize::from(options.max_relay_frames))
            .map_err(|_| Error::Allocation)?;
        let mut totals = Totals {
            cancelled: cancelled.load(Ordering::Acquire),
            ..Totals::default()
        };
        let context = RelayContext {
            helper: &helper,
            options,
            authenticator_info: &authenticator_info,
            supplicant_info: &supplicant_info,
            limits,
            deadline,
        };
        let mut current = match capture_initial(&context, cancelled, &mut totals)? {
            InitialStep::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::Opening);
            }
            InitialStep::Frame(frame) => frame,
        };

        while entries.len() < usize::from(options.max_relay_frames)
            && !cancelled.load(Ordering::Acquire)
            && Instant::now() < deadline
        {
            let Some(captured) = current.take() else {
                break;
            };
            let Ok(admitted) = relay.accept(captured.frame()) else {
                totals.rejected_frames = totals.rejected_frames.saturating_add(1);
                break;
            };
            current = relay_one(&context, &admitted, &mut entries, cancelled, &mut totals)?;
        }
        totals.cancelled |= cancelled.load(Ordering::Acquire);
        write_result(
            options,
            entries,
            relay.retransmissions(),
            &totals,
            format,
            output,
        )
    }

    enum InitialStep {
        Stopped(PreflightStop),
        Frame(Option<EapolKeyRelayFrame>),
    }

    fn capture_initial(
        context: &RelayContext<'_>,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<InitialStep, Error> {
        let Some(initial_limits) = remaining_limits(context.limits, context.deadline, totals)?
        else {
            return Ok(InitialStep::Stopped(PreflightStop::DiscoveryTimeout));
        };
        let monitor = EapolKeyMonitor::new(
            context.options.authenticator_mac,
            context.options.supplicant_mac,
            EapolKeyRelayDirection::AuthenticatorToSupplicant,
            initial_limits,
        )
        .map_err(Error::encoding)?;
        let mut link = match HelperLink::open_extended(
            context.helper,
            &context.options.authenticator_interface,
            context.authenticator_info,
            &monitor,
            None,
            context.deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                return crate::preflight::open_failure(error, cancelled).map(InitialStep::Stopped);
            }
        };
        let initial_deadline = link.deadline();
        let result = monitor.run_until(&mut link, cancelled, initial_deadline);
        let close = link.close();
        let (initial, close_error) = session_options::finish(result, close)?;
        totals.cleanup_errors = totals
            .cleanup_errors
            .saturating_add(u32::from(close_error.is_some()));
        totals.rejected_frames = totals
            .rejected_frames
            .saturating_add(initial.rejected_frames());
        record_summary(initial.summary(), true, totals);
        Ok(InitialStep::Frame(initial.frame().cloned()))
    }

    fn relay_one(
        context: &RelayContext<'_>,
        admitted: &EapolKeyRelayFrame,
        entries: &mut Vec<KeyEntry>,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<Option<EapolKeyRelayFrame>, Error> {
        let Some(phase_limits) = remaining_limits(context.limits, context.deadline, totals)? else {
            return Ok(None);
        };
        let probe = EapolKeyRelayProbe::from_eapol(
            context.options.authenticator_mac,
            context.options.supplicant_mac,
            admitted.direction(),
            admitted.eapol(),
            phase_limits,
        )
        .map_err(Error::encoding)?;
        let (selector, info) = match admitted.direction() {
            EapolKeyRelayDirection::AuthenticatorToSupplicant => (
                &context.options.supplicant_interface,
                context.supplicant_info,
            ),
            EapolKeyRelayDirection::SupplicantToAuthenticator => (
                &context.options.authenticator_interface,
                context.authenticator_info,
            ),
        };
        let acknowledgement = ActiveAssessmentAcknowledgement::new(
            context.options.allow_eapol_key_relay,
            context.options.dedicated_interfaces,
        )
        .map_err(Error::Helper)?;
        let mut sender = match HelperLink::open_extended(
            context.helper,
            selector,
            info,
            &probe,
            Some(acknowledgement),
            context.deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                let stop = crate::preflight::open_failure(error, cancelled)?;
                totals.cancelled |= matches!(stop, PreflightStop::Cancelled);
                totals.phase_errors = totals.phase_errors.saturating_add(1);
                return Ok(None);
            }
        };
        let sender_deadline = sender.deadline();
        let sent = match probe.run_until(&mut sender, cancelled, sender_deadline) {
            Ok(summary) => summary,
            Err(preparation) => {
                return match sender.close() {
                    Ok(()) => Err(Error::Run(preparation)),
                    Err(close) => Err(Error::Cleanup { preparation, close }),
                };
            }
        };
        record_summary(&sent, false, totals);
        if sent.sent_packets() != 1 {
            totals.cleanup_errors = totals
                .cleanup_errors
                .saturating_add(u32::from(sender.close().is_err()));
            return Ok(None);
        }
        entries.push(entry(admitted));
        if entries.len() == usize::from(context.options.max_relay_frames)
            || cancelled.load(Ordering::Acquire)
        {
            totals.cleanup_errors = totals
                .cleanup_errors
                .saturating_add(u32::from(sender.close().is_err()));
            return Ok(None);
        }
        collect_opposite(
            context,
            sender,
            opposite(admitted.direction()),
            sender_deadline,
            cancelled,
            totals,
        )
    }

    fn collect_opposite(
        context: &RelayContext<'_>,
        mut sender: HelperLink,
        next_direction: EapolKeyRelayDirection,
        sender_deadline: Instant,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<Option<EapolKeyRelayFrame>, Error> {
        let next_limits = match remaining_limits(context.limits, context.deadline, totals) {
            Ok(Some(value)) => value,
            Ok(None) => {
                totals.cleanup_errors = totals
                    .cleanup_errors
                    .saturating_add(u32::from(sender.close().is_err()));
                return Ok(None);
            }
            Err(error) => {
                let _ = sender.close();
                return Err(error);
            }
        };
        let monitor = match EapolKeyMonitor::new(
            context.options.authenticator_mac,
            context.options.supplicant_mac,
            next_direction,
            next_limits,
        ) {
            Ok(monitor) => monitor,
            Err(error) => {
                let _ = sender.close();
                return Err(Error::encoding(error));
            }
        };
        let capture_result = monitor.run_until(&mut sender, cancelled, sender_deadline);
        let close = sender.close();
        let (capture, close_error) = session_options::finish(capture_result, close)?;
        totals.cleanup_errors = totals
            .cleanup_errors
            .saturating_add(u32::from(close_error.is_some()));
        totals.rejected_frames = totals
            .rejected_frames
            .saturating_add(capture.rejected_frames());
        record_summary(capture.summary(), true, totals);
        Ok(capture.frame().cloned())
    }

    fn validate_endpoints(
        options: &EapolKeyRelayArgs,
        authenticator: &InterfaceInfo,
        supplicant: &InterfaceInfo,
    ) -> Result<(), Error> {
        if authenticator.identity() == supplicant.identity()
            || authenticator.mac() == supplicant.mac()
        {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay selectors must resolve to distinct Ethernet interfaces",
            )));
        }
        if authenticator.vlan().is_some() || supplicant.vlan().is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::Unsupported,
                "EAPOL-Key relay requires physical non-VLAN interfaces",
            )));
        }
        if [authenticator.mac(), supplicant.mac()].contains(&options.authenticator_mac.bytes())
            || [authenticator.mac(), supplicant.mac()].contains(&options.supplicant_mac.bytes())
        {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned peers must differ from both selected interface identities",
            )));
        }
        Ok(())
    }

    fn remaining_limits(
        limits: Limits,
        deadline: Instant,
        totals: &Totals,
    ) -> Result<Option<Limits>, Error> {
        session_options::remaining_limits(
            limits,
            deadline,
            totals.received_packets,
            totals.received_bytes,
        )
    }

    fn record_summary(summary: &RunSummary, receive_phase: bool, totals: &mut Totals) {
        totals.received_packets = totals
            .received_packets
            .saturating_add(summary.received_packets());
        totals.received_bytes = totals
            .received_bytes
            .saturating_add(summary.received_bytes());
        if let Some(usage) = summary.pre_send_usage() {
            totals.received_packets = totals.received_packets.saturating_add(usage.packets());
            totals.received_bytes = totals.received_bytes.saturating_add(usage.bytes());
        }
        if receive_phase {
            totals.capture_loss = match (totals.capture_loss, summary.capture_loss()) {
                (Some(total), Some(value)) => Some(total.saturating_add(value)),
                (None, Some(value)) if totals.phase_errors == 0 => Some(value),
                _ => None,
            };
        }
        totals.cancelled |= summary.stop_reason() == StopReason::Cancelled;
        let degraded = crate::report_common::has_errors(summary)
            || summary.total_received_packets().is_none()
            || summary.total_received_bytes().is_none()
            || if receive_phase {
                summary.capture_loss() != Some(0)
                    || summary.capture_backlog() != Some(false)
                    || summary.truncated_packets() != 0
                    || summary.unscoped_packets() != 0
                    || !matches!(
                        summary.stop_reason(),
                        StopReason::ObservationLimit | StopReason::Deadline | StopReason::Cancelled
                    )
            } else {
                summary.sent_packets() != 1
                    || !matches!(
                        summary.stop_reason(),
                        StopReason::Deadline | StopReason::Cancelled
                    )
            };
        totals.phase_errors = totals.phase_errors.saturating_add(u32::from(degraded));
    }

    const fn opposite(direction: EapolKeyRelayDirection) -> EapolKeyRelayDirection {
        match direction {
            EapolKeyRelayDirection::AuthenticatorToSupplicant => {
                EapolKeyRelayDirection::SupplicantToAuthenticator
            }
            EapolKeyRelayDirection::SupplicantToAuthenticator => {
                EapolKeyRelayDirection::AuthenticatorToSupplicant
            }
        }
    }

    fn entry(frame: &EapolKeyRelayFrame) -> KeyEntry {
        let posture = frame.posture();
        KeyEntry {
            direction: direction_name(frame.direction()),
            source: MacText(frame.source().bytes()),
            destination: MacText(frame.destination()),
            descriptor_type: posture.descriptor_type(),
            descriptor_version: posture.descriptor_version(),
            key_length: posture.key_length(),
            replay_counter: posture.replay_counter(),
            key_data_length: posture.key_data_length(),
            pairwise: posture.pairwise(),
            install: posture.install(),
            acknowledgement: posture.acknowledgement(),
            mic_claimed: posture.mic_present(),
            mic_field_nonzero: posture.mic_field_nonzero(),
            secure: posture.secure(),
            error: posture.error(),
            request: posture.request(),
            encrypted_key_data: posture.encrypted_key_data(),
            cryptographically_verified: posture.cryptographically_verified(),
            accepted_bytes: frame.eapol().len(),
        }
    }

    const fn direction_name(direction: EapolKeyRelayDirection) -> &'static str {
        match direction {
            EapolKeyRelayDirection::AuthenticatorToSupplicant => "authenticator_to_supplicant",
            EapolKeyRelayDirection::SupplicantToAuthenticator => "supplicant_to_authenticator",
        }
    }

    fn write_result(
        options: &EapolKeyRelayArgs,
        entries: Vec<KeyEntry>,
        retransmissions: u8,
        totals: &Totals,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let saw_authenticator = entries
            .iter()
            .any(|entry| entry.direction == "authenticator_to_supplicant");
        let saw_supplicant = entries
            .iter()
            .any(|entry| entry.direction == "supplicant_to_authenticator");
        let bidirectional = saw_authenticator && saw_supplicant;
        let outcome = if totals.cancelled {
            ActiveOutcome::Cancelled
        } else if bidirectional && totals.phase_errors == 0 && totals.cleanup_errors == 0 {
            ActiveOutcome::Completed
        } else {
            ActiveOutcome::Incomplete
        };
        let result = KeyRelayResult {
            operation: OPERATION,
            status: if bidirectional {
                "bidirectional_key_exchange_relayed"
            } else if entries.is_empty() {
                "inconclusive"
            } else {
                "partial_key_exchange"
            },
            completion: match outcome {
                ActiveOutcome::Completed => "complete",
                ActiveOutcome::Cancelled => "cancelled",
                ActiveOutcome::Incomplete | ActiveOutcome::Findings => "incomplete",
            },
            authenticator_interface: options.authenticator_interface.name(),
            supplicant_interface: options.supplicant_interface.name(),
            authenticator: MacText(options.authenticator_mac.bytes()),
            supplicant: MacText(options.supplicant_mac.bytes()),
            relay_limit: options.max_relay_frames,
            relayed_frames: entries.len(),
            retransmissions,
            bidirectional,
            rejected_frames: totals.rejected_frames,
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
                crate::safe_json::write_json(output, &result, serde_json::ser::CompactFormatter)
                    .map_err(Error::Json)?;
                writeln!(output).map_err(Error::Output)?;
            }
            OutputFormat::Text => write_text(&result, output)?,
        }
        Ok(outcome)
    }

    fn write_text(result: &KeyRelayResult<'_>, output: &mut impl Write) -> Result<(), Error> {
        writeln!(
            output,
            "EAPOL-Key relay: {}  completion: {}  relayed: {}  bidirectional: {}",
            result.status, result.completion, result.relayed_frames, result.bidirectional
        )
        .map_err(Error::Output)?;
        writeln!(
            output,
            "Interfaces: authenticator {}  supplicant {}",
            result.authenticator_interface.escape_debug(),
            result.supplicant_interface.escape_debug(),
        )
        .map_err(Error::Output)?;
        for entry in &result.entries {
            writeln!(
                output,
                "{}  {} -> {}  descriptor: {}/{}  replay: {}  key-data-length: {}  MIC claim/nonzero: {}/{}  cryptographically verified: {}",
                entry.direction,
                entry.source,
                entry.destination,
                entry.descriptor_type,
                entry.descriptor_version,
                entry.replay_counter,
                entry.key_data_length,
                entry.mic_claimed,
                entry.mic_field_nonzero,
                entry.cryptographically_verified,
            )
            .map_err(Error::Output)?;
        }
        writeln!(
            output,
            "Quality: capture_loss={:?}  rejected_frames={}  phase_errors={}  cleanup_errors={}",
            result.capture_loss, result.rejected_frames, result.phase_errors, result.cleanup_errors,
        )
        .map_err(Error::Output)?;
        writeln!(output, "Limitation: {}", result.limitation).map_err(Error::Output)
    }
}
