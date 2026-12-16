//! Acquire one complete peer-pinned VTP database with at most one typed request

use std::{
    io::Write,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, Error, OutputFormat, VtpAcquireArgs};

const OPERATION: &str = "vtp_database_acquire";

/// Run one bounded acquisition, requesting the database only after a zero-follower Summary
///
/// # Errors
/// Returns scope, discovery, helper, transport, encoding, or output failures
pub fn run(
    options: &VtpAcquireArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    crate::preflight::require_acknowledgements(
        options.allow_database_request,
        options.dedicated_interface,
        "VTP database acquisition",
    )?;
    if cancelled.load(Ordering::Acquire) {
        return crate::preflight::write_stopped(
            OPERATION,
            &options.interface,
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
        Err(Error::Unsupported("VTP database acquisition"))
    }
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
        switching::vtp::{
            VtpDatabaseAcquisitionMonitor, VtpDatabaseRequestProbe, VtpDatabaseRequestScope,
            VtpDatabaseSnapshot, VtpMonitor,
        },
    };
    use l2_active_linux::{ActiveAssessmentAcknowledgement, HelperLink, InterfaceInfo};
    use l2_onpath::MacAddress;
    use serde::Serialize;

    use super::OPERATION;
    use crate::{
        ActiveOutcome, Error, MacText, OutputFormat, VtpAcquireArgs,
        preflight::{HelperStage, PreflightStop},
    };

    const LIMITATION: &str = "VTP version 1 and 2 advertisements are unauthenticated; the result proves only that one pinned Ethernet peer supplied an internally consistent Summary/Subset sequence, while kernel send acceptance does not prove request delivery or any device-state change";

    fn discover_scope(
        options: &VtpAcquireArgs,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<crate::preflight::Step<(InterfaceInfo, MacAddress)>, Error> {
        let lookup = crate::preflight::lookup_deadline(deadline)?;
        let info = match crate::preflight::discover_or_stop(&options.interface, lookup, cancelled)?
        {
            crate::preflight::Step::Stopped(stop) => {
                return Ok(crate::preflight::Step::Stopped(stop));
            }
            crate::preflight::Step::Ready(info) => *info,
        };
        if info.vlan().is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::Unsupported,
                "VTP database acquisition requires a physical non-VLAN interface",
            )));
        }
        let source = MacAddress::new(info.mac()).map_err(Error::Address)?;
        if source == options.peer_mac {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VTP peer must differ from the selected interface identity",
            )));
        }
        Ok(crate::preflight::Step::Ready(Box::new((info, source))))
    }

    fn write_stopped(
        options: &VtpAcquireArgs,
        format: OutputFormat,
        output: &mut impl Write,
        stop: PreflightStop,
        stage: HelperStage,
    ) -> Result<ActiveOutcome, Error> {
        crate::preflight::write_stopped(
            OPERATION,
            &options.interface,
            None,
            format,
            output,
            stop,
            stage,
        )
    }

    pub(super) fn run(
        options: &VtpAcquireArgs,
        format: OutputFormat,
        cancelled: &AtomicBool,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let helper = crate::session_options::helper(options.session.helper.as_deref())?;
        let (limits, deadline) = crate::session_options::start(&options.session)?;
        let (info, source) = match discover_scope(options, deadline, cancelled)? {
            crate::preflight::Step::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::NotStarted);
            }
            crate::preflight::Step::Ready(pair) => *pair,
        };

        let mut totals = Totals::new(cancelled);
        let Some(initial_limits) = remaining_limits(limits, deadline, &totals)? else {
            return write_stopped(
                options,
                format,
                output,
                PreflightStop::DiscoveryTimeout,
                HelperStage::NotStarted,
            );
        };
        let (mut snapshot, request_scope) = match run_initial_phase(
            &helper,
            options,
            &info,
            initial_limits,
            deadline,
            cancelled,
            &mut totals,
        )? {
            InitialOutcome::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::Opening);
            }
            InitialOutcome::Completed(snapshot, scope) => (snapshot, scope),
        };

        if snapshot.is_none()
            && !cancelled.load(Ordering::Acquire)
            && !totals.cancelled
            && let Some(scope) = request_scope
            && let Some(request_limits) = remaining_limits(limits, deadline, &totals)?
        {
            let context = RequestContext {
                helper: &helper,
                options,
                info: &info,
                source,
                limits,
                deadline,
            };
            snapshot =
                execute_request_phase(&context, scope, request_limits, cancelled, &mut totals)?;
        }

        totals.cancelled |= cancelled.load(Ordering::Acquire);
        write_result(
            options,
            source,
            limits,
            &totals,
            snapshot.as_ref(),
            format,
            output,
        )
    }

    enum InitialOutcome {
        Stopped(PreflightStop),
        Completed(Option<VtpDatabaseSnapshot>, Option<VtpDatabaseRequestScope>),
    }

    fn run_initial_phase(
        helper: &Path,
        options: &VtpAcquireArgs,
        info: &InterfaceInfo,
        initial_limits: Limits,
        deadline: Instant,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<InitialOutcome, Error> {
        let initial = VtpDatabaseAcquisitionMonitor::new(
            options.peer_mac,
            options.domain.as_bytes(),
            initial_limits,
        )
        .map_err(Error::encoding)?;
        let listener = VtpMonitor::new(initial_limits);
        let mut link = match HelperLink::open_vtp(
            helper,
            &options.interface,
            info,
            &listener,
            deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                return crate::preflight::open_failure(error, cancelled)
                    .map(InitialOutcome::Stopped);
            }
        };
        let admitted = link.deadline();
        let result = initial.run_until(&mut link, cancelled, admitted);
        let close = link.close();
        let (report, close_error) = crate::session_options::finish(result, close)?;
        totals.cleanup_errors = totals
            .cleanup_errors
            .saturating_add(u32::from(close_error.is_some()));
        totals.rejected_messages = totals
            .rejected_messages
            .saturating_add(report.rejected_messages());
        totals.record(report.summary(), Phase::Receive);
        Ok(InitialOutcome::Completed(
            report.snapshot().cloned(),
            report.request().cloned(),
        ))
    }

    struct RequestContext<'a> {
        helper: &'a Path,
        options: &'a VtpAcquireArgs,
        info: &'a InterfaceInfo,
        source: MacAddress,
        limits: Limits,
        deadline: Instant,
    }

    fn execute_request_phase(
        context: &RequestContext<'_>,
        scope: VtpDatabaseRequestScope,
        request_limits: Limits,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<Option<VtpDatabaseSnapshot>, Error> {
        let request = VtpDatabaseRequestProbe::new(context.source, scope, request_limits)
            .map_err(Error::encoding)?;
        let acknowledgement = ActiveAssessmentAcknowledgement::new(
            context.options.allow_database_request,
            context.options.dedicated_interface,
        )
        .map_err(Error::Helper)?;
        let mut request_link = match HelperLink::open_extended(
            context.helper,
            &context.options.interface,
            context.info,
            &request,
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
        let admitted = request_link.deadline();
        let sent = match request.run_until(&mut request_link, cancelled, admitted) {
            Ok(summary) => summary,
            Err(preparation) => {
                return match request_link.close() {
                    Ok(()) => Err(Error::Run(preparation)),
                    Err(close) => Err(Error::Cleanup { preparation, close }),
                };
            }
        };
        totals.record(&sent, Phase::Send);
        if sent.sent_packets() != 1 || cancelled.load(Ordering::Acquire) {
            totals.cleanup_errors = totals
                .cleanup_errors
                .saturating_add(u32::from(request_link.close().is_err()));
            return Ok(None);
        }
        collect_after_request(context, request_link, admitted, cancelled, totals)
    }

    fn collect_after_request(
        context: &RequestContext<'_>,
        mut request_link: HelperLink,
        admitted: Instant,
        cancelled: &AtomicBool,
        totals: &mut Totals,
    ) -> Result<Option<VtpDatabaseSnapshot>, Error> {
        let response_limits = match remaining_limits(context.limits, context.deadline, totals) {
            Ok(Some(value)) => value,
            Ok(None) => {
                totals.cleanup_errors = totals
                    .cleanup_errors
                    .saturating_add(u32::from(request_link.close().is_err()));
                return Ok(None);
            }
            Err(error) => {
                let _ = request_link.close();
                return Err(error);
            }
        };
        let response = match VtpDatabaseAcquisitionMonitor::new(
            context.options.peer_mac,
            context.options.domain.as_bytes(),
            response_limits,
        ) {
            Ok(monitor) => monitor,
            Err(error) => {
                let _ = request_link.close();
                return Err(Error::encoding(error));
            }
        };
        let response_result =
            response.run_until(&mut request_link, cancelled, admitted.min(context.deadline));
        let close = request_link.close();
        let (report, close_error) = crate::session_options::finish(response_result, close)?;
        totals.cleanup_errors = totals
            .cleanup_errors
            .saturating_add(u32::from(close_error.is_some()));
        totals.rejected_messages = totals
            .rejected_messages
            .saturating_add(report.rejected_messages());
        totals.record(report.summary(), Phase::Receive);
        Ok(report.snapshot().cloned())
    }

    #[derive(Clone, Copy)]
    enum Phase {
        Send,
        Receive,
    }

    struct Totals {
        send_attempted: bool,
        sent_packets: u32,
        sent_bytes: u64,
        received_packets: u32,
        received_bytes: u64,
        outbound_packets: u32,
        truncated_packets: u32,
        unscoped_packets: u32,
        capture_loss: Option<u64>,
        final_backlog: Option<bool>,
        rejected_messages: u32,
        phase_errors: u32,
        cleanup_errors: u32,
        cancelled: bool,
    }

    impl Totals {
        fn new(cancelled: &AtomicBool) -> Self {
            Self {
                send_attempted: false,
                sent_packets: 0,
                sent_bytes: 0,
                received_packets: 0,
                received_bytes: 0,
                outbound_packets: 0,
                truncated_packets: 0,
                unscoped_packets: 0,
                capture_loss: Some(0),
                final_backlog: Some(false),
                rejected_messages: 0,
                phase_errors: 0,
                cleanup_errors: 0,
                cancelled: cancelled.load(Ordering::Acquire),
            }
        }

        fn record(&mut self, summary: &RunSummary, phase: Phase) {
            self.send_attempted |= summary.send_attempted();
            self.sent_packets = self.sent_packets.saturating_add(summary.sent_packets());
            self.sent_bytes = self.sent_bytes.saturating_add(summary.sent_bytes());
            self.received_packets = self
                .received_packets
                .saturating_add(summary.received_packets());
            self.received_bytes = self.received_bytes.saturating_add(summary.received_bytes());
            if let Some(usage) = summary.pre_send_usage() {
                self.received_packets = self.received_packets.saturating_add(usage.packets());
                self.received_bytes = self.received_bytes.saturating_add(usage.bytes());
            }
            self.outbound_packets = self
                .outbound_packets
                .saturating_add(summary.outbound_packets());
            self.truncated_packets = self
                .truncated_packets
                .saturating_add(summary.truncated_packets());
            self.unscoped_packets = self
                .unscoped_packets
                .saturating_add(summary.unscoped_packets());
            self.cancelled |= summary.stop_reason() == StopReason::Cancelled;

            let mut degraded = crate::report_common::has_errors(summary)
                || summary.total_received_packets().is_none()
                || summary.total_received_bytes().is_none();
            match phase {
                Phase::Send => {
                    degraded |= summary.sent_packets() != 1
                        || !matches!(
                            summary.stop_reason(),
                            StopReason::Deadline | StopReason::Cancelled
                        );
                }
                Phase::Receive => {
                    self.capture_loss = match (self.capture_loss, summary.capture_loss()) {
                        (Some(total), Some(value)) => Some(total.saturating_add(value)),
                        _ => None,
                    };
                    self.final_backlog = match (self.final_backlog, summary.capture_backlog()) {
                        (Some(existing), Some(current)) => Some(existing || current),
                        _ => None,
                    };
                    degraded |= summary.capture_loss() != Some(0)
                        || summary.capture_backlog() != Some(false)
                        || summary.truncated_packets() != 0
                        || summary.unscoped_packets() != 0
                        || !matches!(
                            summary.stop_reason(),
                            StopReason::ObservationLimit
                                | StopReason::Deadline
                                | StopReason::Cancelled
                        );
                }
            }
            self.phase_errors = self.phase_errors.saturating_add(u32::from(degraded));
        }
    }

    fn remaining_limits(
        limits: Limits,
        deadline: Instant,
        totals: &Totals,
    ) -> Result<Option<Limits>, Error> {
        crate::session_options::remaining_limits(
            limits,
            deadline,
            totals.received_packets,
            totals.received_bytes,
        )
    }

    #[derive(Serialize)]
    struct Scope<'a> {
        interface: &'a str,
        source_mac: MacText,
        peer_mac: MacText,
        domain: &'a str,
        peer_authenticated: bool,
    }

    #[derive(Serialize)]
    struct Transmit {
        attempted: bool,
        accepted_packets: u32,
        accepted_bytes: u64,
        delivery_confirmed: bool,
    }

    #[derive(Serialize)]
    struct Receive {
        packets: u32,
        bytes: u64,
        outbound_packets: u32,
        truncated_packets: u32,
        unscoped_packets: u32,
        capture_loss: Option<u64>,
        final_backlog: Option<bool>,
        rejected_messages: u32,
        phase_errors: u32,
    }

    #[derive(Serialize)]
    struct Cleanup {
        confirmed: bool,
        errors: u32,
    }

    #[derive(Serialize)]
    struct Snapshot {
        source_mac: MacText,
        version: u8,
        domain: String,
        revision: u32,
        vlan_count: usize,
        vlans: Vec<VlanEntry>,
    }

    #[derive(Serialize)]
    struct VlanEntry {
        id: u16,
        status: u8,
        vlan_type: u8,
        mtu: u16,
        said: u32,
        name_hex: String,
        tlvs: Vec<Tlv>,
    }

    #[derive(Serialize)]
    struct Tlv {
        tag: u8,
        values: Vec<u16>,
    }

    #[derive(Serialize)]
    struct Report<'a> {
        operation: &'static str,
        status: &'static str,
        completion: &'static str,
        scope: Scope<'a>,
        limits: crate::report_common::LimitsView,
        tx: Transmit,
        rx: Receive,
        cleanup: Cleanup,
        snapshot: Option<Snapshot>,
        limitation: &'static str,
    }

    fn write_result(
        options: &VtpAcquireArgs,
        source: MacAddress,
        limits: Limits,
        totals: &Totals,
        snapshot: Option<&VtpDatabaseSnapshot>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let complete = snapshot.is_some()
            && totals.phase_errors == 0
            && totals.cleanup_errors == 0
            && totals.capture_loss == Some(0)
            && totals.final_backlog == Some(false)
            && !totals.cancelled;
        let outcome = if totals.cancelled {
            ActiveOutcome::Cancelled
        } else if complete {
            ActiveOutcome::Completed
        } else {
            ActiveOutcome::Incomplete
        };
        let status = if snapshot.is_some() {
            "database_acquired"
        } else if totals.sent_packets != 0 {
            "request_sent_without_complete_database"
        } else {
            "no_complete_database"
        };
        let report = Report {
            operation: OPERATION,
            status,
            completion: crate::report_common::completion_name(outcome),
            scope: Scope {
                interface: options.interface.name(),
                source_mac: MacText(source.bytes()),
                peer_mac: MacText(options.peer_mac.bytes()),
                domain: &options.domain,
                peer_authenticated: false,
            },
            limits: crate::report_common::LimitsView::new(limits),
            tx: Transmit {
                attempted: totals.send_attempted,
                accepted_packets: totals.sent_packets,
                accepted_bytes: totals.sent_bytes,
                delivery_confirmed: false,
            },
            rx: Receive {
                packets: totals.received_packets,
                bytes: totals.received_bytes,
                outbound_packets: totals.outbound_packets,
                truncated_packets: totals.truncated_packets,
                unscoped_packets: totals.unscoped_packets,
                capture_loss: totals.capture_loss,
                final_backlog: totals.final_backlog,
                rejected_messages: totals.rejected_messages,
                phase_errors: totals.phase_errors,
            },
            cleanup: Cleanup {
                confirmed: totals.cleanup_errors == 0,
                errors: totals.cleanup_errors,
            },
            snapshot: snapshot.map(snapshot_view).transpose()?,
            limitation: LIMITATION,
        };
        match format {
            OutputFormat::Text => write_text(&report, output)?,
            OutputFormat::Json => {
                crate::safe_json::write_json(output, &report, serde_json::ser::CompactFormatter)
                    .map_err(Error::Json)?;
                writeln!(output).map_err(Error::Output)?;
            }
        }
        Ok(outcome)
    }

    fn snapshot_view(snapshot: &VtpDatabaseSnapshot) -> Result<Snapshot, Error> {
        let mut vlans = Vec::new();
        vlans
            .try_reserve_exact(snapshot.vlans().len())
            .map_err(|_| Error::Allocation)?;
        for vlan in snapshot.vlans() {
            let mut tlvs = Vec::new();
            tlvs.try_reserve_exact(vlan.tlvs().len())
                .map_err(|_| Error::Allocation)?;
            for tlv in vlan.tlvs() {
                tlvs.push(Tlv {
                    tag: tlv.tag,
                    values: tlv.values.clone(),
                });
            }
            vlans.push(VlanEntry {
                id: vlan.id(),
                status: vlan.status(),
                vlan_type: vlan.vlan_type(),
                mtu: vlan.mtu(),
                said: vlan.said(),
                name_hex: crate::report_common::frame_hex(vlan.name())?,
                tlvs,
            });
        }
        Ok(Snapshot {
            source_mac: MacText(snapshot.source_mac().bytes()),
            version: match snapshot.version() {
                l2_active::switching::vtp::VtpVersion::One => 1,
                l2_active::switching::vtp::VtpVersion::Two => 2,
            },
            domain: String::from_utf8_lossy(snapshot.domain()).into_owned(),
            revision: snapshot.revision(),
            vlan_count: vlans.len(),
            vlans,
        })
    }

    fn write_text(report: &Report<'_>, output: &mut impl Write) -> Result<(), Error> {
        writeln!(
            output,
            "VTP database acquisition: {} ({})",
            report.status, report.completion
        )
        .map_err(Error::Output)?;
        writeln!(
            output,
            "Interface {}  peer {}  domain {}  authenticated: no",
            report.scope.interface.escape_debug(),
            report.scope.peer_mac,
            report.scope.domain.escape_debug()
        )
        .map_err(Error::Output)?;
        writeln!(
            output,
            "Request accepted: {} packets, {} bytes; physical delivery unconfirmed",
            report.tx.accepted_packets, report.tx.accepted_bytes
        )
        .map_err(Error::Output)?;
        if let Some(snapshot) = &report.snapshot {
            writeln!(
                output,
                "Snapshot: version {} revision {} VLANs {}",
                snapshot.version, snapshot.revision, snapshot.vlan_count
            )
            .map_err(Error::Output)?;
            for vlan in &snapshot.vlans {
                writeln!(
                    output,
                    "VLAN {}  type={} status={} mtu={} said={} name_hex={} tlvs={}",
                    vlan.id,
                    vlan.vlan_type,
                    vlan.status,
                    vlan.mtu,
                    vlan.said,
                    vlan.name_hex,
                    vlan.tlvs.len()
                )
                .map_err(Error::Output)?;
            }
        }
        writeln!(output, "Limitation: {}", report.limitation).map_err(Error::Output)
    }
}
