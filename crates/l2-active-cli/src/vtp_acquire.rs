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
            &options.scope.interface,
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
        Limits,
        switching::vtp::{
            VtpDatabaseAcquisitionMonitor, VtpDatabaseRequestProbe, VtpDatabaseRequestScope,
            VtpDatabaseSnapshot, VtpMonitor,
        },
    };
    use l2_active_linux::{HelperLink, InterfaceInfo};
    use l2_core::MacAddress;
    use serde::Serialize;

    use super::OPERATION;
    use crate::{
        ActiveOutcome, Error, MacText, OutputFormat, VtpAcquireArgs,
        preflight::{HelperStage, PreflightStop},
        report_common::map_entries,
        session_options::{self, PhaseKind, PhaseTotals},
    };

    const LIMITATION: &str = "VTP version 1 and 2 advertisements are unauthenticated; the result proves only that one pinned Ethernet peer supplied an internally consistent Summary/Subset sequence, while kernel send acceptance does not prove request delivery or any device-state change";

    fn discover_scope(
        options: &VtpAcquireArgs,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<crate::preflight::Step<(InterfaceInfo, MacAddress)>, Error> {
        let lookup = crate::preflight::lookup_deadline(deadline)?;
        let info = match crate::preflight::discover_or_stop(
            &options.scope.interface,
            lookup,
            cancelled,
        )? {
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
            &options.scope.interface,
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
        let helper = crate::session_options::helper(options.scope.session.helper.as_deref())?;
        let (limits, deadline) = crate::session_options::start(&options.scope.session)?;
        let (info, source) = match discover_scope(options, deadline, cancelled)? {
            crate::preflight::Step::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::NotStarted);
            }
            crate::preflight::Step::Ready(pair) => *pair,
        };

        let mut totals = PhaseTotals::new(cancelled);
        let Some(initial_limits) = totals.remaining_limits(limits, deadline)? else {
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
            && let Some(request_limits) = totals.remaining_limits(limits, deadline)?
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
        totals: &mut PhaseTotals,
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
            &options.scope.interface,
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
        let (report, close_error) = session_options::finish(result, close)?;
        totals.record_close_error(close_error.as_ref());
        totals.rejected = totals.rejected.saturating_add(report.rejected_messages());
        totals.record(report.summary(), PhaseKind::Receive);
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
        totals: &mut PhaseTotals,
    ) -> Result<Option<VtpDatabaseSnapshot>, Error> {
        let request = VtpDatabaseRequestProbe::new(context.source, scope, request_limits)
            .map_err(Error::encoding)?;
        let mut request_link = match session_options::open_consented(
            context.helper,
            &context.options.scope.interface,
            context.info,
            &request,
            (
                context.options.allow_database_request,
                context.options.dedicated_interface,
            ),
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
        totals.record(&sent, PhaseKind::Send);
        if sent.sent_packets() != 1 || cancelled.load(Ordering::Acquire) {
            totals.record_close(request_link.close());
            return Ok(None);
        }
        collect_after_request(context, request_link, admitted, cancelled, totals)
    }

    fn collect_after_request(
        context: &RequestContext<'_>,
        mut request_link: HelperLink,
        admitted: Instant,
        cancelled: &AtomicBool,
        totals: &mut PhaseTotals,
    ) -> Result<Option<VtpDatabaseSnapshot>, Error> {
        let response_limits = match totals.remaining_limits(context.limits, context.deadline) {
            Ok(Some(value)) => value,
            Ok(None) => {
                totals.record_close(request_link.close());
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
        let (report, close_error) = session_options::finish(response_result, close)?;
        totals.record_close_error(close_error.as_ref());
        totals.rejected = totals.rejected.saturating_add(report.rejected_messages());
        totals.record(report.summary(), PhaseKind::Receive);
        Ok(report.snapshot().cloned())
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
        totals: &PhaseTotals,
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
                interface: options.scope.interface.name(),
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
                rejected_messages: totals.rejected,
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
            OutputFormat::Json => crate::safe_json::write_compact_line(output, &report)?,
        }
        Ok(outcome)
    }

    fn snapshot_view(snapshot: &VtpDatabaseSnapshot) -> Result<Snapshot, Error> {
        let vlans = map_entries(snapshot.vlans(), |vlan| {
            Ok(VlanEntry {
                id: vlan.id(),
                status: vlan.status(),
                vlan_type: vlan.vlan_type(),
                mtu: vlan.mtu(),
                said: vlan.said(),
                name_hex: crate::report_common::frame_hex(vlan.name())?,
                tlvs: map_entries(vlan.tlvs(), |tlv| {
                    Ok(Tlv {
                        tag: tlv.tag,
                        values: tlv.values.clone(),
                    })
                })?,
            })
        })?;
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
