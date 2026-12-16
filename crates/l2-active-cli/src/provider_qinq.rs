//! Execute a finite authenticated provider-QinQ matrix across two dedicated interfaces

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, Error, OutputFormat, ProviderQinQArgs};

const OPERATION: &str = "provider_qinq_matrix";

pub fn run(
    options: &ProviderQinQArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    validate_options(options)?;
    if cancelled.load(Ordering::Acquire) {
        return crate::preflight::write_stopped(
            OPERATION,
            &options.source_interface,
            None,
            format,
            output,
            crate::preflight::PreflightStop::Cancelled,
            crate::preflight::HelperStage::NotStarted,
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (options, format, cancelled, output);
        Err(Error::Unsupported(OPERATION))
    }

    #[cfg(target_os = "linux")]
    {
        linux::run(options, format, cancelled, output)
    }
}

fn validate_options(options: &ProviderQinQArgs) -> Result<(), Error> {
    if options.source_interface == options.receive_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider-QinQ source and receive interfaces must be distinct",
        )));
    }
    if !options.allow_provider_qinq || !options.dedicated_interfaces {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "provider-QinQ assessment requires disruption consent and two dedicated interfaces",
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
        time::{Duration, Instant},
    };

    use l2_active::{
        Limits, RunSummary, StopReason,
        dot1q::{
            ProviderQinQMatrix, ProviderQinQMonitor, ProviderQinQProbe, ProviderQinQReport,
            QinQStack, QinQTpid, QinQTransformation,
        },
    };
    use l2_active_linux::{ActiveAssessmentAcknowledgement, HelperLink, InterfaceInfo};
    use l2_onpath::MacAddress;
    use serde::Serialize;

    use super::OPERATION;
    use crate::{
        ActiveOutcome, Error, OutputFormat, ProviderQinQArgs, QinQExpectedTransformation,
        format_mac,
        preflight::{HelperStage, PreflightStop},
        report_common, session_options,
    };

    const LIMITATION: &str = "Each result authenticates the canary payload and classifies the observed tag stack; it does not prove provider policy intent, end-to-end service isolation beyond the selected interfaces, or behavior outside the finite matrix";

    struct CellExecution {
        stack: QinQStack,
        tx_summary: RunSummary,
        tx_close_error: Option<io::Error>,
        report: ProviderQinQReport,
        rx_close_error: Option<io::Error>,
    }

    struct MatrixContext<'a> {
        helper: &'a Path,
        options: &'a ProviderQinQArgs,
        source_info: &'a InterfaceInfo,
        receive_info: &'a InterfaceInfo,
        source_mac: MacAddress,
        receive_mac: MacAddress,
        cell_limits: Limits,
        acknowledgement: ActiveAssessmentAcknowledgement,
    }

    struct MatrixSummary<'a> {
        options: &'a ProviderQinQArgs,
        limits: Limits,
        source_info: &'a InterfaceInfo,
        receive_info: &'a InterfaceInfo,
        expected_cells: usize,
        cells: &'a [CellExecution],
        cancelled: bool,
    }

    fn write_stopped(
        options: &ProviderQinQArgs,
        format: OutputFormat,
        output: &mut impl Write,
        stop: PreflightStop,
        stage: HelperStage,
    ) -> Result<ActiveOutcome, Error> {
        crate::preflight::write_stopped(
            OPERATION,
            &options.source_interface,
            None,
            format,
            output,
            stop,
            stage,
        )
    }

    pub(super) fn run(
        options: &ProviderQinQArgs,
        format: OutputFormat,
        cancelled: &AtomicBool,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let matrix = matrix(options)?;
        let helper = session_options::helper(options.session.helper.as_deref())?;
        let (total_limits, global_deadline) = session_options::start(&options.session)?;
        let lookup_deadline = crate::preflight::lookup_deadline(global_deadline)?;
        let (source_info, receive_info) = match crate::preflight::discover_pair_or_stop(
            &options.source_interface,
            &options.receive_interface,
            lookup_deadline,
            cancelled,
        )? {
            crate::preflight::Step::Stopped(stop) => {
                return write_stopped(options, format, output, stop, HelperStage::NotStarted);
            }
            crate::preflight::Step::Ready(pair) => *pair,
        };
        validate_interfaces(&source_info, &receive_info)?;
        let cell_limits = partition_limits(total_limits, matrix.cells().len())?;
        let context = MatrixContext {
            helper: &helper,
            options,
            source_info: &source_info,
            receive_info: &receive_info,
            source_mac: MacAddress::new(source_info.mac()).map_err(Error::Address)?,
            receive_mac: MacAddress::new(receive_info.mac()).map_err(Error::Address)?,
            cell_limits,
            acknowledgement: ActiveAssessmentAcknowledgement::new(
                options.allow_provider_qinq,
                options.dedicated_interfaces,
            )
            .map_err(Error::Scope)?,
        };
        let mut executions = Vec::new();
        executions
            .try_reserve_exact(matrix.cells().len())
            .map_err(|_| Error::Allocation)?;
        let mut stopped_by_cancel = false;

        for stack in matrix.cells().iter().copied() {
            if cancelled.load(Ordering::Acquire) {
                stopped_by_cancel = true;
                break;
            }
            if Instant::now() >= global_deadline {
                break;
            }
            let deadline = cell_deadline(cell_limits, global_deadline)?;
            match execute_cell(&context, stack, deadline, cancelled)? {
                CellStep::Completed(cell) => executions.push(*cell),
                CellStep::Stopped(stop) => {
                    if executions.is_empty() {
                        return write_stopped(options, format, output, stop, HelperStage::Opening);
                    }
                    stopped_by_cancel |= matches!(stop, PreflightStop::Cancelled);
                    break;
                }
            }
        }
        let summary = MatrixSummary {
            options,
            limits: total_limits,
            source_info: &source_info,
            receive_info: &receive_info,
            expected_cells: matrix.cells().len(),
            cells: &executions,
            cancelled: stopped_by_cancel || cancelled.load(Ordering::Acquire),
        };
        write_result(&summary, format, output)
    }

    fn matrix(options: &ProviderQinQArgs) -> Result<ProviderQinQMatrix, Error> {
        let cells = options
            .cells
            .iter()
            .copied()
            .map(|cell| cell.stack().map_err(Error::encoding))
            .collect::<Result<Vec<_>, _>>()?;
        ProviderQinQMatrix::new(cells).map_err(Error::encoding)
    }

    fn validate_interfaces(source: &InterfaceInfo, receiver: &InterfaceInfo) -> Result<(), Error> {
        if source.identity() == receiver.identity() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider-QinQ selectors resolved to the same kernel interface",
            )));
        }
        if source.vlan().is_some() || receiver.vlan().is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::Unsupported,
                "provider-QinQ assessment requires two non-VLAN interfaces",
            )));
        }
        Ok(())
    }

    fn partition_limits(total: Limits, cells: usize) -> Result<Limits, Error> {
        let count = u32::try_from(cells).map_err(|_| Error::Allocation)?;
        let timeout_millis = total.timeout().as_millis() / u128::from(count);
        if timeout_millis == 0
            || total.max_received_packets() < count
            || total.max_received_bytes() < u64::from(count)
        {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider-QinQ total timeout and receive budgets must allocate at least one unit per matrix cell",
            )));
        }
        let timeout_millis = u64::try_from(timeout_millis).map_err(|_| Error::Allocation)?;
        Limits::new(
            Duration::from_millis(timeout_millis),
            total.max_received_packets() / count,
            total.max_received_bytes() / u64::from(count),
        )
        .map_err(Error::Plan)
    }

    fn cell_deadline(limits: Limits, global: Instant) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(limits.timeout())
            .map(|deadline| deadline.min(global))
            .ok_or(Error::Run(l2_active::RunError::DeadlineOverflow))
    }

    enum CellStep {
        Completed(Box<CellExecution>),
        Stopped(PreflightStop),
    }

    enum CellLinks {
        Open(Box<(HelperLink, HelperLink)>),
        Stopped(PreflightStop),
    }

    fn open_cell_links(
        context: &MatrixContext<'_>,
        monitor: &ProviderQinQMonitor,
        probe: &ProviderQinQProbe,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<CellLinks, Error> {
        // Install the exact receive filter before the corresponding matrix cell can be transmitted
        let rx_link = match HelperLink::open_extended(
            context.helper,
            &context.options.receive_interface,
            context.receive_info,
            monitor,
            None,
            deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                return crate::preflight::open_failure(error, cancelled).map(CellLinks::Stopped);
            }
        };
        let tx_link = match HelperLink::open_extended(
            context.helper,
            &context.options.source_interface,
            context.source_info,
            probe,
            Some(context.acknowledgement),
            deadline,
            cancelled,
        ) {
            Ok(link) => link,
            Err(error) => {
                if rx_link.close().is_err() {
                    return Err(Error::Helper(io::Error::other(format!(
                        "{error}; receive helper close failed"
                    ))));
                }
                return crate::preflight::open_failure(error, cancelled).map(CellLinks::Stopped);
            }
        };
        Ok(CellLinks::Open(Box::new((rx_link, tx_link))))
    }

    fn execute_cell(
        context: &MatrixContext<'_>,
        stack: QinQStack,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<CellStep, Error> {
        let (canary, key) = crate::canary_assess::fresh_canary()?;
        let probe = ProviderQinQProbe::new(
            context.source_mac,
            context.receive_mac.bytes(),
            stack,
            &canary,
            &key,
            context.cell_limits,
        )
        .map_err(Error::encoding)?;
        let monitor =
            ProviderQinQMonitor::new(context.receive_mac, &canary, stack, context.cell_limits);

        let (mut rx_link, mut tx_link) =
            match open_cell_links(context, &monitor, &probe, deadline, cancelled)? {
                CellLinks::Open(links) => *links,
                CellLinks::Stopped(stop) => return Ok(CellStep::Stopped(stop)),
            };
        let admitted = deadline.min(tx_link.deadline()).min(rx_link.deadline());
        let tx_result = probe.send_until(&mut tx_link, cancelled, admitted);
        let tx_close = tx_link.close();
        let (tx_summary, tx_close_error) = match session_options::finish(tx_result, tx_close) {
            Ok(result) => result,
            Err(error) => {
                if let Err(rx_close) = rx_link.close() {
                    if let Error::Run(preparation) = error {
                        return Err(Error::Cleanup {
                            preparation,
                            close: rx_close,
                        });
                    }
                    return Err(Error::Helper(io::Error::other(format!(
                        "{error}; receive helper close failed: {rx_close}"
                    ))));
                }
                return Err(error);
            }
        };
        let rx_result = monitor.collect_until(&mut rx_link, &key, cancelled, admitted);
        let (report, rx_close_error) = session_options::finish(rx_result, rx_link.close())?;
        Ok(CellStep::Completed(Box::new(CellExecution {
            stack,
            tx_summary,
            tx_close_error,
            report,
            rx_close_error,
        })))
    }

    fn write_result(
        summary: &MatrixSummary<'_>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let outcome = matrix_outcome(summary);
        let status = matrix_status(outcome);
        match format {
            OutputFormat::Text => write_text(summary, status, outcome, output)?,
            OutputFormat::Json => {
                let report = JsonReport::new(status, outcome, summary)?;
                crate::safe_json::write_compact_line(output, &report)?;
            }
        }
        Ok(outcome)
    }

    fn write_text(
        summary: &MatrixSummary<'_>,
        status: &'static str,
        outcome: ActiveOutcome,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        writeln!(
            output,
            "Provider-QinQ matrix: {status}  completion: {}  cells: {}/{}",
            crate::report_common::completion_name(outcome),
            summary.cells.len(),
            summary.expected_cells,
        )
        .map_err(Error::Output)?;
        writeln!(
            output,
            "Source {} ({})  receiver {} ({})  expected: {}",
            summary.options.source_interface.name().escape_debug(),
            format_mac(summary.source_info.mac()),
            summary.options.receive_interface.name().escape_debug(),
            format_mac(summary.receive_info.mac()),
            expected_name(summary.options.expect),
        )
        .map_err(Error::Output)?;
        for (index, cell) in summary.cells.iter().enumerate() {
            writeln!(
                output,
                "Cell {}: outer {}:{} pcp={} dei={}  inner {}:{} pcp={} dei={}  result={}  tx={}  authenticated={}",
                index + 1,
                tpid_name(cell.stack.outer().tpid()),
                cell.stack.outer().vlan(),
                cell.stack.outer().pcp(),
                cell.stack.outer().dei(),
                tpid_name(cell.stack.inner().tpid()),
                cell.stack.inner().vlan(),
                cell.stack.inner().pcp(),
                cell.stack.inner().dei(),
                observed_name(observed(cell)),
                cell.tx_summary.sent_packets(),
                cell.report.arrived(),
            )
            .map_err(Error::Output)?;
        }
        writeln!(output, "{LIMITATION}").map_err(Error::Output)
    }

    fn matrix_outcome(summary: &MatrixSummary<'_>) -> ActiveOutcome {
        if summary.cancelled
            || summary.cells.iter().any(|cell| {
                cell.tx_summary.stop_reason() == StopReason::Cancelled
                    || cell.report.summary().stop_reason() == StopReason::Cancelled
            })
        {
            return ActiveOutcome::Cancelled;
        }
        if summary.cells.len() != summary.expected_cells
            || summary.cells.iter().any(cell_incomplete)
        {
            return ActiveOutcome::Incomplete;
        }
        if summary
            .cells
            .iter()
            .any(|cell| observed(cell) != Some(expected_transformation(summary.options.expect)))
        {
            ActiveOutcome::Findings
        } else {
            ActiveOutcome::Completed
        }
    }

    fn cell_incomplete(cell: &CellExecution) -> bool {
        let rx = cell.report.summary();
        cell.tx_summary.sent_packets() != 1
            || report_common::has_errors(&cell.tx_summary)
            || cell.tx_summary.total_received_packets().is_none()
            || cell.tx_summary.total_received_bytes().is_none()
            || !matches!(cell.tx_summary.stop_reason(), StopReason::Deadline)
            || cell.tx_close_error.is_some()
            || !cell.report.arrived()
            || report_common::has_errors(rx)
            || rx.total_received_packets().is_none()
            || rx.total_received_bytes().is_none()
            || rx.capture_loss() != Some(0)
            || rx.capture_backlog() != Some(false)
            || rx.truncated_packets() != 0
            || rx.unscoped_packets() != 0
            || !matches!(
                rx.stop_reason(),
                StopReason::ObservationLimit | StopReason::Deadline
            )
            || cell.rx_close_error.is_some()
    }

    fn observed(cell: &CellExecution) -> Option<QinQTransformation> {
        cell.report
            .observations()
            .first()
            .map(l2_active::dot1q::ProviderQinQObservation::transformation)
    }

    const fn expected_transformation(value: QinQExpectedTransformation) -> QinQTransformation {
        match value {
            QinQExpectedTransformation::Intact => QinQTransformation::Intact,
            QinQExpectedTransformation::OuterPopped => QinQTransformation::OuterTagPopped,
            QinQExpectedTransformation::AllPopped => QinQTransformation::AllTagsPopped,
        }
    }

    const fn matrix_status(outcome: ActiveOutcome) -> &'static str {
        match outcome {
            ActiveOutcome::Completed => "matched_expected",
            ActiveOutcome::Findings => "unexpected_transformation",
            ActiveOutcome::Incomplete => "incomplete",
            ActiveOutcome::Cancelled => "cancelled",
        }
    }

    const fn expected_name(value: QinQExpectedTransformation) -> &'static str {
        transformation_name(expected_transformation(value))
    }

    const fn observed_name(value: Option<QinQTransformation>) -> &'static str {
        match value {
            Some(value) => transformation_name(value),
            None => "not_observed",
        }
    }

    const fn transformation_name(value: QinQTransformation) -> &'static str {
        match value {
            QinQTransformation::Intact => "intact",
            QinQTransformation::OuterTagPopped => "outer_popped",
            QinQTransformation::AllTagsPopped => "all_popped",
        }
    }

    const fn tpid_name(value: QinQTpid) -> &'static str {
        match value {
            QinQTpid::Customer => "8100",
            QinQTpid::Service => "88a8",
        }
    }

    #[derive(Serialize)]
    struct JsonReport<'a> {
        operation: &'static str,
        status: &'static str,
        completion: &'static str,
        scope: JsonScope<'a>,
        limits: JsonLimits,
        cells_completed: usize,
        cells_expected: usize,
        cells: Vec<JsonCell>,
        limitation: &'static str,
    }

    impl<'a> JsonReport<'a> {
        fn new(
            status: &'static str,
            outcome: ActiveOutcome,
            summary: &MatrixSummary<'a>,
        ) -> Result<Self, Error> {
            let mut cells = Vec::new();
            cells
                .try_reserve_exact(summary.cells.len())
                .map_err(|_| Error::Allocation)?;
            for entry in summary.cells.iter().enumerate() {
                cells.push(JsonCell::from_entry(entry));
            }
            Ok(Self {
                operation: OPERATION,
                status,
                completion: crate::report_common::completion_name(outcome),
                scope: JsonScope {
                    source_interface: summary.options.source_interface.name(),
                    source_mac: format_mac(summary.source_info.mac()),
                    receive_interface: summary.options.receive_interface.name(),
                    receive_mac: format_mac(summary.receive_info.mac()),
                    expected_transformation: expected_name(summary.options.expect),
                    dedicated_interfaces_acknowledged: summary.options.dedicated_interfaces,
                },
                limits: JsonLimits {
                    timeout_ms: u64::try_from(summary.limits.timeout().as_millis())
                        .unwrap_or(u64::MAX),
                    max_received_packets: summary.limits.max_received_packets(),
                    max_received_bytes: summary.limits.max_received_bytes(),
                },
                cells_completed: summary.cells.len(),
                cells_expected: summary.expected_cells,
                cells,
                limitation: LIMITATION,
            })
        }
    }

    #[derive(Serialize)]
    struct JsonScope<'a> {
        source_interface: &'a str,
        source_mac: String,
        receive_interface: &'a str,
        receive_mac: String,
        expected_transformation: &'static str,
        dedicated_interfaces_acknowledged: bool,
    }

    #[derive(Serialize)]
    struct JsonLimits {
        timeout_ms: u64,
        max_received_packets: u32,
        max_received_bytes: u64,
    }

    #[derive(Serialize)]
    struct JsonTag {
        tpid: &'static str,
        vlan: u16,
        pcp: u8,
        dei: bool,
    }

    #[derive(Serialize)]
    struct JsonCell {
        index: usize,
        outer: JsonTag,
        inner: JsonTag,
        transformation: &'static str,
        authenticated: bool,
        invalid_canaries: u32,
        unmatched_packets: u32,
        tx: JsonTx,
        rx: JsonRx,
        cleanup: JsonCleanup,
    }

    impl JsonCell {
        fn from_entry((index, cell): (usize, &CellExecution)) -> Self {
            Self {
                index: index + 1,
                outer: json_tag(cell.stack.outer()),
                inner: json_tag(cell.stack.inner()),
                transformation: observed_name(observed(cell)),
                authenticated: cell.report.arrived(),
                invalid_canaries: cell.report.invalid_canaries(),
                unmatched_packets: cell.report.unmatched_packets(),
                tx: JsonTx {
                    accepted_packets: cell.tx_summary.sent_packets(),
                    accepted_bytes: cell.tx_summary.sent_bytes(),
                    delivery_confirmed: false,
                },
                rx: JsonRx {
                    received_packets: cell.report.summary().received_packets(),
                    received_bytes: cell.report.summary().received_bytes(),
                    capture_loss: cell.report.summary().capture_loss(),
                    capture_backlog: cell.report.summary().capture_backlog(),
                    truncated_packets: cell.report.summary().truncated_packets(),
                },
                cleanup: JsonCleanup {
                    confirmed: cell.tx_close_error.is_none() && cell.rx_close_error.is_none(),
                },
            }
        }
    }

    const fn json_tag(tag: l2_active::dot1q::QinQTag) -> JsonTag {
        JsonTag {
            tpid: tpid_name(tag.tpid()),
            vlan: tag.vlan(),
            pcp: tag.pcp(),
            dei: tag.dei(),
        }
    }

    #[derive(Serialize)]
    struct JsonTx {
        accepted_packets: u32,
        accepted_bytes: u64,
        delivery_confirmed: bool,
    }

    #[derive(Serialize)]
    struct JsonRx {
        received_packets: u32,
        received_bytes: u64,
        capture_loss: Option<u64>,
        capture_backlog: Option<bool>,
        truncated_packets: u32,
    }

    #[derive(Serialize)]
    struct JsonCleanup {
        confirmed: bool,
    }
}
