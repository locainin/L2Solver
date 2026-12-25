//! Linux execution engine for finite provider-QinQ matrix cells

use std::{
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use l2_active::{
    Limits, RunSummary,
    dot1q::{
        ProviderQinQMatrix, ProviderQinQMonitor, ProviderQinQProbe, ProviderQinQReport, QinQStack,
    },
};
use l2_active_linux::{ActiveAssessmentAcknowledgement, HelperLink, InterfaceInfo};
use l2_core::MacAddress;

use super::{entry::OPERATION, output::write_result};
use crate::{
    ActiveOutcome, Error, OutputFormat, ProviderQinQArgs,
    preflight::{HelperStage, PreflightStop},
    session_options::{self, PairIdentityCheck},
};

pub(super) struct CellExecution {
    pub(super) stack: QinQStack,
    pub(super) tx_summary: RunSummary,
    pub(super) tx_close_error: Option<io::Error>,
    pub(super) report: ProviderQinQReport,
    pub(super) rx_close_error: Option<io::Error>,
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

pub(super) struct MatrixSummary<'a> {
    pub(super) options: &'a ProviderQinQArgs,
    pub(super) limits: Limits,
    pub(super) source_info: &'a InterfaceInfo,
    pub(super) receive_info: &'a InterfaceInfo,
    pub(super) expected_cells: usize,
    pub(super) cells: &'a [CellExecution],
    pub(super) cancelled: bool,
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
    session_options::validate_distinct_physical_pair(
        &source_info,
        &receive_info,
        PairIdentityCheck::DistinctInterface,
        "provider-QinQ",
    )?;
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
