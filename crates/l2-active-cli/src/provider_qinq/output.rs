//! Text and JSON report formatting for provider-QinQ matrix assessments

use std::io::Write;

use l2_active::{
    StopReason,
    dot1q::{QinQTpid, QinQTransformation},
};
use serde::Serialize;

use super::{
    entry::OPERATION,
    execution::{CellExecution, MatrixSummary},
};
use crate::{
    ActiveOutcome, Error, MacText, OutputFormat, QinQExpectedTransformation,
    report_common::{self, LimitsView},
};

const LIMITATION: &str = "Each result authenticates the canary payload and classifies the observed tag stack; it does not prove provider policy intent, end-to-end service isolation beyond the selected interfaces, or behavior outside the finite matrix";

pub(super) fn write_result(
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
        MacText(summary.source_info.mac()),
        summary.options.receive_interface.name().escape_debug(),
        MacText(summary.receive_info.mac()),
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
    if summary.cells.len() != summary.expected_cells || summary.cells.iter().any(cell_incomplete) {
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
    limits: LimitsView,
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
                source_mac: MacText(summary.source_info.mac()),
                receive_interface: summary.options.receive_interface.name(),
                receive_mac: MacText(summary.receive_info.mac()),
                expected_transformation: expected_name(summary.options.expect),
                dedicated_interfaces_acknowledged: summary.options.dedicated_interfaces,
            },
            limits: LimitsView::new(summary.limits),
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
    source_mac: MacText,
    receive_interface: &'a str,
    receive_mac: MacText,
    expected_transformation: &'static str,
    dedicated_interfaces_acknowledged: bool,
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
