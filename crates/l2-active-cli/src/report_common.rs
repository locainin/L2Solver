//! Shared collection quality and presentation for native operations

use std::{fmt, io};

use l2_active::{Limits, NeighborStatus, RunSummary, StopReason};
use l2_active_linux::{InterfaceSelector, VlanInfo};
use l2_capture::CapturedFrame;
use serde::Serialize;

use super::{
    ActiveOutcome, Error, OutputFormat, error::io_error_code, interface_view::InterfaceView,
};

#[cfg(test)]
#[path = "../tests/reporting/mod.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendMode {
    Single,
    SendOnly,
    Burst(u32),
    BurstOrObservation(u32),
    BurstOrInterfaceDown(u32),
    Listen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    Observed,
    Findings,
    Inconclusive,
}

impl Evidence {
    pub const fn observed(observed: bool) -> Self {
        if observed {
            Self::Observed
        } else {
            Self::Inconclusive
        }
    }
}

pub fn outcome(
    summary: &RunSummary,
    mode: SendMode,
    evidence: Evidence,
    close_error: Option<&io::Error>,
) -> ActiveOutcome {
    if summary.stop_reason() == StopReason::Cancelled {
        return ActiveOutcome::Cancelled;
    }
    if !complete(summary, mode, close_error) {
        return ActiveOutcome::Incomplete;
    }
    match evidence {
        Evidence::Findings => ActiveOutcome::Findings,
        Evidence::Observed => ActiveOutcome::Completed,
        Evidence::Inconclusive => ActiveOutcome::Incomplete,
    }
}

pub const fn has_errors(summary: &RunSummary) -> bool {
    summary.transport_error().is_some()
        || summary.loss_error().is_some()
        || summary.accounting_error().is_some()
        || summary.backlog_error().is_some()
}

pub fn complete(summary: &RunSummary, mode: SendMode, close_error: Option<&io::Error>) -> bool {
    let base_ok = summary.total_received_packets().is_some()
        && summary.total_received_bytes().is_some()
        && !has_errors(summary)
        && close_error.is_none();
    if mode == SendMode::SendOnly {
        // Send-only operations do not enter receive collection, so capture loss/backlog remain unset
        return summary.stop_reason() == StopReason::Deadline
            && summary.sent_packets() == 1
            && base_ok;
    }
    let operation_complete = match mode {
        SendMode::Single => {
            summary.stop_reason() == StopReason::Deadline && summary.sent_packets() == 1
        }
        SendMode::Burst(expected) => {
            summary.stop_reason() == StopReason::Deadline && summary.sent_packets() == expected
        }
        SendMode::BurstOrObservation(expected) => {
            matches!(
                summary.stop_reason(),
                StopReason::Deadline | StopReason::ObservationLimit
            ) && summary.sent_packets() == expected
        }
        SendMode::BurstOrInterfaceDown(expected) => match summary.stop_reason() {
            StopReason::Deadline => summary.sent_packets() == expected,
            StopReason::InterfaceDown => summary.sent_packets() != 0,
            _ => false,
        },
        SendMode::Listen => {
            summary.stop_reason() == StopReason::Deadline
                && !summary.send_attempted()
                && summary.sent_packets() == 0
        }
        SendMode::SendOnly => false,
    };
    operation_complete
        && summary.capture_loss() == Some(0)
        && summary.capture_backlog() == Some(false)
        && summary.truncated_packets() == 0
        && summary.unscoped_packets() == 0
        && base_ok
}

#[derive(Debug, Serialize)]
pub struct LimitsView {
    requested_timeout_ms: u128,
    received_packets: u32,
    received_bytes: u64,
}

impl LimitsView {
    pub const fn new(limits: Limits) -> Self {
        Self {
            requested_timeout_ms: limits.timeout().as_millis(),
            received_packets: limits.max_received_packets(),
            received_bytes: limits.max_received_bytes(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Transmit {
    attempted: bool,
    attempt_scope: &'static str,
    acceptance: &'static str,
    accepted_packets: u32,
    accepted_bytes: u64,
    delivery_confirmed: bool,
}

#[derive(Debug, Serialize)]
struct Receive {
    setup_packets: Option<u32>,
    setup_bytes: Option<u64>,
    // Setup drains and protocol collection have separate resource counters
    collection_packets: u32,
    collection_bytes: u64,
    total_packets: Option<u64>,
    total_bytes: Option<u64>,
    outbound_packets: u32,
    truncated_packets: u32,
    unscoped_packets: u32,
    capture_loss: Option<u64>,
    final_backlog: Option<bool>,
}

#[derive(Debug, Serialize)]
struct Diagnostic {
    code: &'static str,
    message: String,
}

#[derive(Debug, Serialize)]
struct Cleanup {
    confirmed: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct QualityView {
    capture_scope: &'static str,
    tx: Transmit,
    rx: Receive,
    stop_reason: &'static str,
    transport_error: Option<Diagnostic>,
    loss_error: Option<Diagnostic>,
    accounting_error: Option<Diagnostic>,
    backlog_error: Option<Diagnostic>,
    cleanup: Cleanup,
}

impl QualityView {
    pub fn new(summary: &RunSummary, close_error: Option<&io::Error>) -> Self {
        Self::with_diagnostics(summary, close_error, DiagnosticDetail::Full)
    }

    pub fn codes_only(summary: &RunSummary, close_error: Option<&io::Error>) -> Self {
        Self::with_diagnostics(summary, close_error, DiagnosticDetail::CodesOnly)
    }

    fn with_diagnostics(
        summary: &RunSummary,
        close_error: Option<&io::Error>,
        detail: DiagnosticDetail,
    ) -> Self {
        let render: fn(&io::Error) -> Diagnostic = match detail {
            DiagnosticDetail::Full => diagnostic,
            DiagnosticDetail::CodesOnly => code_only_diagnostic,
        };
        Self {
            capture_scope: "inbound_fixed_profile",
            tx: Transmit {
                attempted: summary.send_attempted(),
                attempt_scope: "link_send_call",
                acceptance: acceptance(summary),
                accepted_packets: summary.sent_packets(),
                accepted_bytes: summary.sent_bytes(),
                delivery_confirmed: false,
            },
            rx: Receive {
                setup_packets: summary
                    .pre_send_usage()
                    .map(l2_active::PreSendUsage::packets),
                setup_bytes: summary.pre_send_usage().map(l2_active::PreSendUsage::bytes),
                collection_packets: summary.received_packets(),
                collection_bytes: summary.received_bytes(),
                total_packets: summary.total_received_packets(),
                total_bytes: summary.total_received_bytes(),
                outbound_packets: summary.outbound_packets(),
                truncated_packets: summary.truncated_packets(),
                unscoped_packets: summary.unscoped_packets(),
                capture_loss: summary.capture_loss(),
                final_backlog: summary.capture_backlog(),
            },
            stop_reason: stop_name(summary.stop_reason()),
            transport_error: summary.transport_error().map(render),
            loss_error: summary.loss_error().map(render),
            accounting_error: summary.accounting_error().map(render),
            backlog_error: summary.backlog_error().map(render),
            cleanup: Cleanup {
                confirmed: close_error.is_none(),
                error: close_error.map(|error| match detail {
                    DiagnosticDetail::Full => error.to_string(),
                    DiagnosticDetail::CodesOnly => io_error_code(error).to_owned(),
                }),
            },
        }
    }
}

#[derive(Clone, Copy)]
enum DiagnosticDetail {
    Full,
    CodesOnly,
}

pub const fn acceptance(summary: &RunSummary) -> &'static str {
    if summary.sent_packets() > 0 {
        "confirmed"
    } else if summary.send_attempted() {
        "unconfirmed"
    } else {
        "not_attempted"
    }
}

pub const fn completion_name(outcome: ActiveOutcome) -> &'static str {
    match outcome {
        ActiveOutcome::Completed | ActiveOutcome::Findings => "complete",
        ActiveOutcome::Incomplete => "incomplete",
        ActiveOutcome::Cancelled => "cancelled",
    }
}

pub const fn stop_name(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Deadline => "deadline",
        StopReason::BackendDeadline => "backend_deadline",
        StopReason::Cancelled => "cancelled",
        StopReason::InterfaceDown => "interface_down",
        StopReason::PacketLimit => "packet_limit",
        StopReason::ByteLimit => "byte_limit",
        StopReason::ObservationLimit => "observation_limit",
        StopReason::TransportError => "transport_error",
        StopReason::BackendViolation => "backend_violation",
        StopReason::AccountingUnavailable => "accounting_unavailable",
    }
}

fn diagnostic(error: &io::Error) -> Diagnostic {
    Diagnostic {
        code: io_error_code(error),
        message: error.to_string(),
    }
}

fn code_only_diagnostic(error: &io::Error) -> Diagnostic {
    let code = io_error_code(error);
    Diagnostic {
        code,
        message: code.to_owned(),
    }
}

pub fn frame_hex(bytes: &[u8]) -> Result<String, Error> {
    let capacity = bytes.len().checked_mul(2).ok_or(Error::Allocation)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Allocation)?;
    output.resize(capacity, 0);
    for (pair, &byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [crate::hex_digit(byte >> 4), crate::hex_digit(byte)];
    }
    String::from_utf8(output).map_err(|_| Error::Allocation)
}

pub fn write_text_quality(
    summary: &RunSummary,
    close_error: Option<&io::Error>,
    output: &mut impl io::Write,
) -> Result<(), Error> {
    writeln!(output, "Capture counts cover inbound candidates admitted by the operation profile; outgoing, excluded traffic, and physical NIC visibility are not assessed")
        .map_err(Error::Output)?;
    writeln!(output, "Send called: {}; socket acceptance: {}; accepted: {} packets, {} bytes; physical delivery unconfirmed",
        summary.send_attempted(), acceptance(summary), summary.sent_packets(), summary.sent_bytes())
        .map_err(Error::Output)?;
    writeln!(
        output,
        "Captured totals: {} packets, {} bytes; collection: {} packets, {} bytes",
        OptionalCount(summary.total_received_packets()),
        OptionalCount(summary.total_received_bytes()),
        summary.received_packets(),
        summary.received_bytes()
    )
    .map_err(Error::Output)?;
    writeln!(
        output,
        "Outbound: {}; truncated: {}; out of scope: {}; capture loss: {}; final backlog: {}",
        summary.outbound_packets(),
        summary.truncated_packets(),
        summary.unscoped_packets(),
        OptionalCount(summary.capture_loss()),
        match summary.capture_backlog() {
            Some(true) => "present",
            Some(false) => "none at sample",
            None => "unavailable",
        }
    )
    .map_err(Error::Output)?;
    // Failure diagnostics accompany retained evidence instead of replacing it
    for (stage, error) in [
        ("Transport", summary.transport_error()),
        ("Capture loss", summary.loss_error()),
        ("Accounting", summary.accounting_error()),
        ("Backlog", summary.backlog_error()),
    ] {
        if let Some(error) = error {
            writeln!(
                output,
                "{stage} error ({}): {}",
                io_error_code(error),
                error.to_string().escape_debug()
            )
            .map_err(Error::Output)?;
        }
    }
    match close_error {
        Some(error) => writeln!(
            output,
            "Helper cleanup: unconfirmed ({})",
            error.to_string().escape_debug()
        ),
        None => writeln!(output, "Helper cleanup: confirmed"),
    }
    .map_err(Error::Output)
}

struct OptionalCount(Option<u64>);

impl fmt::Display for OptionalCount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(count) => write!(formatter, "{count}"),
            None => formatter.write_str("unavailable"),
        }
    }
}

#[derive(Serialize)]
pub struct CapturedFrameView {
    captured_bytes: usize,
    original_bytes: u32,
    frame_hex: String,
}

impl CapturedFrameView {
    pub fn new(frame: &CapturedFrame) -> Result<Self, Error> {
        Ok(Self {
            captured_bytes: frame.captured_len(),
            original_bytes: frame.metadata().original_len(),
            frame_hex: frame_hex(frame.bytes())?,
        })
    }
}

pub fn map_entries<'a, T, U>(
    items: &'a [T],
    mut f: impl FnMut(&'a T) -> Result<U, Error>,
) -> Result<Vec<U>, Error> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(items.len())
        .map_err(|_| Error::Allocation)?;
    for item in items {
        values.push(f(item)?);
    }
    Ok(values)
}

pub const fn expected_match_label(matched: Option<bool>) -> &'static str {
    match matched {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not specified",
    }
}

pub const fn neighbor_evidence(status: NeighborStatus, conflicts: bool) -> Evidence {
    match status {
        NeighborStatus::Inconclusive => Evidence::Inconclusive,
        NeighborStatus::UnexpectedIdentity => Evidence::Findings,
        NeighborStatus::Observed if conflicts => Evidence::Findings,
        NeighborStatus::Observed => Evidence::Observed,
    }
}

pub const fn neighbor_status_name(status: NeighborStatus) -> &'static str {
    match status {
        NeighborStatus::Observed => "observed",
        NeighborStatus::UnexpectedIdentity => "unexpected_identity",
        NeighborStatus::Inconclusive => "inconclusive",
    }
}

pub struct ProbeHeader<'a> {
    pub operation: &'static str,
    pub status: &'static str,
    pub evidence: Evidence,
    pub interface: &'a InterfaceSelector,
    pub vlan: Option<VlanInfo>,
    pub limits: Limits,
    pub summary: &'a RunSummary,
    pub send_mode: SendMode,
    pub close_error: Option<&'a io::Error>,
    pub limitation: &'static str,
}

#[derive(Serialize)]
struct ProbeScope<'a, S> {
    #[serde(flatten)]
    interface: InterfaceView<'a>,
    #[serde(flatten)]
    details: S,
}

#[derive(Serialize)]
struct ProbeReport<'a, S, B> {
    operation: &'static str,
    status: &'static str,
    completion: &'static str,
    scope: ProbeScope<'a, S>,
    limits: LimitsView,
    #[serde(flatten)]
    quality: QualityView,
    #[serde(flatten)]
    body: B,
    limitation: &'static str,
}

pub fn write_probe_header(
    label: &str,
    scope: &InterfaceView<'_>,
    status: &str,
    outcome: ActiveOutcome,
    summary: &RunSummary,
    output: &mut impl io::Write,
) -> Result<(), Error> {
    writeln!(
        output,
        "{label} on {}: {status}  completion: {}  stop: {}",
        scope.name().escape_debug(),
        completion_name(outcome),
        stop_name(summary.stop_reason())
    )
    .map_err(Error::Output)?;
    scope.write_text(output)
}

pub fn write_standard_probe<S, B, W>(
    label: &str,
    header: &ProbeHeader<'_>,
    format: OutputFormat,
    output: &mut W,
    write_details: impl FnOnce(&mut W) -> Result<(), Error>,
    build_json: impl FnOnce() -> Result<(S, B), Error>,
) -> Result<ActiveOutcome, Error>
where
    S: Serialize,
    B: Serialize,
    W: io::Write,
{
    write_probe(
        header,
        format,
        output,
        |scope, outcome, output| {
            write_probe_header(label, scope, header.status, outcome, header.summary, output)?;
            write_details(output)?;
            write_text_quality(header.summary, header.close_error, output)
        },
        build_json,
    )
}

pub fn write_probe<S, B, W>(
    header: &ProbeHeader<'_>,
    format: OutputFormat,
    output: &mut W,
    write_text_body: impl FnOnce(&InterfaceView<'_>, ActiveOutcome, &mut W) -> Result<(), Error>,
    build_json: impl FnOnce() -> Result<(S, B), Error>,
) -> Result<ActiveOutcome, Error>
where
    S: Serialize,
    B: Serialize,
    W: io::Write,
{
    let interface = InterfaceView::new(
        header.interface.name(),
        header.summary.interface(),
        header.vlan,
    );
    let outcome = outcome(
        header.summary,
        header.send_mode,
        header.evidence,
        header.close_error,
    );
    match format {
        OutputFormat::Text => {
            write_text_body(&interface, outcome, output)?;
            writeln!(output, "{}", header.limitation).map_err(Error::Output)?;
        }
        OutputFormat::Json => {
            let (details, body) = build_json()?;
            let value = ProbeReport {
                operation: header.operation,
                status: header.status,
                completion: completion_name(outcome),
                scope: ProbeScope { interface, details },
                limits: LimitsView::new(header.limits),
                quality: QualityView::new(header.summary, header.close_error),
                body,
                limitation: header.limitation,
            };
            crate::safe_json::write_compact_line(&mut *output, &value)?;
        }
    }
    Ok(outcome)
}
