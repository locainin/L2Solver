//! Execute one real two-interface authenticated `l2-canary` isolation test

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use l2_active::{
    Limits, RunSummary, StopReason,
    canary::{BROADCAST_MAC, CanaryEncapsulation, CanaryMonitor, CanaryReport, CanaryTx},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, NONCE_LEN, RunId, SessionKey};
use l2_core::MacAddress;

use crate::{
    ActiveOutcome, CanaryAssessArgs, CanaryExpectation, Error, OutputFormat, canary_output,
    preflight::{self, HelperStage, PreflightStop},
    report_common::{self, SendMode},
    session_options,
};

#[cfg(test)]
#[path = "../tests/canary/assess.rs"]
mod tests;

pub struct CanaryAssessmentResult {
    pub source_mac: MacAddress,
    pub receive_mac: MacAddress,
    pub destination_mac: [u8; 6],
    pub encapsulation: CanaryEncapsulation,
    pub run_id: RunId,
    pub tx_summary: RunSummary,
    pub tx_close_error: Option<io::Error>,
    pub rx_report: CanaryReport,
    pub rx_close_error: Option<io::Error>,
}

pub fn run(
    options: &CanaryAssessArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if options.source_interface == options.receive_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source and receive interfaces must be distinct",
        )));
    }
    validate_encapsulation_args(options)?;
    let operation = canary_operation(options);
    let stopped = |stop, stage, output: &mut _| {
        preflight::write_stopped(
            operation,
            &options.source_interface,
            None,
            format,
            output,
            stop,
            stage,
        )
    };
    if cancelled.load(Ordering::Acquire) {
        return stopped(PreflightStop::Cancelled, HelperStage::NotStarted, output);
    }
    let helper = session_options::helper(options.session.helper.as_deref())?;
    let (limits, deadline) = session_options::start(&options.session)?;
    let (source_info, receive_info) = match discover_endpoints(options, deadline, cancelled) {
        Ok(endpoints) => endpoints,
        Err(SetupStop::Preflight(stop, stage)) => return stopped(stop, stage, output),
        Err(SetupStop::Error(error)) => return Err(error),
    };
    let result = match execute_exchange(
        &helper,
        options,
        &source_info,
        &receive_info,
        limits,
        deadline,
        cancelled,
    ) {
        Ok(result) => result,
        Err(SetupStop::Preflight(stop, stage)) => return stopped(stop, stage, output),
        Err(SetupStop::Error(error)) => return Err(error),
    };
    let outcome = evaluate_outcome(
        options.expect,
        &result.tx_summary,
        result.tx_close_error.as_ref(),
        &result.rx_report,
        result.rx_close_error.as_ref(),
        cancelled,
    );
    canary_output::write(
        options,
        &source_info,
        &receive_info,
        &result,
        outcome,
        format,
        output,
    )
}

enum SetupStop {
    Preflight(PreflightStop, HelperStage),
    Error(Error),
}

fn discover_endpoints(
    options: &CanaryAssessArgs,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<
    (
        l2_active_linux::InterfaceInfo,
        l2_active_linux::InterfaceInfo,
    ),
    SetupStop,
> {
    let lookup = preflight::lookup_deadline(deadline).map_err(SetupStop::Error)?;
    let (source_info, receive_info) = match preflight::discover_pair_or_stop(
        &options.source_interface,
        &options.receive_interface,
        lookup,
        cancelled,
    )
    .map_err(SetupStop::Error)?
    {
        preflight::Step::Stopped(stop) => {
            return Err(SetupStop::Preflight(stop, HelperStage::NotStarted));
        }
        preflight::Step::Ready(pair) => *pair,
    };
    if source_info.identity() == receive_info.identity() {
        return Err(SetupStop::Error(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source and receive selectors resolved to the same kernel interface",
        ))));
    }
    Ok((source_info, receive_info))
}

fn execute_exchange(
    helper: &std::path::Path,
    options: &CanaryAssessArgs,
    source_info: &l2_active_linux::InterfaceInfo,
    receive_info: &l2_active_linux::InterfaceInfo,
    limits: l2_active::Limits,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<CanaryAssessmentResult, SetupStop> {
    let source_mac = MacAddress::new(source_info.mac())
        .map_err(|error| SetupStop::Error(Error::Address(error)))?;
    let receive_mac = MacAddress::new(receive_info.mac())
        .map_err(|error| SetupStop::Error(Error::Address(error)))?;
    let destination_mac = if options.unicast {
        receive_mac.bytes()
    } else {
        BROADCAST_MAC
    };
    let encapsulation = selected_encapsulation(options, source_info).map_err(SetupStop::Error)?;
    let (canary, key) = fresh_canary().map_err(SetupStop::Error)?;
    let tx_plan = prepare_transmission(
        source_mac,
        destination_mac,
        encapsulation,
        &canary,
        &key,
        limits,
    )
    .map_err(SetupStop::Error)?;
    let monitor =
        prepare_monitor(receive_mac, &canary, encapsulation, limits).map_err(SetupStop::Error)?;

    // Open the receive socket first so the kernel BPF filter is active before TX
    let (mut rx_link, mut tx_link) = open_exchange_links(
        helper,
        options,
        source_info,
        receive_info,
        &monitor,
        &tx_plan,
        deadline,
        cancelled,
    )?;
    let tx_deadline = tx_link.deadline();
    let tx_summary = match tx_plan.send_until(&mut tx_link, cancelled, tx_deadline) {
        Ok(summary) => summary,
        Err(preparation) => {
            return Err(SetupStop::Error(combine_cleanup_errors(
                preparation,
                tx_link.close(),
                rx_link.close(),
            )));
        }
    };
    let tx_close_error = tx_link.close().err();
    // Use the receiver helper's admitted deadline so normal expiry maps to Deadline, not BackendDeadline
    let rx_deadline = rx_link.deadline();
    let rx_report = match monitor.collect_until(&mut rx_link, &key, cancelled, rx_deadline) {
        Ok(report) => report,
        Err(preparation) => {
            return match rx_link.close() {
                Ok(()) => Err(SetupStop::Error(Error::Run(preparation))),
                Err(close) => Err(SetupStop::Error(Error::Cleanup { preparation, close })),
            };
        }
    };
    let rx_close_error = rx_link.close().err();
    Ok(CanaryAssessmentResult {
        source_mac,
        receive_mac,
        destination_mac,
        encapsulation,
        run_id: canary.run_id(),
        tx_summary,
        tx_close_error,
        rx_report,
        rx_close_error,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "paired helper setup takes both endpoint descriptors and prepared plans"
)]
fn open_exchange_links(
    helper: &std::path::Path,
    options: &CanaryAssessArgs,
    source_info: &l2_active_linux::InterfaceInfo,
    receive_info: &l2_active_linux::InterfaceInfo,
    monitor: &CanaryMonitor,
    tx_plan: &CanaryTx,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(l2_active_linux::HelperLink, l2_active_linux::HelperLink), SetupStop> {
    let rx_link = l2_active_linux::HelperLink::open_canary_listen(
        helper,
        &options.receive_interface,
        receive_info,
        monitor,
        deadline,
        cancelled,
    )
    .map_err(|error| classify_open_error(error, cancelled))?;
    match l2_active_linux::HelperLink::open_canary_tx(
        helper,
        &options.source_interface,
        source_info,
        tx_plan,
        deadline,
        cancelled,
    ) {
        Ok(tx_link) => Ok((rx_link, tx_link)),
        Err(error) => {
            if let Err(close) = rx_link.close() {
                return Err(SetupStop::Error(Error::Helper(io::Error::other(format!(
                    "{error}; receive helper close failed: {close}"
                )))));
            }
            Err(classify_open_error(error, cancelled))
        }
    }
}

fn classify_open_error(error: io::Error, cancelled: &AtomicBool) -> SetupStop {
    match preflight::open_failure(error, cancelled) {
        Ok(stop) => SetupStop::Preflight(stop, HelperStage::Opening),
        Err(error) => SetupStop::Error(error),
    }
}

fn combine_cleanup_errors(
    preparation: l2_active::RunError,
    tx_close: io::Result<()>,
    rx_close: io::Result<()>,
) -> Error {
    match (tx_close, rx_close) {
        (Ok(()), Ok(())) => Error::Run(preparation),
        (Err(close), Ok(())) | (Ok(()), Err(close)) => Error::Cleanup { preparation, close },
        (Err(tx_err), Err(rx_err)) => Error::Cleanup {
            preparation,
            close: io::Error::other(format!(
                "TX close failed: {tx_err}; RX close failed: {rx_err}"
            )),
        },
    }
}

fn prepare_monitor(
    receive_mac: MacAddress,
    canary: &Canary,
    encapsulation: CanaryEncapsulation,
    limits: Limits,
) -> Result<CanaryMonitor, Error> {
    match encapsulation {
        CanaryEncapsulation::Untagged => Ok(CanaryMonitor::new(receive_mac, canary, limits)),
        CanaryEncapsulation::SingleTagged { vlan } => {
            CanaryMonitor::new_single_tagged(receive_mac, canary, vlan, limits)
                .map_err(Error::encoding)
        }
        CanaryEncapsulation::DoubleTagged {
            outer_vlan,
            inner_vlan,
        } => CanaryMonitor::new_double_tagged(receive_mac, canary, outer_vlan, inner_vlan, limits)
            .map_err(Error::encoding),
    }
}

fn prepare_transmission(
    source_mac: MacAddress,
    destination_mac: [u8; 6],
    encapsulation: CanaryEncapsulation,
    canary: &Canary,
    key: &SessionKey,
    limits: l2_active::Limits,
) -> Result<CanaryTx, Error> {
    match encapsulation {
        CanaryEncapsulation::Untagged => {
            CanaryTx::new(source_mac, destination_mac, canary, key, limits)
        }
        CanaryEncapsulation::SingleTagged { vlan } => {
            CanaryTx::new_single_tagged(source_mac, destination_mac, vlan, canary, key, limits)
        }
        CanaryEncapsulation::DoubleTagged {
            outer_vlan,
            inner_vlan,
        } => CanaryTx::new_double_tagged(
            source_mac,
            destination_mac,
            outer_vlan,
            inner_vlan,
            canary,
            key,
            limits,
        ),
    }
    .map_err(Error::encoding)
}

fn selected_encapsulation(
    options: &CanaryAssessArgs,
    source_info: &l2_active_linux::InterfaceInfo,
) -> Result<CanaryEncapsulation, Error> {
    match (options.vlan, options.outer_vlan, options.inner_vlan) {
        (None, None, None) => Ok(CanaryEncapsulation::Untagged),
        (Some(vlan), None, None) => {
            if source_info.vlan().is_some() {
                return Err(Error::Scope(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "single-tag assessment requires a non-VLAN source interface",
                )));
            }
            Ok(CanaryEncapsulation::SingleTagged { vlan })
        }
        (None, Some(outer_vlan), Some(inner_vlan)) => {
            if source_info.vlan().is_some() {
                return Err(Error::Scope(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "double-tag assessment requires a non-VLAN source interface",
                )));
            }
            Ok(CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            })
        }
        _ => Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select either --vlan or the --outer-vlan/--inner-vlan pair",
        ))),
    }
}

const fn canary_operation(options: &CanaryAssessArgs) -> &'static str {
    if options.vlan.is_some() {
        "canary_single_tag_assess"
    } else if options.outer_vlan.is_some() || options.inner_vlan.is_some() {
        "canary_double_tag_assess"
    } else {
        "canary_assess"
    }
}

fn validate_encapsulation_args(options: &CanaryAssessArgs) -> Result<(), Error> {
    match (options.vlan, options.outer_vlan, options.inner_vlan) {
        (None, None, None)
            if options.allow_single_tag
                || options.allow_double_tag
                || options.dedicated_interface =>
        {
            Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tagged-assessment acknowledgements require --vlan or both double-tag VLANs",
            )))
        }
        (Some(_), None, None) if !options.allow_single_tag || !options.dedicated_interface => {
            Err(Error::Scope(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "single-tag assessment requires --allow-single-tag and --dedicated-interface",
            )))
        }
        (Some(_), None, None) if options.allow_double_tag => Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--allow-double-tag cannot be combined with --vlan",
        ))),
        (None, Some(_), Some(_)) if !options.allow_double_tag || !options.dedicated_interface => {
            Err(Error::Scope(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "double-tag assessment requires --allow-double-tag and --dedicated-interface",
            )))
        }
        (None, Some(_), Some(_)) if options.allow_single_tag => Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--allow-single-tag cannot be combined with double-tag VLANs",
        ))),
        (None, Some(outer_vlan), Some(inner_vlan)) if outer_vlan == inner_vlan => {
            Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "outer and inner VLAN IDs must differ",
            )))
        }
        (None | Some(_), None, None) | (None, Some(_), Some(_)) => Ok(()),
        _ => Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select either --vlan or the --outer-vlan/--inner-vlan pair",
        ))),
    }
}

fn evaluate_outcome(
    expect: CanaryExpectation,
    tx_summary: &RunSummary,
    tx_close_error: Option<&io::Error>,
    rx_report: &CanaryReport,
    rx_close_error: Option<&io::Error>,
    cancelled: &AtomicBool,
) -> ActiveOutcome {
    if cancelled.load(Ordering::Acquire)
        || tx_summary.stop_reason() == StopReason::Cancelled
        || rx_report.summary().stop_reason() == StopReason::Cancelled
    {
        return ActiveOutcome::Cancelled;
    }
    if tx_summary.sent_bytes() == 0
        || report_common::has_errors(tx_summary)
        || tx_close_error.is_some()
        || rx_close_error.is_some()
        || report_common::has_errors(rx_report.summary())
    {
        return ActiveOutcome::Incomplete;
    }
    let arrived = rx_report.arrived();
    // Negative reachability (isolated or unreachable) requires a complete, loss-free receive window
    if !arrived && !report_common::complete(rx_report.summary(), SendMode::Listen, rx_close_error) {
        return ActiveOutcome::Incomplete;
    }
    match (expect, arrived) {
        (CanaryExpectation::Isolated, true) | (CanaryExpectation::Reachable, false) => {
            ActiveOutcome::Findings
        }
        (CanaryExpectation::Isolated, false) | (CanaryExpectation::Reachable, true) => {
            ActiveOutcome::Completed
        }
    }
}

pub fn fresh_canary() -> Result<(Canary, SessionKey), Error> {
    let run_id = RunId::from_recorded(nonzero_16()?)
        .map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let source_agent =
        AgentId::new(nonzero_16()?).map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let mut dest_bytes = nonzero_16()?;
    if dest_bytes == *source_agent.as_bytes() {
        dest_bytes[0] ^= 0xff;
    }
    let dest_agent =
        AgentId::new(dest_bytes).map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let identity = CanaryIdentity::new(run_id, source_agent, dest_agent)
        .map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let mut nonce = [0_u8; NONCE_LEN];
    fill_entropy(&mut nonce)?;
    let canary =
        Canary::new(identity, 1, nonce).map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let mut key_bytes = [0_u8; l2_canary::MIN_KEY_LEN];
    fill_entropy(&mut key_bytes)?;
    let agent_key = AgentKey::new(source_agent, &key_bytes)
        .map_err(|error| Error::Entropy(io::Error::other(error)))?;
    let key = SessionKey::derive(&agent_key, &identity)
        .map_err(|error| Error::Entropy(io::Error::other(error)))?;
    Ok((canary, key))
}

pub fn fresh_canary_sequence(
    count: std::num::NonZeroU8,
) -> Result<(Vec<Canary>, SessionKey), Error> {
    let (first, key) = fresh_canary()?;
    let mut canaries = Vec::new();
    canaries
        .try_reserve_exact(usize::from(count.get()))
        .map_err(|_| Error::Allocation)?;
    canaries.push(first);
    for sequence in 2..=u64::from(count.get()) {
        let mut nonce = [0_u8; NONCE_LEN];
        fill_entropy(&mut nonce)?;
        canaries.push(
            Canary::new(first.identity(), sequence, nonce)
                .map_err(|error| Error::Entropy(io::Error::other(error)))?,
        );
    }
    Ok((canaries, key))
}

fn nonzero_16() -> Result<[u8; l2_canary::ID_LEN], Error> {
    for _ in 0..8 {
        let mut bytes = [0_u8; l2_canary::ID_LEN];
        fill_entropy(&mut bytes)?;
        if bytes.iter().any(|&byte| byte != 0) {
            return Ok(bytes);
        }
    }
    Err(Error::Entropy(io::Error::other(
        "random source returned only zero canary identities",
    )))
}

fn fill_entropy(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|error| Error::Entropy(io::Error::other(error.to_string())))
}
