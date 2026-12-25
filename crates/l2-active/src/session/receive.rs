//! Bounded receive loops, auxiliary VLAN scoping, and capture quality sampling

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use l2_capture::{CapturedFrame, Direction, LinkType};

use crate::{
    ActiveLink, Limits, PreSendUsage, ReceiveEvent, RunError, RunSummary, StopReason,
    report::TransportFailure,
};

use super::collect::deadline_for;
use super::sequence::send_frame;

pub fn run_listen_until(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    run_until(link, None, limits, cancelled, deadline, None, accept)
}

/// Collect one double-tag canary while preserving strict auxiliary VLAN scope
pub fn run_listen_double_tag_until(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    outer_vlan: u16,
    inner_vlan: u16,
    accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    run_until(
        link,
        None,
        limits,
        cancelled,
        deadline,
        Some([
            (l2_core::TPID_8021Q, outer_vlan),
            (l2_core::TPID_8021Q, inner_vlan),
        ]),
        accept,
    )
}

/// Collect one typed two-tag canary while preserving exact auxiliary TPID and VLAN scope
#[expect(
    clippy::too_many_arguments,
    reason = "both exact tag profiles remain explicit at the packet-metadata trust boundary"
)]
pub fn run_listen_tag_stack_until(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    outer_tpid: u16,
    outer_vlan: u16,
    inner_tpid: u16,
    inner_vlan: u16,
    accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    run_until(
        link,
        None,
        limits,
        cancelled,
        deadline,
        Some([(outer_tpid, outer_vlan), (inner_tpid, inner_vlan)]),
        accept,
    )
}

/// Transmit one preauthorized frame and finish without waiting for replies
pub fn send_only_until(
    link: &mut impl ActiveLink,
    frame: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<RunSummary, RunError> {
    let latest = deadline_for(limits)?;
    let deadline = deadline.min(latest);
    let mut summary = empty_summary(link);
    if cancelled.load(Ordering::Acquire) {
        summary.stop_reason = StopReason::Cancelled;
    } else if Instant::now() >= deadline {
        summary.stop_reason = StopReason::Deadline;
    } else {
        summary.send_attempted = true;
        let sent = send_frame(link, frame, cancelled, deadline, &mut summary, false);
        let _ = pre_send_accounted(link, limits, sent, &mut summary);
        record_quality(link, &mut summary);
    }
    Ok(summary)
}

pub(super) fn run_until(
    link: &mut impl ActiveLink,
    frame: Option<&[u8]>,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    auxiliary_vlans: Option<[(u16, u16); 2]>,
    mut accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    let latest = deadline_for(limits)?;
    let deadline = deadline.min(latest);
    let mut summary = empty_summary(link);
    let mut sample_quality = false;
    if cancelled.load(Ordering::Acquire) {
        summary.stop_reason = StopReason::Cancelled;
    } else if Instant::now() >= deadline {
        summary.stop_reason = StopReason::Deadline;
    } else if let Some(frame) = frame {
        summary.send_attempted = true;
        sample_quality = true;
        let sent = send_frame(link, frame, cancelled, deadline, &mut summary, false);
        if pre_send_accounted(link, limits, sent, &mut summary) && sent {
            collect(
                link,
                limits,
                cancelled,
                deadline,
                auxiliary_vlans,
                &mut summary,
                &mut accept,
            );
        }
    } else {
        sample_quality = true;
        collect(
            link,
            limits,
            cancelled,
            deadline,
            auxiliary_vlans,
            &mut summary,
            &mut accept,
        );
    }
    if sample_quality {
        record_quality(link, &mut summary);
    }
    Ok(summary)
}

/// Record an already-exhausted receive phase without reading further frames
pub fn exhausted_listen(link: &mut impl ActiveLink, stop_reason: StopReason) -> RunSummary {
    let mut summary = empty_summary(link);
    summary.stop_reason = stop_reason;
    record_quality(link, &mut summary);
    summary
}

pub(super) fn empty_summary(link: &impl ActiveLink) -> RunSummary {
    RunSummary {
        interface: link.interface(),
        stop_reason: StopReason::Deadline,
        send_attempted: false,
        cleanup_transmitted: false,
        pre_send_usage: Some(PreSendUsage::new(0, 0)),
        sent_packets: 0,
        sent_bytes: 0,
        received_packets: 0,
        received_bytes: 0,
        outbound_packets: 0,
        truncated_packets: 0,
        unscoped_packets: 0,
        capture_loss: None,
        capture_backlog: None,
        transport_error: None,
        loss_error: None,
        accounting_error: None,
        backlog_error: None,
    }
}

pub(super) fn record_quality(link: &mut impl ActiveLink, summary: &mut RunSummary) {
    match link.capture_loss() {
        Ok(loss) => summary.capture_loss = loss,
        Err(error) => summary.loss_error = Some(error),
    }
    match link.capture_backlog() {
        Ok(backlog) => summary.capture_backlog = backlog,
        Err(error) => summary.backlog_error = Some(error),
    }
}

pub(super) fn pre_send_accounted(
    link: &mut impl ActiveLink,
    limits: Limits,
    sent: bool,
    summary: &mut RunSummary,
) -> bool {
    let usage = match link.pre_send_usage() {
        Ok(usage) => usage,
        Err(error) => {
            summary.accounting_error = Some(error);
            None
        }
    };
    summary.pre_send_usage = usage;
    let Some(usage) = usage else {
        if sent {
            summary.stop_reason = StopReason::AccountingUnavailable;
        }
        return false;
    };
    if usage.packets() > limits.max_received_packets()
        || usage.bytes() > limits.max_received_bytes()
        || !usage.is_consistent()
    {
        summary.stop_reason = StopReason::BackendViolation;
        return false;
    }
    true
}

pub(super) fn collect(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    auxiliary_vlans: Option<[(u16, u16); 2]>,
    summary: &mut RunSummary,
    accept: &mut impl FnMut(CapturedFrame) -> bool,
) {
    let Some(pre_send) = summary.pre_send_usage else {
        return;
    };
    loop {
        if cancelled.load(Ordering::Acquire) {
            summary.stop_reason = StopReason::Cancelled;
            break;
        }
        if u64::from(pre_send.packets()) + u64::from(summary.received_packets)
            >= u64::from(limits.max_received_packets())
        {
            summary.stop_reason = StopReason::PacketLimit;
            break;
        }
        if pre_send.bytes() + summary.received_bytes >= limits.max_received_bytes() {
            summary.stop_reason = StopReason::ByteLimit;
            break;
        }
        if Instant::now() >= deadline {
            summary.stop_reason = StopReason::Deadline;
            break;
        }
        let remaining = limits.max_received_bytes() - pre_send.bytes() - summary.received_bytes;
        let max_bytes = usize::try_from(remaining.min(l2_capture::MAX_FRAME_LENGTH as u64))
            .unwrap_or(l2_capture::MAX_FRAME_LENGTH);
        match link.receive(deadline, cancelled, max_bytes) {
            Ok(ReceiveEvent::Frame(frame)) => {
                summary.received_packets += 1;
                summary.received_bytes += u64::try_from(frame.captured_len()).unwrap_or(u64::MAX);
                if frame.captured_len() > max_bytes {
                    summary.stop_reason = StopReason::BackendViolation;
                    break;
                }
                if scoped(frame, auxiliary_vlans, summary, accept) {
                    summary.stop_reason = StopReason::ObservationLimit;
                    break;
                }
            }
            Ok(ReceiveEvent::TimedOut) => {
                summary.stop_reason = StopReason::Deadline;
                break;
            }
            Ok(ReceiveEvent::BackendTimedOut) => {
                summary.stop_reason = StopReason::BackendDeadline;
                break;
            }
            Ok(ReceiveEvent::Cancelled) => {
                summary.stop_reason = StopReason::Cancelled;
                break;
            }
            Ok(ReceiveEvent::InterfaceDown) => {
                summary.stop_reason = StopReason::InterfaceDown;
                break;
            }
            Err(error) => {
                summary.stop_reason = if error.kind() == std::io::ErrorKind::Interrupted
                    && cancelled.load(Ordering::Acquire)
                {
                    StopReason::Cancelled
                } else if error.kind() == std::io::ErrorKind::TimedOut && Instant::now() >= deadline
                {
                    StopReason::Deadline
                } else {
                    StopReason::TransportError
                };
                // A consumed frame may not have reached the caller before the error
                summary.transport_error = Some(TransportFailure::Receive(error));
                break;
            }
        }
    }
}

fn scoped(
    frame: CapturedFrame,
    auxiliary_vlans: Option<[(u16, u16); 2]>,
    summary: &mut RunSummary,
    accept: &mut impl FnMut(CapturedFrame) -> bool,
) -> bool {
    let metadata = frame.metadata();
    if metadata.linux_interface() != Some(summary.interface)
        || metadata.link_type() != LinkType::Ethernet
    {
        summary.unscoped_packets += 1;
        return false;
    }
    match metadata.direction() {
        Direction::Outbound => {
            summary.outbound_packets += 1;
            return false;
        }
        Direction::Unknown => {
            summary.unscoped_packets += 1;
            return false;
        }
        Direction::Inbound => {}
    }
    if let Some(vlan) = metadata.vlan() {
        let admitted = auxiliary_vlans.is_some_and(|profiles| {
            profiles
                .iter()
                .any(|(tpid, identifier)| vlan.tpid == *tpid && vlan.tci & 0x0fff == *identifier)
        });
        if !admitted {
            summary.unscoped_packets += 1;
            return false;
        }
    }
    if frame.is_truncated() {
        summary.truncated_packets += 1;
        return false;
    }
    accept(frame)
}
