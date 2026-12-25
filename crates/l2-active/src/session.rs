//! One bounded transmit and capture loop shared by active protocols

use std::{
    num::NonZeroU8,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use l2_capture::{CapturedFrame, Direction, LinkType};

use crate::{
    ActiveLink, Limits, PreSendUsage, ReceiveEvent, RunError, RunSummary, StopReason,
    report::TransportFailure,
};

#[cfg(test)]
#[path = "../tests/session/listen.rs"]
mod listen_tests;

#[cfg(test)]
#[path = "../tests/session/post_read.rs"]
mod post_read_tests;

#[cfg(test)]
#[path = "../tests/session/burst.rs"]
mod burst_tests;

pub const MAX_OBSERVATIONS: usize = 64;
/// Minimum deadline reserve kept after the final cleanup interval so mandatory restoration can send
pub const CLEANUP_SEND_RESERVE: Duration = Duration::from_millis(25);

pub struct BoundedCollection<T> {
    pub observations: Vec<T>,
    pub unmatched_packets: u32,
    pub summary: RunSummary,
}

pub enum CollectAction<T> {
    Retain(T),
    Ignore,
    Unmatched,
}

pub fn deadline_for(limits: Limits) -> Result<Instant, RunError> {
    Instant::now()
        .checked_add(limits.timeout())
        .ok_or(RunError::DeadlineOverflow)
}

pub fn collect_bounded<T>(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    mut accept: impl FnMut(CapturedFrame) -> Option<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_bounded_with(link, limits, cancelled, deadline, |frame, _| {
        accept(frame).map_or(CollectAction::Unmatched, CollectAction::Retain)
    })
}

pub fn collect_bounded_with<T>(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(MAX_OBSERVATIONS, classify, |accept| {
        run_listen_until(link, limits, cancelled, deadline, accept)
    })
}

pub fn collect_single_until<T>(
    link: &mut impl ActiveLink,
    frame: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_single_until(link, frame, limits, cancelled, deadline, accept)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared burst collector keeps link, frame, budgets, cancellation, deadline, capacity, and classifier explicit"
)]
pub fn collect_burst_until<T>(
    link: &mut impl ActiveLink,
    frame: &[u8],
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_burst_until(
            link,
            frame,
            repetitions,
            interval,
            limits,
            cancelled,
            deadline,
            accept,
        )
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared sequence collector keeps link, frames, interval, budgets, cancellation, deadline, capacity, and classifier explicit"
)]
pub fn collect_sequence_until<'a, T>(
    link: &mut impl ActiveLink,
    frames: impl ExactSizeIterator<Item = &'a [u8]>,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_sequence_until(link, frames, interval, limits, cancelled, deadline, accept)
    })
}

fn collect_with<T>(
    capacity: usize,
    mut classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
    run: impl FnOnce(&mut dyn FnMut(CapturedFrame) -> bool) -> Result<RunSummary, RunError>,
) -> Result<BoundedCollection<T>, RunError> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(capacity)
        .map_err(|_| RunError::Allocation)?;
    let mut unmatched_packets = 0_u32;
    let mut accept = |frame: CapturedFrame| match classify(frame, &observations) {
        CollectAction::Retain(observation) => {
            observations.push(observation);
            observations.len() == capacity
        }
        CollectAction::Ignore => false,
        CollectAction::Unmatched => {
            unmatched_packets += 1;
            false
        }
    };
    let summary = run(&mut accept)?;
    Ok(BoundedCollection {
        observations,
        unmatched_packets,
        summary,
    })
}

pub fn run_single_until(
    link: &mut impl ActiveLink,
    frame: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    run_until(link, Some(frame), limits, cancelled, deadline, None, accept)
}

/// Transmit one fixed frame a finite number of times, then collect scoped responses
#[expect(
    clippy::too_many_arguments,
    reason = "the shared burst loop keeps link, frame, budgets, cancellation, deadline, and classifier explicit"
)]
pub fn run_burst_until(
    link: &mut impl ActiveLink,
    frame: &[u8],
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    run_sequence_until(
        link,
        std::iter::repeat_n(frame, usize::from(repetitions.get())),
        interval,
        limits,
        cancelled,
        deadline,
        accept,
    )
}

/// Transmit an ordered finite sequence of preauthorized frames, then collect scoped responses
pub fn run_sequence_until<'a>(
    link: &mut impl ActiveLink,
    frames: impl ExactSizeIterator<Item = &'a [u8]>,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    mut accept: impl FnMut(CapturedFrame) -> bool,
) -> Result<RunSummary, RunError> {
    let latest = deadline_for(limits)?;
    let deadline = deadline.min(latest);
    let mut summary = empty_summary(link);
    if cancelled.load(Ordering::Acquire) {
        summary.stop_reason = StopReason::Cancelled;
        return Ok(summary);
    }
    if Instant::now() >= deadline {
        return Ok(summary);
    }
    let total = u32::try_from(frames.len()).unwrap_or(u32::MAX);
    if total == 0 {
        record_quality(link, &mut summary);
        return Ok(summary);
    }
    summary.send_attempted = true;
    let mut pre_send_valid = false;
    for (index, frame) in frames.enumerate() {
        if index != 0 && !wait_interval(interval, cancelled, deadline, &mut summary) {
            break;
        }
        let sent = send_frame(link, frame, cancelled, deadline, &mut summary, true);
        // Query and validate pre-send drain accounting after every attempted send
        pre_send_valid = pre_send_accounted(link, limits, sent, &mut summary);
        if !sent || !pre_send_valid {
            break;
        }
    }
    if summary.sent_packets == total && pre_send_valid {
        collect(
            link,
            limits,
            cancelled,
            deadline,
            None,
            &mut summary,
            &mut accept,
        );
    }
    record_quality(link, &mut summary);
    Ok(summary)
}

/// Transmit stimulus frames followed by one mandatory final cleanup frame without collecting replies
pub fn run_cleanup_sequence_until(
    link: &mut impl ActiveLink,
    stimuli: &[&[u8]],
    cleanup: &[u8],
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<RunSummary, RunError> {
    let latest = deadline_for(limits)?;
    let deadline = deadline.min(latest);
    let mut summary = empty_summary(link);
    if cancelled.load(Ordering::Acquire) {
        summary.stop_reason = StopReason::Cancelled;
        return Ok(summary);
    }
    // Require enough budget for at least one cleanup interval plus cleanup send reserve before
    // transmitting any state-mutating stimulus, and reserve that budget across the sequence
    let Some(cleanup_wait_limit) = deadline.checked_sub(CLEANUP_SEND_RESERVE) else {
        return Ok(summary);
    };
    let Some(stimulus_deadline) = cleanup_wait_limit.checked_sub(interval) else {
        return Ok(summary);
    };
    if Instant::now() >= stimulus_deadline {
        return Ok(summary);
    }
    if stimuli.is_empty() {
        record_quality(link, &mut summary);
        return Ok(summary);
    }
    summary.send_attempted = true;
    let mut interrupted = None;
    for (index, frame) in stimuli.iter().enumerate() {
        if index != 0 && !wait_interval(interval, cancelled, stimulus_deadline, &mut summary) {
            interrupted = Some(summary.stop_reason);
            break;
        }
        let sent = send_frame(
            link,
            frame,
            cancelled,
            stimulus_deadline,
            &mut summary,
            true,
        );
        let pre_send_valid = pre_send_accounted(link, limits, sent, &mut summary);
        if !sent || !pre_send_valid {
            interrupted = Some(summary.stop_reason);
            break;
        }
    }
    let transport_ok = !matches!(
        summary.stop_reason,
        StopReason::InterfaceDown
            | StopReason::TransportError
            | StopReason::BackendViolation
            | StopReason::AccountingUnavailable
    );
    if summary.sent_packets > 0 && transport_ok {
        // Once a state-mutating stimulus was accepted, always attempt the mandatory cleanup frame
        wait_cleanup_interval(interval, cleanup_wait_limit);
        let never_cancelled = AtomicBool::new(false);
        let sent = send_frame(
            link,
            cleanup,
            &never_cancelled,
            deadline,
            &mut summary,
            true,
        );
        summary.cleanup_transmitted = sent;
        let cleanup_accounted = pre_send_accounted(link, limits, sent, &mut summary);
        // Preserve cleanup accounting failures instead of masking them with an earlier interruption
        if sent
            && cleanup_accounted
            && let Some(reason) = interrupted
        {
            summary.stop_reason = reason;
        }
    }
    record_quality(link, &mut summary);
    Ok(summary)
}

fn wait_cleanup_interval(interval: Duration, deadline: Instant) {
    let Some(target) = Instant::now().checked_add(interval) else {
        return;
    };
    while Instant::now() < target {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        thread::sleep(
            target
                .saturating_duration_since(now)
                .min(deadline.saturating_duration_since(now))
                .min(Duration::from_millis(20)),
        );
    }
}

fn wait_interval(
    interval: Duration,
    cancelled: &AtomicBool,
    deadline: Instant,
    summary: &mut RunSummary,
) -> bool {
    if cancelled.load(Ordering::Acquire) {
        summary.stop_reason = StopReason::Cancelled;
        return false;
    }
    if Instant::now() >= deadline {
        summary.stop_reason = StopReason::Deadline;
        return false;
    }
    let Some(target) = Instant::now().checked_add(interval) else {
        summary.stop_reason = StopReason::Deadline;
        return false;
    };
    while Instant::now() < target {
        if cancelled.load(Ordering::Acquire) {
            summary.stop_reason = StopReason::Cancelled;
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            summary.stop_reason = StopReason::Deadline;
            return false;
        }
        thread::sleep(
            target
                .saturating_duration_since(now)
                .min(deadline.saturating_duration_since(now))
                .min(Duration::from_millis(20)),
        );
    }
    true
}

fn send_frame(
    link: &mut impl ActiveLink,
    frame: &[u8],
    cancelled: &AtomicBool,
    deadline: Instant,
    summary: &mut RunSummary,
    map_interface_down: bool,
) -> bool {
    match link.send(frame, deadline, cancelled) {
        Ok(()) => {
            summary.sent_packets += 1;
            summary.sent_bytes = summary
                .sent_bytes
                .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
            true
        }
        Err(error)
            if error.kind() == std::io::ErrorKind::Interrupted
                && cancelled.load(Ordering::Acquire) =>
        {
            summary.stop_reason = StopReason::Cancelled;
            false
        }
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            summary.stop_reason = StopReason::Deadline;
            false
        }
        Err(error)
            if map_interface_down
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::NotConnected | std::io::ErrorKind::NetworkDown
                ) =>
        {
            summary.stop_reason = StopReason::InterfaceDown;
            false
        }
        Err(error) => {
            summary.stop_reason = StopReason::TransportError;
            summary.transport_error = Some(TransportFailure::Send(error));
            false
        }
    }
}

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

fn run_until(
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

fn empty_summary(link: &impl ActiveLink) -> RunSummary {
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

fn record_quality(link: &mut impl ActiveLink, summary: &mut RunSummary) {
    match link.capture_loss() {
        Ok(loss) => summary.capture_loss = loss,
        Err(error) => summary.loss_error = Some(error),
    }
    match link.capture_backlog() {
        Ok(backlog) => summary.capture_backlog = backlog,
        Err(error) => summary.backlog_error = Some(error),
    }
}

fn pre_send_accounted(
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

fn collect(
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
