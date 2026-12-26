//! Bounded single-frame, burst, sequence, and mandatory-cleanup transmit loops

use std::{
    num::NonZeroU8,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;

use crate::{ActiveLink, Limits, RunError, RunSummary, StopReason, report::TransportFailure};

use super::collect::{CLEANUP_SEND_RESERVE, deadline_for};
use super::receive::{collect, empty_summary, pre_send_accounted, record_quality, run_until};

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

pub(super) fn send_frame(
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
