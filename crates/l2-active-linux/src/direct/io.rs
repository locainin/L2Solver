//! Socket retry helpers, `ActiveLink` trait impl, and deadline classification

use std::{
    io,
    os::fd::AsFd,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, PreSendUsage, ReceiveEvent};
use l2_capture::{CapturedFrame, LinuxInterfaceIdentity};
use nix::poll::{PollFd, PollFlags, poll};
use rscap::linux::l2::L2Socket;

use crate::{intent::IntentKind, packet};

use super::link::DirectLink;

const POLL_INTERVAL: Duration = Duration::from_millis(20);
const FINAL_SCOPE_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) enum SendRetryResult {
    Sent(usize),
    Transient(io::Error),
    Terminal(io::Error),
}

pub(super) fn send_with_retry(
    deadline: Instant,
    cancelled: &AtomicBool,
    mut try_send: impl FnMut() -> io::Result<usize>,
    mut wait_writable: impl FnMut(Instant) -> io::Result<()>,
) -> SendRetryResult {
    loop {
        if cancelled.load(Ordering::Acquire) {
            return SendRetryResult::Transient(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        if Instant::now() >= deadline {
            return SendRetryResult::Transient(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation deadline elapsed",
            ));
        }
        match try_send() {
            Ok(sent) => return SendRetryResult::Sent(sent),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Err(wait_error) = wait_writable(deadline) {
                    return SendRetryResult::Transient(wait_error);
                }
            }
            Err(error) => return SendRetryResult::Terminal(error),
        }
    }
}

pub(super) fn wait_socket(
    socket: &L2Socket,
    interest: PollFlags,
    deadline: Instant,
) -> io::Result<()> {
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(POLL_INTERVAL);
    let millis = u16::try_from(timeout.as_millis().max(1)).unwrap_or(20);
    let mut descriptors = [PollFd::new(socket.as_fd(), interest)];
    match poll(&mut descriptors, millis) {
        Ok(_) | Err(nix::errno::Errno::EINTR) => Ok(()),
        Err(error) => Err(packet::errno(error)),
    }
}

impl ActiveLink for DirectLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.pinned.identity
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        Ok(Some(self.pre_send))
    }

    fn send(&mut self, frame: &[u8], deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        if self.intent.is_listen() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame is not the admitted request",
            ));
        }
        let attempt = if self.intent.expected_frame(self.send_attempts) == Some(frame) {
            self.send_attempts
        } else if matches!(
            self.intent.kind(),
            IntentKind::Extended(crate::intent::ExtendedIntentKind::RaGuard { .. })
        ) && self.send_attempts == 1
            && self.intent.expected_frame(2) == Some(frame)
        {
            2
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "frame is not the admitted request",
            ));
        };
        self.send_attempt(attempt, deadline, cancelled)
    }

    fn receive(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
        max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        self.receive_with(
            deadline,
            cancelled,
            max_bytes,
            |bytes, metadata| {
                let owned = crate::buffer::copy(bytes)?;
                CapturedFrame::new(owned, metadata)
                    .map(ReceiveEvent::Frame)
                    .map_err(crate::invalid_data)
            },
            |event| event,
        )
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        // PACKET_STATISTICS resets each read, so retain its cumulative total
        self.drops += u64::from(self.socket.packet_stats()?.dropped());
        Ok(Some(self.drops))
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        // Collection may already have ended, so use a separate bounded final sample
        self.revalidate(
            Instant::now() + FINAL_SCOPE_TIMEOUT,
            &AtomicBool::new(false),
        )?;
        let mut descriptors = [PollFd::new(self.socket.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut descriptors, 0_u16) {
                Ok(_) => break,
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(packet::errno(error)),
            }
        }
        let events = descriptors
            .first()
            .and_then(PollFd::revents)
            .ok_or_else(|| io::Error::other("packet socket readiness was unavailable"))?;
        if events.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL) {
            return Err(io::Error::other(
                "packet socket readiness reported an error",
            ));
        }
        Ok(Some(events.contains(PollFlags::POLLIN)))
    }
}

pub fn deadline_status(now: Instant, deadline: Instant, backend: Instant) -> Option<ReceiveEvent> {
    // When both are past, preserve the deadline that actually ended first
    if now >= backend && backend < deadline {
        Some(ReceiveEvent::BackendTimedOut)
    } else if now >= deadline {
        Some(ReceiveEvent::TimedOut)
    } else {
        None
    }
}

pub(super) fn post_read_result(
    validation: io::Result<()>,
    deadline: Instant,
) -> io::Result<Option<ReceiveEvent>> {
    match validation {
        Err(error) if error.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline => {
            Ok(Some(ReceiveEvent::BackendTimedOut))
        }
        Err(error) => Err(error),
        Ok(()) if Instant::now() >= deadline => Ok(Some(ReceiveEvent::BackendTimedOut)),
        Ok(()) => Ok(None),
    }
}
