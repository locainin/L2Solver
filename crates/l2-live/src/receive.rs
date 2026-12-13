//! A live capture handle has no transmit API in this crate

use super::budget::{Budget, DEFAULT_CAPTURE_DURATION, StopReason};
use l2_capture::{CapturedFrame, LinkType};
use l2_io::LinkIo;
use std::{
    io,
    task::Poll,
    time::{Duration, Instant},
};

#[cfg(test)]
#[path = "../tests/statistics/internal.rs"]
mod statistics_tests;

#[cfg(test)]
#[path = "../tests/receive/delivery.rs"]
mod delivery_tests;

/// Kernel counters with their evidence-strength limitation made explicit
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveStatistics {
    received: u32,
    capture_dropped: u32,
    interface_dropped: u32,
}

impl LiveStatistics {
    const EMPTY: Self = Self::from_counters(0, 0, 0);

    /// Reconstruct diagnostic totals reported by a supervised live link
    #[must_use]
    pub const fn from_counters(
        received: u32,
        capture_dropped: u32,
        interface_dropped: u32,
    ) -> Self {
        Self {
            received,
            capture_dropped,
            interface_dropped,
        }
    }

    fn record(&mut self, received: u32, dropped: u32, interface_dropped: u32) {
        // PACKET_STATISTICS resets on read, while the interface delta spans the session
        self.received = self.received.saturating_add(received);
        self.capture_dropped = self.capture_dropped.saturating_add(dropped);
        self.interface_dropped = self.interface_dropped.max(interface_dropped);
    }

    /// Return packets reported by the socket
    #[must_use]
    pub const fn received(self) -> u32 {
        self.received
    }

    /// Return capture-buffer drops reported by Linux
    #[must_use]
    pub const fn capture_dropped(self) -> u32 {
        self.capture_dropped
    }

    /// Return interface drops reported by Linux
    #[must_use]
    pub const fn interface_dropped(self) -> u32 {
        self.interface_dropped
    }

    /// Return whether zero values prove the absence of loss
    ///
    /// Interface drops cover all traffic and can miss counter resets, so these
    /// counters are diagnostic rather than authoritative completeness evidence
    #[must_use]
    pub const fn loss_counters_authoritative(self) -> bool {
        false
    }
}

pub struct LiveLink {
    capture: rscap::linux::l2::L2Socket,
    scratch: crate::linux::Scratch,
    totals: LiveStatistics,
    initial_drops: u64,
    budget: Budget,
    interface_name: String,
    pinned_interface: super::interface::PinnedInterface,
    /// Data-link identity checked after binding
    link_type: LinkType,
    interface_identity: super::interface::LiveInterfaceIdentity,
}

impl LiveLink {
    /// Open a supported data-link interface for inbound capture, at most 30 seconds and 10,000 packets
    ///
    /// # Errors
    /// Returns an error for unknown interfaces, unsupported datalinks, invalid limits or missing permissions
    pub fn open(interface: &str, packets: u32) -> Result<Self, io::Error> {
        Self::open_with_limits(interface, packets, DEFAULT_CAPTURE_DURATION)
    }

    /// Open a supported data-link interface with explicit packet and duration limits
    ///
    /// The sysfs mount must show the calling thread's network namespace, because
    /// a sysfs mount retains the namespace in which it was created
    ///
    /// # Errors
    /// Returns an error for unknown interfaces, unsupported datalinks, invalid limits or missing permissions
    pub fn open_with_limits(
        interface: &str,
        packets: u32,
        duration: Duration,
    ) -> Result<Self, io::Error> {
        Budget::validate_packet_count(packets).map_err(io::Error::other)?;
        Budget::validate_duration(duration).map_err(io::Error::other)?;
        let pinned_interface = super::interface::pin(interface)?;
        let initial_drops = pinned_interface.drops()?;
        let capture = crate::linux::open_socket(interface)?;
        let interface_identity =
            super::interface::validate_capture(&capture, interface, &pinned_interface)?;
        let link_type = LinkType::from_raw(
            u16::try_from(interface_identity.datalink()).map_err(io::Error::other)?,
        );
        Ok(Self {
            capture,
            scratch: crate::linux::Scratch::new(),
            totals: LiveStatistics::EMPTY,
            initial_drops,
            budget: Budget::new(packets, duration, Instant::now()),
            interface_name: interface.to_owned(),
            pinned_interface,
            link_type,
            interface_identity,
        })
    }

    /// Return the normal stop reason after the receive loop reaches EOF
    #[must_use]
    pub const fn stop_reason(&self) -> Option<StopReason> {
        self.budget.stop_reason()
    }

    /// Return backend counters without claiming that they measure physical wire loss
    ///
    /// # Errors
    /// Returns an error when source identity changed or capture statistics are unavailable
    pub fn statistics(&mut self) -> Result<LiveStatistics, io::Error> {
        self.revalidate_interface()?;
        let drops = self
            .pinned_interface
            .drops()?
            .saturating_sub(self.initial_drops);
        let delta = self.capture.packet_stats()?;
        self.totals.record(
            delta.received(),
            delta.dropped(),
            u32::try_from(drops).unwrap_or(u32::MAX),
        );
        self.revalidate_interface()?;
        Ok(self.totals)
    }

    /// Return the exact data-link layout reported by Linux
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Return the checked namespace and interface identity for this live handle
    ///
    /// The interface object comes from the sysfs mount, which must show the
    /// calling thread's network namespace
    ///
    /// # Errors
    /// Returns an error when the retained descriptors, name binding, socket
    /// binding, or data-link layout no longer matches the identity opened
    pub fn interface_identity(&self) -> Result<super::interface::LiveInterfaceIdentity, io::Error> {
        self.revalidate_interface()?;
        Ok(self.interface_identity)
    }

    fn revalidate_interface(&self) -> io::Result<()> {
        super::interface::revalidate_capture(
            &self.capture,
            &self.interface_name,
            self.interface_identity,
            &self.pinned_interface,
        )
    }

    /// Wait for readiness for at most one poll interval within the live deadline
    ///
    /// # Errors
    /// Returns an error if polling the capture descriptor fails
    pub fn wait_for_packet(&self) -> io::Result<()> {
        const POLL_INTERVAL: Duration = Duration::from_millis(100);
        let remaining = self.budget.remaining_duration(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        // Wait for kernel packet readiness instead of sleeping on a fixed timer
        let timeout = rustix::event::Timespec::try_from(remaining.min(POLL_INTERVAL))
            .map_err(io::Error::other)?;
        let mut fds = [rustix::event::PollFd::new(
            &self.capture,
            rustix::event::PollFlags::IN,
        )];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
            Err(error) => Err(io::Error::from(error)),
        }
    }

    /// Attempt one receive without waiting for packet readiness
    ///
    /// An idle source returns `Pending`. Only the original capture budget
    /// can end the stream with `Ready(None)`
    ///
    /// # Errors
    /// Returns an error if capture, frame conversion or identity validation fails
    pub fn try_recv(&mut self) -> io::Result<Poll<Option<CapturedFrame>>> {
        // The budget decides whether EOF is a normal packet-limit or deadline stop
        if self.budget.poll(Instant::now()).is_some() {
            return Ok(Poll::Ready(None));
        }
        // Never expose bytes after the requested kernel object has changed
        self.revalidate_interface()?;
        let Some(frame) =
            self.scratch
                .receive(&self.capture, self.interface_identity, self.link_type)?
        else {
            return Ok(Poll::Pending);
        };
        // A change during acquisition invalidates the copied frame
        self.revalidate_interface()?;
        #[cfg(test)]
        delivery_tests::before_delivery();
        // A frame acquired too late cannot satisfy the packet limit
        if self.budget.poll(Instant::now()).is_some() {
            return Ok(Poll::Ready(None));
        }
        self.budget.consume_packet();
        Ok(Poll::Ready(Some(frame)))
    }
}

impl LinkIo for LiveLink {
    type Error = io::Error;

    fn recv(&mut self) -> Result<Option<CapturedFrame>, Self::Error> {
        loop {
            match self.try_recv()? {
                Poll::Ready(frame) => return Ok(frame),
                Poll::Pending => self.wait_for_packet()?,
            }
        }
    }
}
