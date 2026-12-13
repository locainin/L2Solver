//! Receive actual discovery advertisements without sending a packet

use std::{sync::atomic::AtomicBool, time::Instant};

use super::decode;
use super::{DiscoveryObservation, DiscoveryReport};
use crate::{
    ActiveLink, Limits, RunError,
    session::{collect_bounded, deadline_for},
};

/// Maximum recognized discovery frames retained by one bounded operation
pub const MAX_OBSERVATIONS: usize = crate::session::MAX_OBSERVATIONS;

/// One bounded receive-only discovery collection
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryMonitor {
    limits: Limits,
}

impl DiscoveryMonitor {
    /// Select finite duration and receive limits before opening a link
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self { limits }
    }
    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }
    /// Collect real frames on the selected active link without transmitting
    ///
    /// # Errors
    /// Returns an allocation or deadline error before collection begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DiscoveryReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }
    /// Collect under a shared absolute deadline that cannot extend the limit
    ///
    /// # Errors
    /// Returns an allocation or deadline error before collection begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DiscoveryReport, RunError> {
        let collected = collect_bounded(link, self.limits, cancelled, deadline, |frame| {
            decode::decode(frame.bytes()).map(|decoded| DiscoveryObservation::new(frame, decoded))
        })?;
        Ok(DiscoveryReport {
            summary: collected.summary,
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
        })
    }
}
