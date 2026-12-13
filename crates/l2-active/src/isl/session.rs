//! Collect scoped ISL candidates without transmitting

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, Limits, RunError,
    session::{collect_bounded, deadline_for},
};

use super::{IslObservation, IslReport, wire};

/// One bounded receive-only ISL observation window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IslMonitor {
    limits: Limits,
}

impl IslMonitor {
    /// Select finite duration and capture budgets
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self { limits }
    }
    /// Return the admitted time and receive budgets
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }
    /// Collect scoped ISL candidates without transmitting
    ///
    /// # Errors
    /// Returns an allocation or deadline error before collection begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<IslReport, RunError> {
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
    ) -> Result<IslReport, RunError> {
        // The shared listener checks scope and charges each received frame
        let collected = collect_bounded(link, self.limits, cancelled, deadline, |frame| {
            wire::classify(frame.bytes()).map(|evidence| IslObservation { frame, evidence })
        })?;
        Ok(IslReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
