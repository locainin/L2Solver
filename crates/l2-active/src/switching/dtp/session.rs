//! Collect DTP candidates without transmitting

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, Limits, RunError,
    session::{collect_bounded, deadline_for},
};

use super::{DtpObservation, DtpReport, wire};

/// One bounded receive-only DTP observation window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DtpMonitor {
    limits: Limits,
}

impl DtpMonitor {
    /// Select the finite duration and capture budgets
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self { limits }
    }
    /// Return the admitted time and capture budgets
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }
    /// Collect scoped DTP frames without sending a packet
    ///
    /// # Errors
    /// Returns an allocation or deadline error before collection begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DtpReport, RunError> {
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
    ) -> Result<DtpReport, RunError> {
        let collected = collect_bounded(link, self.limits, cancelled, deadline, |frame| {
            wire::classify(frame.bytes()).map(|evidence| DtpObservation { frame, evidence })
        })?;
        Ok(DtpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
