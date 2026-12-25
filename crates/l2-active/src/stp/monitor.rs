//! Scoped collection of actual inbound spanning-tree candidates

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, collect_bounded_with, deadline_for},
};

use super::{StpObservation, StpReport, wire};

/// A bounded receive-only inventory of standard Ethernet STP traffic
#[derive(Clone, Copy, Debug)]
pub struct StpMonitor {
    limits: Limits,
}

impl StpMonitor {
    /// Set the admitted capture-work and time ceilings
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self { limits }
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }

    /// Collect without transmitting and retain distinct candidate frames
    ///
    /// # Errors
    /// Returns an error if bounded result preparation fails
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<StpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Collect under an absolute deadline shared with interface setup
    ///
    /// # Errors
    /// Returns an error if bounded result preparation fails
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<StpReport, RunError> {
        let collected =
            collect_bounded_with(link, self.limits, cancelled, deadline, |frame, seen| {
                let Some(classified) = wire::classify(&frame) else {
                    return CollectAction::Unmatched;
                };
                // Identical copies count as work but do not consume another slot
                if seen
                    .iter()
                    .any(|observation: &StpObservation| observation.frame.bytes() == frame.bytes())
                {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(StpObservation {
                    frame,
                    evidence: classified.evidence,
                    sender_root: classified.sender_root,
                })
            })?;
        Ok(StpReport {
            observations: collected.observations,
            unrelated_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
