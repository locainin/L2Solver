//! Collect bounded `GLBPv1` Hello candidates without transmitting

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, collect_bounded_with, deadline_for},
};

use super::{
    GlbpObservation, GlbpReport,
    wire::{self, Candidate},
};

/// One receive-only `GLBPv1` IPv4 Hello window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpMonitor {
    group: Option<u16>,
    limits: Limits,
}

impl GlbpMonitor {
    /// Select one group or all groups under finite receive limits
    #[must_use]
    pub const fn new(group: Option<u16>, limits: Limits) -> Self {
        Self { group, limits }
    }

    /// Return the optional selected group
    #[must_use]
    pub const fn group(self) -> Option<u16> {
        self.group
    }

    /// Return the finite receive budgets
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }

    /// Collect valid multicast Hellos without transmitting
    ///
    /// # Errors
    /// Returns allocation or deadline failures before collection begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<GlbpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Collect valid multicast Hellos under one shared absolute deadline
    ///
    /// # Errors
    /// Returns allocation, transport, accounting, or deadline failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<GlbpReport, RunError> {
        let mut malformed_packets = 0_u32;
        let collected =
            collect_bounded_with(link, self.limits, cancelled, deadline, |frame, _| {
                match wire::classify(frame.bytes(), self.group) {
                    Candidate::Claim(claim) => {
                        CollectAction::Retain(GlbpObservation { frame, claim })
                    }
                    Candidate::Malformed => {
                        malformed_packets = malformed_packets.saturating_add(1);
                        CollectAction::Ignore
                    }
                    Candidate::Unmatched => CollectAction::Unmatched,
                }
            })?;
        Ok(GlbpReport {
            observations: collected.observations,
            malformed_packets,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
