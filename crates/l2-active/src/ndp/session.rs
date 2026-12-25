//! One bounded solicitation and collection of actual captured replies

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

use super::{NdpObservation, NdpProbe, NdpReport, wire};

impl NdpProbe {
    /// Send the prepared frame and retain qualifying actual advertisements
    ///
    /// A completed send records socket acceptance, not physical arrival
    ///
    /// # Errors
    /// Returns an error only for preparation failures before sending
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<NdpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under an absolute deadline shared with interface and helper setup
    ///
    /// A later deadline cannot extend the prepared operation's time limit
    ///
    /// # Errors
    /// Returns an error only for preparation failures before sending
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<NdpReport, RunError> {
        // Shared accounting includes unrelated frames before protocol matching
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations: &[NdpObservation]| {
                let Some((mac, source_ip)) = wire::advertisement(self, frame.bytes()) else {
                    return CollectAction::Unmatched;
                };
                if observations.iter().any(|item| item.mac == mac) {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(NdpObservation {
                    mac,
                    source_ip,
                    frame,
                })
            },
        )?;
        Ok(NdpReport {
            expected: self.expected,
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
