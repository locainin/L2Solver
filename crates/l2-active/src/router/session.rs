//! Send one Router Solicitation and retain qualifying Router Advertisements

use std::{sync::Arc, sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

use super::{RouterObservation, RouterProbe, RouterReport, wire};

impl RouterProbe {
    /// Send the prepared Router Solicitation and retain qualifying Router Advertisements
    ///
    /// # Errors
    /// Returns an error only for preparation failures before sending
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RouterReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under an absolute deadline shared with interface and helper setup
    ///
    /// # Errors
    /// Returns an error only for preparation failures before sending
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RouterReport, RunError> {
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations: &[RouterObservation]| {
                let Some(advertisement) = wire::advertisement(self, frame.bytes()) else {
                    return CollectAction::Unmatched;
                };
                if observations
                    .iter()
                    .any(|item| item.advertisement == advertisement)
                {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(RouterObservation {
                    advertisement,
                    frame,
                })
            },
        )?;
        Ok(RouterReport {
            expected: self.expected.as_ref().map(Arc::clone),
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
