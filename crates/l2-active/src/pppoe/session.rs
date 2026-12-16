//! Send one PADI and retain only PADO responses correlated by Host-Uniq

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, RunError,
    session::{self, CollectAction, MAX_OBSERVATIONS},
};

use super::{PppoeDiscoveryObservation, PppoeDiscoveryProbe, PppoeDiscoveryReport, wire};

impl PppoeDiscoveryProbe {
    /// Submit one prepared PADI and collect bounded correlated PADO responses
    ///
    /// # Errors
    /// Returns an error when storage or a deadline cannot be prepared before send
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<PppoeDiscoveryReport, RunError> {
        let deadline = session::deadline_for(self.limits)?;
        self.run_until(link, cancelled, deadline)
    }

    /// Run within an absolute deadline shared with interface and helper setup
    ///
    /// # Errors
    /// Returns an error when storage or a deadline cannot be prepared before send
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<PppoeDiscoveryReport, RunError> {
        let expected = match &self.expected {
            Some(list) => {
                let mut cloned = Vec::new();
                cloned
                    .try_reserve_exact(list.len())
                    .map_err(|_| RunError::Allocation)?;
                cloned.extend_from_slice(list);
                Some(cloned)
            }
            None => None,
        };
        let collected = session::collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations: &[PppoeDiscoveryObservation]| {
                let Some(advertisement) = wire::pado(self, frame.bytes()) else {
                    return CollectAction::Unmatched;
                };
                if observations
                    .iter()
                    .any(|item| item.advertisement == advertisement)
                {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(PppoeDiscoveryObservation {
                    advertisement,
                    frame,
                })
            },
        )?;
        Ok(PppoeDiscoveryReport {
            expected,
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
