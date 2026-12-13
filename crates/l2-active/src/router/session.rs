//! Send one Router Solicitation and retain qualifying Router Advertisements

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{ActiveLink, RunError, session};

use super::{RouterObservation, RouterProbe, RouterReport, wire};

const MAX_OBSERVATIONS: usize = 64;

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
        let deadline = session::deadline_for(self.limits)?;
        self.run_until(link, cancelled, deadline)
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
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(MAX_OBSERVATIONS)
            .map_err(|_| RunError::Allocation)?;
        let expected = if let Some(routers) = &self.expected {
            let mut copy = Vec::new();
            copy.try_reserve_exact(routers.len())
                .map_err(|_| RunError::Allocation)?;
            copy.extend_from_slice(routers);
            Some(copy)
        } else {
            None
        };
        let mut unmatched_packets = 0_u32;
        let summary = session::run_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            |frame| {
                let Some(advertisement) = wire::advertisement(self, frame.bytes()) else {
                    unmatched_packets += 1;
                    return false;
                };
                if observations
                    .iter()
                    .any(|item: &RouterObservation| item.advertisement == advertisement)
                {
                    return false;
                }
                observations.push(RouterObservation {
                    advertisement,
                    frame,
                });
                observations.len() == MAX_OBSERVATIONS
            },
        )?;
        Ok(RouterReport {
            expected,
            observations,
            unmatched_packets,
            summary,
        })
    }
}
