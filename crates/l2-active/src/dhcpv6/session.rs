//! Send one `DHCPv6` Solicit and retain correlated Advertise responses

use std::{sync::Arc, sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

use super::{Dhcpv6Observation, Dhcpv6Probe, Dhcpv6Report, wire};

impl Dhcpv6Probe {
    /// Submit the prepared `DHCPv6` Solicit and collect correlated Advertise offers
    ///
    /// # Errors
    /// Returns an error when storage or a deadline cannot be prepared before send
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Dhcpv6Report, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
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
    ) -> Result<Dhcpv6Report, RunError> {
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations: &[Dhcpv6Observation]| {
                let Some(advertise) = wire::advertise(self, frame.bytes()) else {
                    return CollectAction::Unmatched;
                };
                if observations.iter().any(|item| item.advertise == advertise) {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(Dhcpv6Observation { advertise, frame })
            },
        )?;
        Ok(Dhcpv6Report {
            expected: self.expected.as_ref().map(Arc::clone),
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
