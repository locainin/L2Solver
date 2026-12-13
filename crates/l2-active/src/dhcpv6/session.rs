//! Send one `DHCPv6` Solicit and retain correlated Advertise responses

use std::{sync::atomic::AtomicBool, time::Instant};

use crate::{ActiveLink, RunError, session};

use super::{Dhcpv6Observation, Dhcpv6Probe, Dhcpv6Report, wire};

const MAX_OBSERVATIONS: usize = 64;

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
    ) -> Result<Dhcpv6Report, RunError> {
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(MAX_OBSERVATIONS)
            .map_err(|_| RunError::Allocation)?;
        let expected = if let Some(servers) = &self.expected {
            let mut copy = Vec::new();
            copy.try_reserve_exact(servers.len())
                .map_err(|_| RunError::Allocation)?;
            copy.extend_from_slice(servers);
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
                let Some(advertise) = wire::advertise(self, frame.bytes()) else {
                    unmatched_packets += 1;
                    return false;
                };
                if observations
                    .iter()
                    .any(|item: &Dhcpv6Observation| item.advertise == advertise)
                {
                    return false;
                }
                observations.push(Dhcpv6Observation { advertise, frame });
                observations.len() == MAX_OBSERVATIONS
            },
        )?;
        Ok(Dhcpv6Report {
            expected,
            observations,
            unmatched_packets,
            summary,
        })
    }
}
