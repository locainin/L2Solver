//! Execute one bounded discover and retain only correlated actual offers

use std::{sync::Arc, sync::atomic::AtomicBool, time::Instant};

use crate::{
    ActiveLink, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

use super::{DhcpObservation, DhcpProbe, DhcpReport, decode};

impl DhcpProbe {
    /// Submit the preauthorized discover and collect scoped offer evidence
    ///
    /// No lease is requested and no local network state is changed. A socket
    /// accepting the send does not prove that a device received the frame
    ///
    /// # Errors
    /// Returns an error when storage or a deadline cannot be prepared before send
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DhcpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run within an absolute deadline shared with helper and interface setup
    ///
    /// The deadline cannot extend the prepared operation's own time limit
    ///
    /// # Errors
    /// Returns an error when storage or a deadline cannot be prepared before send
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DhcpReport, RunError> {
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations: &[DhcpObservation]| {
                let Some(offer) = decode::offer(frame.bytes(), self.source, self.transaction)
                else {
                    return CollectAction::Ignore;
                };
                if observations.iter().any(|existing| existing.offer == offer) {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(DhcpObservation { offer, frame })
            },
        )?;
        Ok(DhcpReport {
            summary: collected.summary,
            allowed: self.allowed.as_ref().map(Arc::clone),
            observations: collected.observations,
        })
    }
}
