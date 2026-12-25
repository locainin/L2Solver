//! Active spanning-tree guard and superior-root election assessment

use std::{
    fmt,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

use super::{StpObservation, StpReport, wire};

/// Fixed number of superior configuration BPDUs in one assessment
pub const STP_GUARD_SENDS: u8 = 3;
/// Fixed delay between superior configuration BPDUs
pub const STP_GUARD_INTERVAL: Duration = Duration::from_millis(100);

/// A fixed superior configuration BPDU could not be encoded
#[derive(Debug)]
pub struct StpProbeError(l2_core::EncodeError);

impl fmt::Display for StpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "cannot encode superior STP configuration BPDU: {}",
            self.0
        )
    }
}

impl std::error::Error for StpProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Three priority-zero configuration BPDUs and a bounded response window
#[derive(Clone, Debug)]
pub struct StpGuardProbe {
    source_mac: MacAddress,
    limits: Limits,
    frame: Vec<u8>,
}

impl StpGuardProbe {
    /// Encode the fixed priority-zero root/bridge claim for the selected interface
    ///
    /// # Errors
    /// Returns an error if the shared Ethernet encoder rejects the fixed frame
    pub fn new(source_mac: MacAddress, limits: Limits) -> Result<Self, StpProbeError> {
        let frame = wire::encode_superior_probe(source_mac).map_err(StpProbeError)?;
        Ok(Self {
            source_mac,
            limits,
            frame,
        })
    }

    /// Return the interface MAC used as Ethernet source, root ID, and bridge ID
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free BPDU sent on every attempt
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run the finite assessment under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<StpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline that cannot extend the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<StpReport, RunError> {
        run_dedup_burst(
            link,
            self.frame(),
            STP_GUARD_SENDS,
            STP_GUARD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}

pub(super) fn run_dedup_burst(
    link: &mut impl ActiveLink,
    frame: &[u8],
    count: u8,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<StpReport, RunError> {
    let repetitions = NonZeroU8::new(count).unwrap_or(NonZeroU8::MIN);
    let collected = collect_burst_until(
        link,
        frame,
        repetitions,
        interval,
        limits,
        cancelled,
        deadline,
        MAX_OBSERVATIONS,
        |captured, observations: &[StpObservation]| {
            let Some(classified) = wire::classify(&captured) else {
                return CollectAction::Unmatched;
            };
            if observations
                .iter()
                .any(|existing| existing.frame.bytes() == captured.bytes())
            {
                return CollectAction::Ignore;
            }
            CollectAction::Retain(StpObservation {
                frame: captured,
                evidence: classified.evidence,
                sender_root: classified.sender_root,
            })
        },
    )?;
    Ok(StpReport {
        observations: collected.observations,
        unrelated_packets: collected.unmatched_packets,
        summary: collected.summary,
    })
}
