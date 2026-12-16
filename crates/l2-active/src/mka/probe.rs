//! Bounded EAPOL-Start-triggered MKA posture collection

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    dot1x::Dot1xProbe,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

use super::{
    MkaObservation, MkaReport,
    wire::{MkaClassification, decode_frame},
};

/// One canonical EAPOL-Start followed by strict passive MKA posture collection
#[derive(Clone, Debug)]
pub struct MkaPostureProbe {
    start: Dot1xProbe,
}

impl MkaPostureProbe {
    /// Construct the assessment from the already-supported canonical EAPOL-Start primitive
    ///
    /// # Errors
    /// Returns an encoder error if the canonical Start frame cannot be built
    pub fn new(source: MacAddress, limits: Limits) -> Result<Self, l2_core::EncodeError> {
        Ok(Self {
            start: Dot1xProbe::new(source, limits)?,
        })
    }

    /// Return the selected interface identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.start.source_mac()
    }

    /// Return admitted collection limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.start.limits()
    }

    /// Borrow the canonical EAPOL-Start frame
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        self.start.frame()
    }

    /// Send one canonical Start and collect MKA posture claims
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MkaReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits())?)
    }

    /// Run under a shared deadline that cannot extend the admitted timeout
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MkaReport, RunError> {
        let mut malformed_candidates = 0_u32;
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits(),
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| match decode_frame(frame.bytes(), self.source_mac()) {
                MkaClassification::Posture(source, posture) => {
                    CollectAction::Retain(MkaObservation {
                        frame,
                        source,
                        posture,
                    })
                }
                MkaClassification::Malformed => {
                    malformed_candidates = malformed_candidates.saturating_add(1);
                    CollectAction::Ignore
                }
                MkaClassification::Unrelated => CollectAction::Unmatched,
            },
        )?;
        Ok(MkaReport {
            observations: collected.observations,
            malformed_candidates,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
