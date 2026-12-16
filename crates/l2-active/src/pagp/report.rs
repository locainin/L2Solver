//! Decoded `PAgP` peer claims and bounded assessment reports

use std::fmt;

use l2_capture::CapturedFrame;
use l2_onpath::MacAddress;

use crate::RunSummary;

use super::{PagpFlags, PagpParticipant};

/// One structurally valid unauthenticated `PAgP` peer claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagpClaim {
    pub(super) source: MacAddress,
    pub(super) flags: PagpFlags,
    pub(super) local: PagpParticipant,
    pub(super) partner: Option<PagpParticipant>,
    pub(super) partner_count: u16,
}

impl PagpClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(self) -> MacAddress {
        self.source
    }

    /// Return the peer flags
    #[must_use]
    pub const fn flags(self) -> PagpFlags {
        self.flags
    }

    /// Return the peer's local participant block
    #[must_use]
    pub const fn local(self) -> PagpParticipant {
        self.local
    }

    /// Return the optional peer-advertised partner block
    #[must_use]
    pub const fn partner(self) -> Option<PagpParticipant> {
        self.partner
    }

    /// Return the peer-advertised partner count
    #[must_use]
    pub const fn partner_count(self) -> u16 {
        self.partner_count
    }
}

/// One captured `PAgP` claim and its source frame
pub struct PagpObservation {
    pub(super) frame: CapturedFrame,
    pub(super) claim: PagpClaim,
}

impl fmt::Debug for PagpObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("PagpObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl PagpObservation {
    /// Return the decoded unauthenticated claim
    #[must_use]
    pub const fn claim(&self) -> PagpClaim {
        self.claim
    }

    /// Borrow the original capture
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded `PAgP` assessment result
#[derive(Debug)]
pub struct PagpReport {
    pub(super) observations: Vec<PagpObservation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl PagpReport {
    /// Borrow exact peer-correlated `PAgP` observations
    #[must_use]
    pub fn observations(&self) -> &[PagpObservation] {
        &self.observations
    }

    /// Return admitted candidates outside the exact correlation profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow bounded transport and receive accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
