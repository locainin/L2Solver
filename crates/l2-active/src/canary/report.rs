//! Cryptographically verified Layer-2 canary arrival observations

use l2_canary::VerifiedCanary;
use l2_capture::CapturedFrame;
use l2_onpath::MacAddress;

use crate::RunSummary;

/// One HMAC-verified canary frame captured on the receiving interface
#[derive(Clone, Debug)]
pub struct CanaryObservation {
    pub(super) source_mac: MacAddress,
    pub(super) destination_mac: [u8; 6],
    pub(super) verified: VerifiedCanary,
    pub(super) frame: CapturedFrame,
}

impl CanaryObservation {
    /// Return the observed Ethernet source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the observed Ethernet destination MAC
    #[must_use]
    pub const fn destination_mac(&self) -> [u8; 6] {
        self.destination_mac
    }

    /// Return the cryptographically verified canary metadata and SHA-256 wire digest
    #[must_use]
    pub const fn verified(&self) -> &VerifiedCanary {
        &self.verified
    }

    /// Return the exact captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded receive report for one authenticated canary isolation test
#[derive(Debug)]
pub struct CanaryReport {
    pub(super) observations: Vec<CanaryObservation>,
    pub(super) invalid_canary_frames: u32,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl CanaryReport {
    /// Whether the expected cryptographically authenticated canary arrived
    #[must_use]
    pub const fn arrived(&self) -> bool {
        !self.observations.is_empty()
    }

    /// Return all verified matching canary observations
    #[must_use]
    pub fn observations(&self) -> &[CanaryObservation] {
        &self.observations
    }

    /// Return `EtherType` `0x88b5` frames whose HMAC, identity, sequence, or nonce failed verification
    #[must_use]
    pub const fn invalid_canary_frames(&self) -> u32 {
        self.invalid_canary_frames
    }

    /// Return non-canary frames admitted by the socket filter
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Return transport and budget accounting for the receive window
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
