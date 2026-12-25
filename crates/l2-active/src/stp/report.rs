//! Exact observed BPDU candidates and capture quality

use l2_capture::CapturedFrame;
use l2_codecs::{BridgeId, PortId, StpError, StpFrame};
use l2_core::DecodeError;

use crate::RunSummary;

use super::wire;

/// Why a candidate could not be interpreted as a supported BPDU
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MalformedStp {
    /// The Ethernet or declared 802.3 envelope was malformed
    Ethernet(DecodeError),
    /// The Ethernet source was not a nonzero unicast address
    SourceAddress,
    /// The STP LLC or BPDU fields were malformed
    Bpdu(StpError),
}

/// The interpretation supported by an observed candidate's exact bytes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StpEvidence {
    /// The baseline STP or RSTP decoder accepted this candidate
    Decoded,
    /// The candidate contained malformed fields
    Malformed(MalformedStp),
    /// A recognized version, type, or extension lies outside decoder support
    Unsupported(StpError),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SenderRootClaim {
    pub(super) source: [u8; 6],
    pub(super) bridge: BridgeId,
    pub(super) port: PortId,
    pub(super) root: BridgeId,
}

/// One distinct candidate and its original capture metadata
#[derive(Debug)]
pub struct StpObservation {
    pub(super) frame: CapturedFrame,
    pub(super) evidence: StpEvidence,
    pub(super) sender_root: Option<SenderRootClaim>,
}

impl StpObservation {
    /// Borrow the actual received bytes and their capture metadata
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }

    /// Return the parser classification without treating it as authentication
    #[must_use]
    pub const fn evidence(&self) -> StpEvidence {
        self.evidence
    }

    /// Decode the retained supported frame using the canonical STP decoder
    #[must_use]
    pub fn decoded(&self) -> Option<StpFrame<'_>> {
        if self.evidence != StpEvidence::Decoded {
            return None;
        }
        wire::decoded(&self.frame)
    }
}

/// Results of one receive-only, bounded spanning-tree observation window
#[derive(Debug)]
pub struct StpReport {
    pub(super) observations: Vec<StpObservation>,
    pub(super) unrelated_packets: u32,
    pub(super) summary: RunSummary,
}

impl StpReport {
    /// Borrow distinct candidate frames in collection order
    #[must_use]
    pub fn observations(&self) -> &[StpObservation] {
        &self.observations
    }

    /// Count scoped frames outside this STP envelope
    #[must_use]
    pub const fn unrelated_packets(&self) -> u32 {
        self.unrelated_packets
    }

    /// Return whether one sender, bridge, and port advertised different roots
    ///
    /// Frames are unauthenticated, so this compares claims rather than proving
    /// a topology change or identifying the cause
    #[must_use]
    pub fn has_sender_root_changes(&self) -> bool {
        // Use root claims cached during classification instead of re-decoding each frame
        let mut seen: Vec<SenderRootClaim> = Vec::with_capacity(self.observations.len());
        for current in &self.observations {
            let Some(claim) = current.sender_root else {
                continue;
            };
            if let Some(prior) = seen.iter().find(|prior| {
                prior.source == claim.source
                    && prior.bridge == claim.bridge
                    && prior.port == claim.port
            }) {
                if prior.root != claim.root {
                    return true;
                }
            } else {
                seen.push(claim);
            }
        }
        false
    }

    /// Borrow the common capture-quality and resource accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
