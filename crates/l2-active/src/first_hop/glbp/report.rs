//! Bounded GLBP claims and their capture provenance

use std::{fmt, net::Ipv4Addr};

use l2_capture::CapturedFrame;
use l2_codecs::GlbpHello;
use l2_onpath::MacAddress;

use crate::RunSummary;

/// One strictly decoded peer Hello with packet-source scope
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpClaim {
    pub(super) source_mac: MacAddress,
    pub(super) source_ip: Ipv4Addr,
    pub(super) hello: GlbpHello,
}

impl GlbpClaim {
    /// Return the Ethernet source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the IPv4 source claim
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Borrow the redacted decoded Hello
    #[must_use]
    pub const fn hello(&self) -> &GlbpHello {
        &self.hello
    }
}

/// A packet-backed valid GLBP Hello observation
pub struct GlbpObservation {
    pub(super) frame: CapturedFrame,
    pub(super) claim: GlbpClaim,
}

impl fmt::Debug for GlbpObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("GlbpObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl GlbpObservation {
    /// Borrow the exact captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }

    /// Borrow the strictly decoded claim
    #[must_use]
    pub const fn claim(&self) -> &GlbpClaim {
        &self.claim
    }
}

/// Bounded GLBP observation or advertisement result
pub struct GlbpReport {
    pub(super) observations: Vec<GlbpObservation>,
    pub(super) malformed_packets: u32,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl fmt::Debug for GlbpReport {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("GlbpReport")
            .field("observations", &self.observations)
            .field("malformed_packets", &self.malformed_packets)
            .field("unmatched_packets", &self.unmatched_packets)
            .field("stop_reason", &self.summary.stop_reason())
            .finish_non_exhaustive()
    }
}

impl GlbpReport {
    /// Borrow valid packet-backed peer claims in capture order
    #[must_use]
    pub fn observations(&self) -> &[GlbpObservation] {
        &self.observations
    }

    /// Return the count of GLBP-shaped candidates that failed strict validation
    #[must_use]
    pub const fn malformed_packets(&self) -> u32 {
        self.malformed_packets
    }

    /// Return complete captured frames outside the selected GLBP profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow transport, receive-budget, loss, and termination accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
