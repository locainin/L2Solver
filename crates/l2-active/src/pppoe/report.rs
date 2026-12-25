//! Correlated `PPPoE` discovery observations and allowlist classification

use std::sync::Arc;

use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::RunSummary;

/// Decoded fields of one correlated `PPPoE` Active Discovery Offer
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PppoePado {
    pub(super) source_mac: MacAddress,
    pub(super) ac_name: Vec<u8>,
    pub(super) service_name: Vec<u8>,
    pub(super) ac_cookie: Option<Vec<u8>>,
    pub(super) relay_session_id: Option<Vec<u8>>,
}

impl PppoePado {
    /// Return the Access Concentrator Ethernet identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the Access-Concentrator-Name tag value
    #[must_use]
    pub fn ac_name(&self) -> &[u8] {
        &self.ac_name
    }

    /// Return the offered Service-Name tag value
    #[must_use]
    pub fn service_name(&self) -> &[u8] {
        &self.service_name
    }

    /// Return the optional opaque AC-Cookie needed by a later, separately authorized PADR
    #[must_use]
    pub fn ac_cookie(&self) -> Option<&[u8]> {
        self.ac_cookie.as_deref()
    }

    /// Return the optional Relay-Session-Id that a later PADR would need to echo
    #[must_use]
    pub fn relay_session_id(&self) -> Option<&[u8]> {
        self.relay_session_id.as_deref()
    }
}

/// One retained correlated PADO and its exact captured frame
#[derive(Clone, Debug)]
pub struct PppoeDiscoveryObservation {
    pub(super) advertisement: PppoePado,
    pub(super) frame: CapturedFrame,
}

impl PppoeDiscoveryObservation {
    /// Return the decoded PADO fields
    #[must_use]
    pub const fn advertisement(&self) -> &PppoePado {
        &self.advertisement
    }

    /// Return the exact captured Ethernet frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Outcome of comparing correlated PADO sources with an optional allowlist
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PppoeDiscoveryStatus {
    /// No correlated PADO was observed before the operation stopped
    NoOffer,
    /// At least one PADO was observed without an expected-AC allowlist
    Observed,
    /// Every correlated PADO came from an expected Access Concentrator
    MatchedExpected,
    /// At least one correlated PADO came from an unexpected Access Concentrator
    UnexpectedAccessConcentrator,
}

/// Bounded result of one PADI/PADO discovery exchange
#[derive(Debug)]
pub struct PppoeDiscoveryReport {
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) observations: Vec<PppoeDiscoveryObservation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl PppoeDiscoveryReport {
    /// Classify correlated PADO sources against the optional allowlist
    #[must_use]
    pub fn status(&self) -> PppoeDiscoveryStatus {
        if self.observations.is_empty() {
            return PppoeDiscoveryStatus::NoOffer;
        }
        let Some(expected) = &self.expected else {
            return PppoeDiscoveryStatus::Observed;
        };
        if self
            .observations
            .iter()
            .all(|item| expected.contains(&item.advertisement.source_mac))
        {
            PppoeDiscoveryStatus::MatchedExpected
        } else {
            PppoeDiscoveryStatus::UnexpectedAccessConcentrator
        }
    }

    /// Return all distinct correlated PADO observations
    #[must_use]
    pub fn observations(&self) -> &[PppoeDiscoveryObservation] {
        &self.observations
    }

    /// Return admitted frames that did not match the PADI scope
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Return transport and receive-budget accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
