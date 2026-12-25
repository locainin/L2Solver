//! Bounded EAPOL/EAP relay receive monitors and single-send probes

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{ActiveLink, Limits, RunError, RunSummary, session};

use super::types::{
    Dot1xRelayFrame, RelayDestination, RelayError, RelayExpectation, RelaySource,
    decode_captured_eap,
};

/// One independently reconstructed EAP-only frame with a single-send budget
#[derive(Clone, Debug)]
pub struct Dot1xRelayProbe {
    relay: Dot1xRelayFrame,
    limits: Limits,
}

/// One bounded receive window that retains the first valid EAP-only relay frame
#[derive(Clone, Debug)]
pub struct Dot1xRelayMonitor {
    relay_source: RelaySource,
    destination: RelayDestination,
    expectation: RelayExpectation,
    limits: Limits,
}

/// Actual evidence and transport accounting from one relay receive window
#[derive(Debug)]
pub struct Dot1xRelayCapture {
    relay: Option<Dot1xRelayFrame>,
    rejected_frames: u32,
    summary: RunSummary,
}

impl Dot1xRelayCapture {
    /// Borrow the first complete EAP frame reconstructed for the selected egress
    #[must_use]
    pub const fn relay(&self) -> Option<&Dot1xRelayFrame> {
        self.relay.as_ref()
    }

    /// Consume the retained frame for a subsequent typed send operation
    #[must_use]
    pub fn into_relay(self) -> Option<Dot1xRelayFrame> {
        self.relay
    }

    /// Count scoped frames rejected by strict EAP reconstruction
    #[must_use]
    pub const fn rejected_frames(&self) -> u32 {
        self.rejected_frames
    }

    /// Borrow receive quality and stop-reason accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

impl Dot1xRelayMonitor {
    /// Prepare one receive window for a selected opposite-link identity
    #[must_use]
    pub const fn new(
        egress_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Self {
        Self {
            relay_source: RelaySource::Interface(egress_source),
            destination,
            expectation: RelayExpectation::Any,
            limits,
        }
    }

    /// Prepare a receive window that preserves each captured endpoint identity
    #[must_use]
    pub const fn transparent(
        interface_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Self {
        Self {
            relay_source: RelaySource::IngressPeer {
                interface: interface_source,
            },
            destination,
            expectation: RelayExpectation::Any,
            limits,
        }
    }

    /// Restrict this receive window to one transaction phase
    #[must_use]
    pub const fn with_expectation(mut self, expectation: RelayExpectation) -> Self {
        self.expectation = expectation;
        self
    }

    /// Return the finite receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Collect the first strictly valid EAP relay candidate
    ///
    /// # Errors
    /// Returns allocation or deadline preparation failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Dot1xRelayCapture, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Collect under a shared absolute deadline
    ///
    /// # Errors
    /// Returns allocation or deadline preparation failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Dot1xRelayCapture, RunError> {
        let mut relay = None;
        let mut rejected_frames = 0_u32;
        let summary =
            session::run_listen_until(link, self.limits, cancelled, deadline, |captured| {
                let candidate = match self.relay_source {
                    RelaySource::Interface(source) => {
                        Dot1xRelayFrame::from_captured(captured.bytes(), source, self.destination)
                    }
                    RelaySource::IngressPeer { interface } => {
                        match decode_captured_eap(captured.bytes()) {
                            Ok((ingress_source, _, _)) if ingress_source == interface => {
                                Err(RelayError::Loop)
                            }
                            Ok((ingress_source, version, body)) => Dot1xRelayFrame::from_eap_inner(
                                ingress_source,
                                ingress_source,
                                self.destination,
                                version,
                                body,
                                true,
                            ),
                            Err(error) => Err(error),
                        }
                    }
                };
                if let Ok(candidate) = candidate {
                    if expectation_matches(self.expectation, &candidate) {
                        relay = Some(candidate);
                        true
                    } else {
                        rejected_frames = rejected_frames.saturating_add(1);
                        false
                    }
                } else {
                    rejected_frames = rejected_frames.saturating_add(1);
                    false
                }
            })?;
        Ok(Dot1xRelayCapture {
            relay,
            rejected_frames,
            summary,
        })
    }
}

impl Dot1xRelayProbe {
    /// Prepare one typed relay transmission from a captured EAPOL/EAP frame
    ///
    /// # Errors
    /// Returns the same strict validation failures as [`Dot1xRelayFrame`]
    pub fn from_captured(
        captured: &[u8],
        egress_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_captured(captured, egress_source, destination)?,
            limits,
        })
    }

    /// Reconstruct one probe from typed fields at the helper boundary
    ///
    /// # Errors
    /// Rejects malformed EAP, loops, unsupported versions, and encoding errors
    pub fn from_eap(
        ingress_source: MacAddress,
        egress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_eap(
                ingress_source,
                egress_source,
                destination,
                version,
                eap,
            )?,
            limits,
        })
    }

    /// Reconstruct one transparent probe at the helper boundary
    ///
    /// # Errors
    /// Rejects malformed EAP, loops, unsupported versions, and encoding errors
    pub fn from_eap_transparent(
        ingress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_eap_transparent(
                ingress_source,
                destination,
                version,
                eap,
            )?,
            limits,
        })
    }

    /// Borrow the validated relay metadata and EAP message
    #[must_use]
    pub const fn relay(&self) -> &Dot1xRelayFrame {
        &self.relay
    }

    /// Return the Ethernet source used on egress
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.relay.egress_source()
    }

    /// Return the admitted operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact reconstructed frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.relay.frame()
    }

    /// Submit exactly one independently reconstructed EAP-only frame
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Submit exactly one frame under a shared absolute deadline
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        session::send_only_until(link, self.frame(), self.limits, cancelled, deadline)
    }
}

fn expectation_matches(expectation: RelayExpectation, relay: &Dot1xRelayFrame) -> bool {
    let source_matches = |expected: Option<MacAddress>| {
        expected.is_none_or(|source| source == relay.ingress_source())
    };
    match expectation {
        RelayExpectation::Any => true,
        RelayExpectation::Authenticator {
            source,
            terminal_identifier,
        } => {
            source_matches(source)
                && (relay.eap_code() == 1
                    || (matches!(relay.eap_code(), 3 | 4)
                        && terminal_identifier == Some(relay.identifier())))
        }
        RelayExpectation::Supplicant {
            source,
            request_identifier,
        } => {
            source_matches(source)
                && relay.eap_code() == 2
                && relay.identifier() == request_identifier
        }
    }
}
