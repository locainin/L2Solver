//! Peer-pinned EAPOL-Key monitoring, transmission, and finite relay state

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{ActiveLink, Limits, RunError, RunSummary, session, wire::PAE_GROUP};

use super::types::{
    EAPOL_KEY_MAX_RELAY_FRAMES, EapolKeyError, EapolKeyPosture, EapolKeyRelayDirection,
    EapolKeyRelayFrame, peers_for_direction,
};
use super::wire::{decode_borrowed, decode_eapol_key_bytes, encode_peer_frame};

/// One peer-pinned EAPOL-Key receive window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EapolKeyMonitor {
    authenticator: MacAddress,
    supplicant: MacAddress,
    direction: EapolKeyRelayDirection,
    limits: Limits,
}

impl EapolKeyMonitor {
    /// Prepare a receive window for exactly one expected relay direction
    ///
    /// # Errors
    /// Rejects an endpoint loop
    pub fn new(
        authenticator: MacAddress,
        supplicant: MacAddress,
        direction: EapolKeyRelayDirection,
        limits: Limits,
    ) -> Result<Self, EapolKeyError> {
        if authenticator == supplicant {
            return Err(EapolKeyError::Loop);
        }
        Ok(Self {
            authenticator,
            supplicant,
            direction,
            limits,
        })
    }

    /// Return the pinned authenticator identity
    #[must_use]
    pub const fn authenticator(&self) -> MacAddress {
        self.authenticator
    }

    /// Return the pinned supplicant identity
    #[must_use]
    pub const fn supplicant(&self) -> MacAddress {
        self.supplicant
    }

    /// Return the expected relay direction
    #[must_use]
    pub const fn direction(&self) -> EapolKeyRelayDirection {
        self.direction
    }

    /// Return the expected Ethernet source for this receive window
    #[must_use]
    pub const fn expected_source(&self) -> MacAddress {
        peers_for_direction(self.authenticator, self.supplicant, self.direction).0
    }

    /// Return the only unicast destination admitted in addition to the PAE group
    #[must_use]
    pub const fn expected_destination(&self) -> MacAddress {
        peers_for_direction(self.authenticator, self.supplicant, self.direction).1
    }

    /// Return the finite receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Strictly decode one candidate within this pinned peer and direction scope
    ///
    /// # Errors
    /// Rejects malformed EAPOL-Key data, a different source or destination, or a mismatched ACK
    pub fn inspect(&self, captured: &[u8]) -> Result<EapolKeyRelayFrame, EapolKeyError> {
        let parsed = decode_borrowed(captured)?;
        if parsed.source != self.expected_source() {
            return Err(EapolKeyError::WrongSource);
        }
        if parsed.direction != self.direction {
            return Err(EapolKeyError::DirectionFlags);
        }
        if parsed.destination != PAE_GROUP
            && parsed.destination != self.expected_destination().bytes()
        {
            return Err(EapolKeyError::WrongDestination);
        }
        Ok(EapolKeyRelayFrame {
            source: parsed.source,
            destination: parsed.destination,
            direction: parsed.direction,
            posture: parsed.posture,
            eapol: parsed.eapol.to_vec(),
            frame: captured.to_vec(),
        })
    }

    /// Collect the first strictly valid EAPOL-Key candidate
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<EapolKeyCapture, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Collect under a shared absolute deadline
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<EapolKeyCapture, RunError> {
        let mut frame = None;
        let mut rejected_frames = 0_u32;
        let summary =
            session::run_listen_until(link, self.limits, cancelled, deadline, |captured| {
                self.inspect(captured.bytes()).map_or_else(
                    |_| {
                        rejected_frames = rejected_frames.saturating_add(1);
                        false
                    },
                    |candidate| {
                        frame = Some(candidate);
                        true
                    },
                )
            })?;
        Ok(EapolKeyCapture {
            frame,
            rejected_frames,
            summary,
        })
    }
}

/// Result of one peer-pinned EAPOL-Key receive window
pub struct EapolKeyCapture {
    frame: Option<EapolKeyRelayFrame>,
    rejected_frames: u32,
    summary: RunSummary,
}

impl_redacted_debug!(EapolKeyCapture, |s| {
    "frame" => s.frame,
    "rejected_frames" => s.rejected_frames,
    "stop_reason" => s.summary.stop_reason(),
    "received_packets" => s.summary.received_packets(),
});

impl EapolKeyCapture {
    /// Borrow the first admitted key frame
    #[must_use]
    pub const fn frame(&self) -> Option<&EapolKeyRelayFrame> {
        self.frame.as_ref()
    }

    /// Consume the result and return its admitted frame
    #[must_use]
    pub fn into_frame(self) -> Option<EapolKeyRelayFrame> {
        self.frame
    }

    /// Return the number of structurally or directionally rejected candidates
    #[must_use]
    pub const fn rejected_frames(&self) -> u32 {
        self.rejected_frames
    }

    /// Borrow bounded execution and capture-quality accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

/// One independently reconstructed EAPOL-Key relay transmission
#[derive(Clone, Eq, PartialEq)]
pub struct EapolKeyRelayProbe {
    authenticator: MacAddress,
    supplicant: MacAddress,
    direction: EapolKeyRelayDirection,
    posture: EapolKeyPosture,
    eapol: Vec<u8>,
    frame: Vec<u8>,
    limits: Limits,
}

impl_redacted_debug!(EapolKeyRelayProbe, |s| {
    "authenticator" => s.authenticator,
    "supplicant" => s.supplicant,
    "direction" => s.direction,
    "posture" => s.posture,
    "eapol_len" => s.eapol.len(),
    "frame_len" => s.frame.len(),
    "limits" => s.limits,
});

impl EapolKeyRelayProbe {
    /// Reconstruct one exact peer-directed frame from typed peer roles and declared EAPOL bytes
    ///
    /// # Errors
    /// Rejects loops, malformed or padded EAPOL data, and ACK flags inconsistent with direction
    pub fn from_eapol(
        authenticator: MacAddress,
        supplicant: MacAddress,
        direction: EapolKeyRelayDirection,
        eapol: &[u8],
        limits: Limits,
    ) -> Result<Self, EapolKeyError> {
        if authenticator == supplicant {
            return Err(EapolKeyError::Loop);
        }
        // Validate the EAPOL-Key payload before Ethernet framing so truncated inputs report protocol errors
        let (posture, decoded_direction, parsed_eapol) = decode_eapol_key_bytes(eapol)?;
        if parsed_eapol.len() != eapol.len() {
            return Err(EapolKeyError::InvalidEapol);
        }
        if decoded_direction != direction {
            return Err(EapolKeyError::DirectionFlags);
        }
        let (source, destination) = peers_for_direction(authenticator, supplicant, direction);
        let frame = encode_peer_frame(source, destination, parsed_eapol)?;
        Ok(Self {
            authenticator,
            supplicant,
            direction,
            posture,
            eapol: parsed_eapol.to_vec(),
            frame,
            limits,
        })
    }

    /// Return the pinned authenticator identity
    #[must_use]
    pub const fn authenticator(&self) -> MacAddress {
        self.authenticator
    }

    /// Return the pinned supplicant identity
    #[must_use]
    pub const fn supplicant(&self) -> MacAddress {
        self.supplicant
    }

    /// Return this frame's relay direction
    #[must_use]
    pub const fn direction(&self) -> EapolKeyRelayDirection {
        self.direction
    }

    /// Return this frame's Ethernet source identity
    #[must_use]
    pub const fn source(&self) -> MacAddress {
        peers_for_direction(self.authenticator, self.supplicant, self.direction).0
    }

    /// Return this frame's Ethernet destination identity
    #[must_use]
    pub const fn destination(&self) -> MacAddress {
        peers_for_direction(self.authenticator, self.supplicant, self.direction).1
    }

    /// Return structurally decoded posture without claiming MIC verification
    #[must_use]
    pub const fn posture(&self) -> EapolKeyPosture {
        self.posture
    }

    /// Borrow the exact declared EAPOL bytes carried across the helper boundary
    #[must_use]
    pub fn eapol(&self) -> &[u8] {
        &self.eapol
    }

    /// Borrow the canonical peer-directed Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the admitted operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Submit exactly one independently reconstructed frame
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

/// Finite state for relaying EAPOL-Key frames between two pinned identities
#[derive(Clone, Eq, PartialEq)]
pub struct EapolKeyRelay {
    authenticator: MacAddress,
    supplicant: MacAddress,
    max_frames: u8,
    accepted_frames: u8,
    retransmissions: u8,
    last_direction: Option<EapolKeyRelayDirection>,
    last_replay: Option<u64>,
    last_eapol: Vec<u8>,
}

impl_redacted_debug!(EapolKeyRelay, |s| {
    "authenticator" => s.authenticator,
    "supplicant" => s.supplicant,
    "max_frames" => s.max_frames,
    "accepted_frames" => s.accepted_frames,
    "retransmissions" => s.retransmissions,
    "last_direction" => s.last_direction,
    "last_replay" => s.last_replay,
    "last_eapol_len" => s.last_eapol.len(),
});

impl EapolKeyRelay {
    /// Prepare a finite relay between exactly two distinct peer identities
    ///
    /// # Errors
    /// Rejects equal peers and budgets outside `1..=16`
    pub fn new(
        authenticator: MacAddress,
        supplicant: MacAddress,
        max_frames: u8,
    ) -> Result<Self, EapolKeyError> {
        if authenticator == supplicant {
            return Err(EapolKeyError::Loop);
        }
        if max_frames == 0 || max_frames > EAPOL_KEY_MAX_RELAY_FRAMES {
            return Err(EapolKeyError::InvalidFrameBudget);
        }
        Ok(Self {
            authenticator,
            supplicant,
            max_frames,
            accepted_frames: 0,
            retransmissions: 0,
            last_direction: None,
            last_replay: None,
            last_eapol: Vec::new(),
        })
    }

    /// Validate and reconstruct the next peer-pinned relay frame
    ///
    /// EAPOL bytes are preserved exactly. Only the Ethernet destination is
    /// replaced with the opposite pinned peer identity
    ///
    /// # Errors
    /// Rejects wrong sources/destinations, invalid descriptors, direction
    /// violations, replay regressions, inconsistent retransmissions, and
    /// frames beyond the configured ceiling
    pub fn accept(&mut self, captured: &[u8]) -> Result<EapolKeyRelayFrame, EapolKeyError> {
        if self.accepted_frames >= self.max_frames {
            return Err(EapolKeyError::FrameBudgetExhausted);
        }
        let parsed = decode_borrowed(captured)?;
        let (source, raw_destination, posture, eapol) = (
            parsed.source,
            parsed.destination,
            parsed.posture,
            parsed.eapol,
        );
        let (direction, destination) = if source == self.authenticator {
            if !posture.acknowledgement() {
                return Err(EapolKeyError::DirectionFlags);
            }
            (
                EapolKeyRelayDirection::AuthenticatorToSupplicant,
                self.supplicant,
            )
        } else if source == self.supplicant {
            if posture.acknowledgement() {
                return Err(EapolKeyError::DirectionFlags);
            }
            (
                EapolKeyRelayDirection::SupplicantToAuthenticator,
                self.authenticator,
            )
        } else {
            return Err(EapolKeyError::WrongSource);
        };
        if raw_destination != PAE_GROUP && raw_destination != destination.bytes() {
            return Err(EapolKeyError::WrongDestination);
        }
        let replay = posture.replay_counter();
        let mut is_retransmission = false;
        if let Some(previous) = self.last_replay {
            if replay < previous {
                return Err(EapolKeyError::ReplayRegression {
                    previous,
                    observed: replay,
                });
            }
            if self.last_direction == Some(direction) {
                if replay != previous || eapol != self.last_eapol.as_slice() {
                    return Err(EapolKeyError::DirectionSequence);
                }
                is_retransmission = true;
            } else if direction == EapolKeyRelayDirection::SupplicantToAuthenticator
                && replay != previous
            {
                return Err(EapolKeyError::DirectionSequence);
            }
        } else if direction != EapolKeyRelayDirection::AuthenticatorToSupplicant {
            return Err(EapolKeyError::DirectionSequence);
        }
        let frame = encode_peer_frame(source, destination, eapol)?;
        if is_retransmission {
            self.retransmissions = self.retransmissions.saturating_add(1);
        }
        self.accepted_frames = self.accepted_frames.saturating_add(1);
        self.last_direction = Some(direction);
        self.last_replay = Some(replay);
        self.last_eapol.clear();
        self.last_eapol.extend_from_slice(eapol);
        Ok(EapolKeyRelayFrame {
            source,
            destination: destination.bytes(),
            direction,
            posture,
            eapol: eapol.to_vec(),
            frame,
        })
    }

    /// Return the number of admitted frames
    #[must_use]
    pub const fn accepted_frames(&self) -> u8 {
        self.accepted_frames
    }

    /// Return the count of exact equal-counter retransmissions
    #[must_use]
    pub const fn retransmissions(&self) -> u8 {
        self.retransmissions
    }
}
