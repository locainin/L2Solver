//! Strict EAPOL-Key posture decoding and finite peer-pinned relay planning

use std::{fmt, sync::atomic::AtomicBool, time::Instant};

use l2_codecs::dot1x::{EAPOL_ETHERTYPE, EAPOL_HEADER_LEN, EAPOL_PACKET_KEY, decode_eapol};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use crate::{ActiveLink, Limits, RunError, RunSummary, session};

const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x03];
const KEY_DESCRIPTOR_FIXED_LEN: usize = 95;
const NONCE_LEN: usize = 32;
const MIC_OFFSET: usize = 77;
const MIC_LEN: usize = 16;
/// Hard ceiling for one EAPOL-Key relay transaction
pub const EAPOL_KEY_MAX_RELAY_FRAMES: u8 = 16;

/// Direction inferred from pinned endpoint identity and the Key ACK flag
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EapolKeyRelayDirection {
    /// An authenticator-originated Key frame sent toward the supplicant
    AuthenticatorToSupplicant,
    /// A supplicant-originated Key frame sent toward the authenticator
    SupplicantToAuthenticator,
}

/// Structurally decoded EAPOL-Key posture without cryptographic verification
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EapolKeyPosture {
    descriptor_type: u8,
    descriptor_version: u8,
    key_length: u16,
    replay_counter: u64,
    nonce: [u8; NONCE_LEN],
    key_data_length: u16,
    key_info: u16,
    mic_field_nonzero: bool,
}

impl EapolKeyPosture {
    /// Return the EAPOL-Key descriptor type
    #[must_use]
    pub const fn descriptor_type(self) -> u8 {
        self.descriptor_type
    }

    /// Return the three-bit descriptor version from Key Information
    #[must_use]
    pub const fn descriptor_version(self) -> u8 {
        self.descriptor_version
    }

    /// Return the advertised temporal-key length
    #[must_use]
    pub const fn key_length(self) -> u16 {
        self.key_length
    }

    /// Return the observed replay counter
    #[must_use]
    pub const fn replay_counter(self) -> u64 {
        self.replay_counter
    }

    /// Return the fixed-width key nonce
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Return the declared variable key-data length
    #[must_use]
    pub const fn key_data_length(self) -> u16 {
        self.key_data_length
    }

    /// Return whether the descriptor claims pairwise key material
    #[must_use]
    pub const fn pairwise(self) -> bool {
        self.key_info & (1 << 3) != 0
    }

    /// Return the Install flag claim
    #[must_use]
    pub const fn install(self) -> bool {
        self.key_info & (1 << 6) != 0
    }

    /// Return the Key ACK flag claim
    #[must_use]
    pub const fn acknowledgement(self) -> bool {
        self.key_info & (1 << 7) != 0
    }

    /// Return the Key MIC flag claim
    #[must_use]
    pub const fn mic_present(self) -> bool {
        self.key_info & (1 << 8) != 0
    }

    /// Return whether the fixed MIC field contains any nonzero byte
    #[must_use]
    pub const fn mic_field_nonzero(self) -> bool {
        self.mic_field_nonzero
    }

    /// Return the Secure flag claim
    #[must_use]
    pub const fn secure(self) -> bool {
        self.key_info & (1 << 9) != 0
    }

    /// Return the Error flag claim
    #[must_use]
    pub const fn error(self) -> bool {
        self.key_info & (1 << 10) != 0
    }

    /// Return the Request flag claim
    #[must_use]
    pub const fn request(self) -> bool {
        self.key_info & (1 << 11) != 0
    }

    /// Return the Encrypted Key Data flag claim
    #[must_use]
    pub const fn encrypted_key_data(self) -> bool {
        self.key_info & (1 << 12) != 0
    }

    /// EAPOL-Key structure alone cannot establish MIC authenticity
    #[must_use]
    pub const fn cryptographically_verified(self) -> bool {
        false
    }
}

/// A Key frame could not be decoded or admitted to the finite relay plan
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EapolKeyError {
    /// Input was not one untagged EAPOL Ethernet frame
    InvalidEthernet,
    /// EAPOL version, envelope, or declared length was invalid
    InvalidEapol,
    /// The EAPOL packet type was not EAPOL-Key
    UnsupportedPacketType(u8),
    /// The fixed key descriptor was incomplete
    TruncatedDescriptor { available: usize },
    /// Descriptor type or descriptor version was unsupported
    UnsupportedDescriptor { descriptor_type: u8, version: u8 },
    /// Key Data Length disagreed with the exact EAPOL body
    KeyDataLengthMismatch { declared: usize, available: usize },
    /// Captured source was neither pinned endpoint
    WrongSource,
    /// Captured destination was outside the pinned peer/PAE scope
    WrongDestination,
    /// Key ACK direction did not match the pinned endpoint role
    DirectionFlags,
    /// Direction order or equal-counter retransmission content was inconsistent
    DirectionSequence,
    /// Replay counter moved backwards
    ReplayRegression { previous: u64, observed: u64 },
    /// Authenticator and supplicant identities were equal
    Loop,
    /// Configured relay frame budget was zero or above the fixed ceiling
    InvalidFrameBudget,
    /// The admitted frame budget has been consumed
    FrameBudgetExhausted,
    /// Canonical Ethernet reconstruction failed
    Encode,
}

impl fmt::Display for EapolKeyError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEthernet => output.write_str("input is not untagged Ethernet EAPOL"),
            Self::InvalidEapol => output.write_str("input has an invalid EAPOL envelope"),
            Self::UnsupportedPacketType(kind) => {
                write!(output, "EAPOL packet type {kind} is not EAPOL-Key")
            }
            Self::TruncatedDescriptor { available } => write!(
                output,
                "EAPOL-Key descriptor has {available} of {KEY_DESCRIPTOR_FIXED_LEN} fixed bytes"
            ),
            Self::UnsupportedDescriptor {
                descriptor_type,
                version,
            } => write!(
                output,
                "unsupported EAPOL-Key descriptor type {descriptor_type} version {version}"
            ),
            Self::KeyDataLengthMismatch {
                declared,
                available,
            } => write!(
                output,
                "EAPOL-Key declares {declared} key-data bytes but contains {available}"
            ),
            Self::WrongSource => output.write_str("EAPOL-Key source is not a pinned peer"),
            Self::WrongDestination => {
                output.write_str("EAPOL-Key destination is outside the pinned peer scope")
            }
            Self::DirectionFlags => {
                output.write_str("EAPOL-Key ACK flag disagrees with the pinned peer role")
            }
            Self::DirectionSequence => {
                output.write_str("EAPOL-Key direction sequence is inconsistent")
            }
            Self::ReplayRegression { previous, observed } => write!(
                output,
                "EAPOL-Key replay counter regressed from {previous} to {observed}"
            ),
            Self::Loop => output.write_str("EAPOL-Key relay peers must be distinct"),
            Self::InvalidFrameBudget => output.write_str("invalid EAPOL-Key relay frame budget"),
            Self::FrameBudgetExhausted => output.write_str("EAPOL-Key relay budget exhausted"),
            Self::Encode => output.write_str("cannot reconstruct EAPOL-Key Ethernet frame"),
        }
    }
}

impl std::error::Error for EapolKeyError {}

/// One strictly decoded EAPOL-Key frame and its canonical peer-directed form
#[derive(Clone, Eq, PartialEq)]
pub struct EapolKeyRelayFrame {
    source: MacAddress,
    destination: [u8; 6],
    direction: EapolKeyRelayDirection,
    posture: EapolKeyPosture,
    eapol: Vec<u8>,
    frame: Vec<u8>,
}

impl fmt::Debug for EapolKeyRelayFrame {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Omit raw EAPOL and Ethernet frame bytes so nonces, MICs, and key data stay out of logs
        output
            .debug_struct("EapolKeyRelayFrame")
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("direction", &self.direction)
            .field("posture", &self.posture)
            .field("eapol_len", &self.eapol.len())
            .field("frame_len", &self.frame.len())
            .finish_non_exhaustive()
    }
}

impl EapolKeyRelayFrame {
    /// Decode one structurally complete untagged EAPOL-Key frame
    ///
    /// # Errors
    /// Rejects invalid Ethernet/EAPOL envelopes, unsupported descriptors,
    /// truncation, and inconsistent key-data lengths
    pub fn decode(captured: &[u8]) -> Result<Self, EapolKeyError> {
        let parsed = decode_borrowed(captured)?;
        Ok(Self {
            source: parsed.source,
            destination: parsed.destination,
            direction: parsed.direction,
            posture: parsed.posture,
            eapol: parsed.eapol.to_vec(),
            frame: captured.to_vec(),
        })
    }

    /// Return the endpoint identity that originated the frame
    #[must_use]
    pub const fn source(&self) -> MacAddress {
        self.source
    }

    /// Return the Ethernet destination observed or selected for this frame
    #[must_use]
    pub const fn destination(&self) -> [u8; 6] {
        self.destination
    }

    /// Return the pinned relay direction
    #[must_use]
    pub const fn direction(&self) -> EapolKeyRelayDirection {
        self.direction
    }

    /// Return the structurally decoded, unverified posture
    #[must_use]
    pub const fn posture(&self) -> EapolKeyPosture {
        self.posture
    }

    /// Borrow the exact declared EAPOL bytes, excluding Ethernet padding
    #[must_use]
    pub fn eapol(&self) -> &[u8] {
        &self.eapol
    }

    /// Borrow the canonical FCS-free relay frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }
}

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

impl fmt::Debug for EapolKeyCapture {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("EapolKeyCapture")
            .field("frame", &self.frame)
            .field("rejected_frames", &self.rejected_frames)
            .field("stop_reason", &self.summary.stop_reason())
            .field("received_packets", &self.summary.received_packets())
            .finish_non_exhaustive()
    }
}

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

impl fmt::Debug for EapolKeyRelayProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("EapolKeyRelayProbe")
            .field("authenticator", &self.authenticator)
            .field("supplicant", &self.supplicant)
            .field("direction", &self.direction)
            .field("posture", &self.posture)
            .field("eapol_len", &self.eapol.len())
            .field("frame_len", &self.frame.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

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

impl fmt::Debug for EapolKeyRelay {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("EapolKeyRelay")
            .field("authenticator", &self.authenticator)
            .field("supplicant", &self.supplicant)
            .field("max_frames", &self.max_frames)
            .field("accepted_frames", &self.accepted_frames)
            .field("retransmissions", &self.retransmissions)
            .field("last_direction", &self.last_direction)
            .field("last_replay", &self.last_replay)
            .field("last_eapol_len", &self.last_eapol.len())
            .finish_non_exhaustive()
    }
}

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
                self.retransmissions = self.retransmissions.saturating_add(1);
            } else if direction == EapolKeyRelayDirection::SupplicantToAuthenticator
                && replay != previous
            {
                return Err(EapolKeyError::DirectionSequence);
            }
        } else if direction != EapolKeyRelayDirection::AuthenticatorToSupplicant {
            return Err(EapolKeyError::DirectionSequence);
        }
        let frame = encode_peer_frame(source, destination, eapol)?;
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

const fn peers_for_direction(
    authenticator: MacAddress,
    supplicant: MacAddress,
    direction: EapolKeyRelayDirection,
) -> (MacAddress, MacAddress) {
    match direction {
        EapolKeyRelayDirection::AuthenticatorToSupplicant => (authenticator, supplicant),
        EapolKeyRelayDirection::SupplicantToAuthenticator => (supplicant, authenticator),
    }
}

fn decode_posture(body: &[u8]) -> Result<EapolKeyPosture, EapolKeyError> {
    let fixed = body
        .get(..KEY_DESCRIPTOR_FIXED_LEN)
        .ok_or(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        })?;
    let [
        descriptor_type,
        info_high,
        info_low,
        length_high,
        length_low,
        rest @ ..,
    ] = fixed
    else {
        return Err(EapolKeyError::TruncatedDescriptor {
            available: fixed.len(),
        });
    };
    let descriptor_type = *descriptor_type;
    let key_info = u16::from_be_bytes([*info_high, *info_low]);
    let descriptor_version =
        u8::try_from(key_info & 0x0007).map_err(|_| EapolKeyError::UnsupportedDescriptor {
            descriptor_type,
            version: 0,
        })?;
    if !matches!(descriptor_type, 1 | 2 | 254) || !(1..=3).contains(&descriptor_version) {
        return Err(EapolKeyError::UnsupportedDescriptor {
            descriptor_type,
            version: descriptor_version,
        });
    }
    let key_length = u16::from_be_bytes([*length_high, *length_low]);
    let replay_counter = u64::from_be_bytes(*rest.first_chunk::<8>().ok_or(
        EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        },
    )?);
    let nonce = rest
        .get(8..40)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        })?;
    let &[data_high, data_low] = rest.get(88..90).ok_or(EapolKeyError::TruncatedDescriptor {
        available: body.len(),
    })?
    else {
        return Err(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        });
    };
    let key_data_length = u16::from_be_bytes([data_high, data_low]);
    let available = body.len() - KEY_DESCRIPTOR_FIXED_LEN;
    if usize::from(key_data_length) != available {
        return Err(EapolKeyError::KeyDataLengthMismatch {
            declared: usize::from(key_data_length),
            available,
        });
    }
    Ok(EapolKeyPosture {
        descriptor_type,
        descriptor_version,
        key_length,
        replay_counter,
        nonce,
        key_data_length,
        key_info,
        mic_field_nonzero: rest
            .get(MIC_OFFSET - 5..MIC_OFFSET - 5 + MIC_LEN)
            .unwrap_or_default()
            .iter()
            .any(|byte| *byte != 0),
    })
}

struct BorrowedKeyFrame<'a> {
    source: MacAddress,
    destination: [u8; 6],
    direction: EapolKeyRelayDirection,
    posture: EapolKeyPosture,
    eapol: &'a [u8],
}

fn decode_eapol_key_bytes(
    payload: &[u8],
) -> Result<(EapolKeyPosture, EapolKeyRelayDirection, &[u8]), EapolKeyError> {
    let packet = decode_eapol(payload).map_err(|_| EapolKeyError::InvalidEapol)?;
    if packet.header.packet_type != EAPOL_PACKET_KEY {
        return Err(EapolKeyError::UnsupportedPacketType(
            packet.header.packet_type,
        ));
    }
    let posture = decode_posture(packet.body)?;
    let eapol_len = EAPOL_HEADER_LEN + packet.body.len();
    let eapol = payload
        .get(..eapol_len)
        .ok_or(EapolKeyError::InvalidEapol)?;
    let direction = if posture.acknowledgement() {
        EapolKeyRelayDirection::AuthenticatorToSupplicant
    } else {
        EapolKeyRelayDirection::SupplicantToAuthenticator
    };
    Ok((posture, direction, eapol))
}

fn decode_borrowed(captured: &[u8]) -> Result<BorrowedKeyFrame<'_>, EapolKeyError> {
    let ethernet = l2_core::decode(captured).map_err(|_| EapolKeyError::InvalidEthernet)?;
    if ethernet.field != FrameField::EtherType(EAPOL_ETHERTYPE) || !ethernet.vlan_tags.is_empty() {
        return Err(EapolKeyError::InvalidEthernet);
    }
    let source = MacAddress::new(ethernet.source).map_err(|_| EapolKeyError::InvalidEthernet)?;
    let (posture, direction, eapol) = decode_eapol_key_bytes(ethernet.payload)?;
    Ok(BorrowedKeyFrame {
        source,
        destination: ethernet.destination,
        direction,
        posture,
        eapol,
    })
}

fn encode_peer_frame(
    source: MacAddress,
    destination: MacAddress,
    eapol: &[u8],
) -> Result<Vec<u8>, EapolKeyError> {
    let ethernet = EthernetFrame {
        destination: destination.bytes(),
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(EAPOL_ETHERTYPE),
        payload: eapol,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet).map_err(|_| EapolKeyError::Encode)?];
    l2_core::encode(&ethernet, &mut frame).map_err(|_| EapolKeyError::Encode)?;
    Ok(frame)
}
