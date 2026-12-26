//! EAPOL-Key posture fields, relay direction, errors, and decoded frames

use std::fmt;

use l2_core::MacAddress;

use super::wire::decode_borrowed;

pub(super) const KEY_DESCRIPTOR_FIXED_LEN: usize = 95;
pub(super) const NONCE_LEN: usize = 32;
pub(super) const MIC_OFFSET: usize = 77;
pub(super) const MIC_LEN: usize = 16;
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
    pub(super) descriptor_type: u8,
    pub(super) descriptor_version: u8,
    pub(super) key_length: u16,
    pub(super) replay_counter: u64,
    pub(super) nonce: [u8; NONCE_LEN],
    pub(super) key_data_length: u16,
    pub(super) key_info: u16,
    pub(super) mic_field_nonzero: bool,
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
    pub(super) source: MacAddress,
    pub(super) destination: [u8; 6],
    pub(super) direction: EapolKeyRelayDirection,
    pub(super) posture: EapolKeyPosture,
    pub(super) eapol: Vec<u8>,
    pub(super) frame: Vec<u8>,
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

pub(super) const fn peers_for_direction(
    authenticator: MacAddress,
    supplicant: MacAddress,
    direction: EapolKeyRelayDirection,
) -> (MacAddress, MacAddress) {
    match direction {
        EapolKeyRelayDirection::AuthenticatorToSupplicant => (authenticator, supplicant),
        EapolKeyRelayDirection::SupplicantToAuthenticator => (supplicant, authenticator),
    }
}
