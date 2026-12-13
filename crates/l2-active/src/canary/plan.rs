//! Prepare an authenticated canary Ethernet frame and matching receiver monitor

use std::fmt;

use l2_canary::{Canary, CanaryIdentity, ETHER_TYPE, SessionKey, WIRE_LEN};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use crate::Limits;

/// Ethernet broadcast MAC used for segment/VLAN broadcast-domain canary tests
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
/// Complete FCS-free Ethernet frame size carrying one authenticated `l2-canary` payload
pub const CANARY_FRAME_LEN: usize = 14 + WIRE_LEN;

/// A canary transmission cannot be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum CanaryPlanError {
    /// Destination MAC must be broadcast or a valid unicast address
    InvalidDestination,
    /// Signing the canary payload failed against the session key scope
    Key(l2_canary::KeyError),
    /// The shared Ethernet encoder rejected the canary frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for CanaryPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestination => {
                output.write_str("canary destination must be broadcast or a valid unicast MAC")
            }
            Self::Key(error) => write!(output, "cannot authenticate canary payload: {error}"),
            Self::Encode(error) => write!(output, "cannot encode canary frame: {error}"),
        }
    }
}

impl std::error::Error for CanaryPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidDestination => None,
        }
    }
}

/// One preauthorized, HMAC-authenticated Layer-2 canary frame ready to transmit
#[derive(Clone, Debug)]
pub struct CanaryTx {
    source_mac: MacAddress,
    destination: [u8; 6],
    payload: [u8; WIRE_LEN],
    limits: Limits,
    frame: [u8; CANARY_FRAME_LEN],
}

impl CanaryTx {
    /// Sign `canary` with `key` and encode the complete Ethernet frame
    ///
    /// # Errors
    /// Rejects invalid destinations, key scope mismatches, or frame encoding errors
    pub fn new(
        source_mac: MacAddress,
        destination: [u8; 6],
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        let payload = l2_canary::encode(canary, key).map_err(CanaryPlanError::Key)?;
        Self::from_payload(source_mac, destination, payload, limits)
    }

    /// Reconstruct the exact Ethernet frame from an already-authenticated payload
    ///
    /// # Errors
    /// Rejects invalid destinations or frame encoding errors
    pub fn from_payload(
        source_mac: MacAddress,
        destination: [u8; 6],
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if destination != BROADCAST_MAC && MacAddress::new(destination).is_err() {
            return Err(CanaryPlanError::InvalidDestination);
        }
        let ethernet = EthernetFrame {
            destination,
            source: source_mac.bytes(),
            vlan_tags: Vec::new(),
            field: FrameField::EtherType(ETHER_TYPE),
            payload: &payload,
            padding: &[],
        };
        let mut frame = [0_u8; CANARY_FRAME_LEN];
        l2_core::encode(&ethernet, &mut frame).map_err(CanaryPlanError::Encode)?;
        Ok(Self {
            source_mac,
            destination,
            payload,
            limits,
            frame,
        })
    }

    /// Return the complete FCS-free canary Ethernet frame
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the selected source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the destination MAC bytes (broadcast or unicast)
    #[must_use]
    pub const fn destination(&self) -> [u8; 6] {
        self.destination
    }

    /// Return the authenticated `l2-canary` wire payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; WIRE_LEN] {
        &self.payload
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}

/// Receive-side monitor verifying authenticated `l2-canary` frames on a target interface
#[derive(Debug)]
pub struct CanaryMonitor {
    receiver_mac: MacAddress,
    expected_identity: CanaryIdentity,
    expected_sequence: u64,
    expected_nonce: [u8; l2_canary::NONCE_LEN],
    limits: Limits,
}

impl CanaryMonitor {
    /// Prepare a bounded receiver monitor for one expected canary transmission
    #[must_use]
    pub const fn new(receiver_mac: MacAddress, canary: &Canary, limits: Limits) -> Self {
        Self {
            receiver_mac,
            expected_identity: canary.identity(),
            expected_sequence: canary.sequence(),
            expected_nonce: canary.nonce(),
            limits,
        }
    }

    /// Return the receiving interface MAC address
    #[must_use]
    pub const fn receiver_mac(&self) -> MacAddress {
        self.receiver_mac
    }

    /// Return the expected directional canary identity
    #[must_use]
    pub const fn expected_identity(&self) -> CanaryIdentity {
        self.expected_identity
    }

    /// Return the expected sequence number
    #[must_use]
    pub const fn expected_sequence(&self) -> u64 {
        self.expected_sequence
    }

    /// Return the expected nonce
    #[must_use]
    pub const fn expected_nonce(&self) -> [u8; l2_canary::NONCE_LEN] {
        self.expected_nonce
    }

    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
