//! Prepare an authenticated canary Ethernet frame and matching receiver monitor

use std::fmt;

use l2_canary::{Canary, CanaryIdentity, ETHER_TYPE, SessionKey, WIRE_LEN};
use l2_core::MacAddress;
use l2_core::{TPID_8021Q, VlanTag};

use crate::Limits;

/// Ethernet broadcast MAC used for segment/VLAN broadcast-domain canary tests
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
/// Complete FCS-free untagged Ethernet frame size carrying one authenticated `l2-canary` payload
pub const CANARY_FRAME_LEN: usize = 14 + WIRE_LEN;

/// Ethernet encapsulation selected for one authenticated canary transmission
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanaryEncapsulation {
    /// Send the canary without an IEEE 802.1Q header
    Untagged,
    /// Send the canary with one customer VLAN tag
    SingleTagged {
        /// VLAN carried by the single IEEE 802.1Q header
        vlan: u16,
    },
    /// Send a classic outer-native and inner-target double-tag stack
    DoubleTagged {
        /// Outer VLAN expected to be treated as the ingress native VLAN
        outer_vlan: u16,
        /// Inner VLAN targeted after the outer tag is removed
        inner_vlan: u16,
    },
}

/// A canary transmission cannot be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum CanaryPlanError {
    /// Destination MAC must be broadcast or a valid unicast address
    InvalidDestination,
    /// Double-tag VLAN identifiers must be distinct values from 1 through 4094
    InvalidDoubleTag,
    /// A single-tag VLAN identifier must be a value from 1 through 4094
    InvalidSingleTag,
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
            Self::InvalidDoubleTag => output.write_str(
                "double-tag canary requires distinct outer and inner VLAN IDs from 1 through 4094",
            ),
            Self::InvalidSingleTag => {
                output.write_str("single-tag canary requires a VLAN ID from 1 through 4094")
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
            Self::InvalidDestination | Self::InvalidDoubleTag | Self::InvalidSingleTag => None,
        }
    }
}

/// One preauthorized, HMAC-authenticated Layer-2 canary frame ready to transmit
#[derive(Clone, Debug)]
pub struct CanaryTx {
    source_mac: MacAddress,
    destination: [u8; 6],
    payload: [u8; WIRE_LEN],
    encapsulation: CanaryEncapsulation,
    limits: Limits,
    frame: Vec<u8>,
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

    /// Sign and encode one authenticated double-tagged canary frame
    ///
    /// # Errors
    /// Rejects invalid destinations, invalid VLAN identifiers, key scope mismatches, or encoding
    /// failures
    pub fn new_double_tagged(
        source_mac: MacAddress,
        destination: [u8; 6],
        outer_vlan: u16,
        inner_vlan: u16,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        let payload = l2_canary::encode(canary, key).map_err(CanaryPlanError::Key)?;
        Self::from_double_tagged_payload(
            source_mac,
            destination,
            outer_vlan,
            inner_vlan,
            payload,
            limits,
        )
    }

    /// Sign and encode one authenticated single-tagged canary frame
    ///
    /// # Errors
    /// Rejects invalid destinations, reserved VLAN identifiers, key scope mismatches, or encoding
    /// failures
    pub fn new_single_tagged(
        source_mac: MacAddress,
        destination: [u8; 6],
        vlan: u16,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        let payload = l2_canary::encode(canary, key).map_err(CanaryPlanError::Key)?;
        Self::from_single_tagged_payload(source_mac, destination, vlan, payload, limits)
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
        Self::encode(
            source_mac,
            destination,
            payload,
            CanaryEncapsulation::Untagged,
            limits,
        )
    }

    /// Reconstruct one exact double-tagged frame from an authenticated payload
    ///
    /// # Errors
    /// Rejects invalid destinations, reserved or equal VLAN identifiers, or encoding failures
    pub fn from_double_tagged_payload(
        source_mac: MacAddress,
        destination: [u8; 6],
        outer_vlan: u16,
        inner_vlan: u16,
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if !valid_vlan(outer_vlan) || !valid_vlan(inner_vlan) || outer_vlan == inner_vlan {
            return Err(CanaryPlanError::InvalidDoubleTag);
        }
        Self::encode(
            source_mac,
            destination,
            payload,
            CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            },
            limits,
        )
    }

    /// Reconstruct one exact single-tagged frame from an authenticated payload
    ///
    /// # Errors
    /// Rejects invalid destinations, reserved VLAN identifiers, or encoding failures
    pub fn from_single_tagged_payload(
        source_mac: MacAddress,
        destination: [u8; 6],
        vlan: u16,
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if !valid_vlan(vlan) {
            return Err(CanaryPlanError::InvalidSingleTag);
        }
        Self::encode(
            source_mac,
            destination,
            payload,
            CanaryEncapsulation::SingleTagged { vlan },
            limits,
        )
    }

    fn encode(
        source_mac: MacAddress,
        destination: [u8; 6],
        payload: [u8; WIRE_LEN],
        encapsulation: CanaryEncapsulation,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if destination != BROADCAST_MAC && MacAddress::new(destination).is_err() {
            return Err(CanaryPlanError::InvalidDestination);
        }
        let single_tag;
        let double_tags;
        let tags: &[VlanTag] = match encapsulation {
            CanaryEncapsulation::Untagged => &[],
            CanaryEncapsulation::SingleTagged { vlan } => {
                single_tag = [VlanTag {
                    tpid: TPID_8021Q,
                    tci: vlan,
                }];
                &single_tag
            }
            CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            } => {
                double_tags = [
                    VlanTag {
                        tpid: TPID_8021Q,
                        tci: outer_vlan,
                    },
                    VlanTag {
                        tpid: TPID_8021Q,
                        tci: inner_vlan,
                    },
                ];
                &double_tags
            }
        };
        let frame = crate::wire::encode_ethernet_vec(
            destination,
            source_mac.bytes(),
            tags,
            ETHER_TYPE,
            &payload,
            0,
        )
        .ok_or(CanaryPlanError::Encode(
            l2_core::EncodeError::LengthOverflow,
        ))?;
        Ok(Self {
            source_mac,
            destination,
            payload,
            encapsulation,
            limits,
            frame,
        })
    }

    /// Return the complete FCS-free canary Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the exact Ethernet encapsulation admitted for transmission
    #[must_use]
    pub const fn encapsulation(&self) -> CanaryEncapsulation {
        self.encapsulation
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

const fn valid_vlan(vlan: u16) -> bool {
    vlan > 0 && vlan < 4095
}

/// Receive-side monitor verifying authenticated `l2-canary` frames on a target interface
#[derive(Debug)]
pub struct CanaryMonitor {
    receiver_mac: MacAddress,
    expected_identity: CanaryIdentity,
    expected_sequence: u64,
    expected_nonce: [u8; l2_canary::NONCE_LEN],
    encapsulation: CanaryEncapsulation,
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
            encapsulation: CanaryEncapsulation::Untagged,
            limits,
        }
    }

    /// Prepare a receiver for the possible egress forms of one double-tag canary
    ///
    /// # Errors
    /// Returns an error when the VLAN identifiers are reserved or identical
    pub const fn new_double_tagged(
        receiver_mac: MacAddress,
        canary: &Canary,
        outer_vlan: u16,
        inner_vlan: u16,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if !valid_vlan(outer_vlan) || !valid_vlan(inner_vlan) || outer_vlan == inner_vlan {
            return Err(CanaryPlanError::InvalidDoubleTag);
        }
        Ok(Self {
            receiver_mac,
            expected_identity: canary.identity(),
            expected_sequence: canary.sequence(),
            expected_nonce: canary.nonce(),
            encapsulation: CanaryEncapsulation::DoubleTagged {
                outer_vlan,
                inner_vlan,
            },
            limits,
        })
    }

    /// Prepare a receiver for the possible egress forms of one single-tag canary
    ///
    /// # Errors
    /// Returns an error when the VLAN identifier is reserved
    pub const fn new_single_tagged(
        receiver_mac: MacAddress,
        canary: &Canary,
        vlan: u16,
        limits: Limits,
    ) -> Result<Self, CanaryPlanError> {
        if !valid_vlan(vlan) {
            return Err(CanaryPlanError::InvalidSingleTag);
        }
        Ok(Self {
            receiver_mac,
            expected_identity: canary.identity(),
            expected_sequence: canary.sequence(),
            expected_nonce: canary.nonce(),
            encapsulation: CanaryEncapsulation::SingleTagged { vlan },
            limits,
        })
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

    /// Return the transmitted encapsulation whose egress forms are accepted
    #[must_use]
    pub const fn encapsulation(&self) -> CanaryEncapsulation {
        self.encapsulation
    }

    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
