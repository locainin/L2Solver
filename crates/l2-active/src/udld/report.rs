//! Decoded RFC 5171 UDLD types, peer claims, and assessment reports

use std::{
    fmt,
    num::{NonZeroU8, NonZeroU32},
};

use l2_capture::CapturedFrame;
use l2_onpath::MacAddress;

use crate::RunSummary;

use super::{UdldError, wire};

/// UDLD message opcode admitted by the active assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UdldOpcode {
    /// Periodic identity advertisement
    Probe = 1,
    /// Identity advertisement responding to a learned neighbor
    Echo = 2,
}

impl UdldOpcode {
    pub(super) const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Probe),
            2 => Some(Self::Echo),
            _ => None,
        }
    }
}

/// The two RFC 5171 UDLD flags
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdldFlags(pub(super) u8);

impl UdldFlags {
    /// Construct the recommended-timeout and resynchronization flags
    #[must_use]
    pub const fn new(recommended_timeout: bool, resynchronize: bool) -> Self {
        Self((recommended_timeout as u8) | ((resynchronize as u8) << 1))
    }

    /// Return the complete defined flag bitmap
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// One bounded UDLD device and physical-port identity pair
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdldIdentity {
    pub(super) device: Vec<u8>,
    pub(super) port: Vec<u8>,
}

impl UdldIdentity {
    /// Construct one RFC 5171 identity pair
    ///
    /// # Errors
    /// Rejects empty, oversized, or non-printable identifiers
    pub fn new(device: &[u8], port: &[u8]) -> Result<Self, UdldError> {
        if !wire::valid_text(device) || !wire::valid_text(port) {
            return Err(UdldError::InvalidIdentity);
        }
        Ok(Self {
            device: device.to_vec(),
            port: port.to_vec(),
        })
    }

    /// Borrow the device identifier
    #[must_use]
    pub fn device(&self) -> &[u8] {
        &self.device
    }

    /// Borrow the physical-port identifier
    #[must_use]
    pub fn port(&self) -> &[u8] {
        &self.port
    }
}

/// One strict, checksummed UDLD peer claim
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdldClaim {
    pub(super) source: MacAddress,
    pub(super) opcode: UdldOpcode,
    pub(super) flags: UdldFlags,
    pub(super) identity: UdldIdentity,
    pub(super) echo_identity: Option<UdldIdentity>,
    pub(super) message_interval: NonZeroU8,
    pub(super) timeout_interval: Option<NonZeroU8>,
    pub(super) device_name: Vec<u8>,
    pub(super) sequence: Option<NonZeroU32>,
}

impl UdldClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source
    }
    /// Return the claimed message class
    #[must_use]
    pub const fn opcode(&self) -> UdldOpcode {
        self.opcode
    }
    /// Return the two defined flag bits
    #[must_use]
    pub const fn flags(&self) -> UdldFlags {
        self.flags
    }
    /// Borrow the peer's own device and port identity
    #[must_use]
    pub const fn identity(&self) -> &UdldIdentity {
        &self.identity
    }
    /// Borrow the optional single echoed neighbor identity
    #[must_use]
    pub const fn echo_identity(&self) -> Option<&UdldIdentity> {
        self.echo_identity.as_ref()
    }
    /// Return the advertised message interval
    #[must_use]
    pub const fn message_interval(&self) -> NonZeroU8 {
        self.message_interval
    }
    /// Return the optional detection timeout
    #[must_use]
    pub const fn timeout_interval(&self) -> Option<NonZeroU8> {
        self.timeout_interval
    }
    /// Borrow the printable device name
    #[must_use]
    pub fn device_name(&self) -> &[u8] {
        &self.device_name
    }
    /// Return the optional nonzero sequence number
    #[must_use]
    pub const fn sequence(&self) -> Option<NonZeroU32> {
        self.sequence
    }
}

/// One captured peer-correlated UDLD claim
pub struct UdldObservation {
    pub(super) frame: CapturedFrame,
    pub(super) claim: UdldClaim,
}

impl fmt::Debug for UdldObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("UdldObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl UdldObservation {
    /// Borrow the decoded peer claim
    #[must_use]
    pub const fn claim(&self) -> &UdldClaim {
        &self.claim
    }
    /// Borrow the original captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded UDLD assessment result
#[derive(Debug)]
pub struct UdldReport {
    pub(super) observations: Vec<UdldObservation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl UdldReport {
    /// Borrow peer claims that echoed the exact assessed local identity
    #[must_use]
    pub fn observations(&self) -> &[UdldObservation] {
        &self.observations
    }
    /// Return candidates that failed strict parsing or exact echo correlation
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }
    /// Borrow bounded transport and receive accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
