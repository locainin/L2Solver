//! Structurally checked MKA posture observations and report types

use std::fmt;

use l2_capture::CapturedFrame;
use l2_onpath::MacAddress;

use crate::RunSummary;

/// `MACsec` capability claimed in an MKA Basic Parameter Set
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MkaMacsecCapability {
    /// Sender claims no `MACsec` capability
    NotImplemented,
    /// Sender claims integrity-only capability
    Integrity,
    /// Sender claims integrity and confidentiality with no offset
    Confidentiality,
    /// Sender claims integrity and confidentiality with offsets 0, 30, and 50
    ConfidentialityWithOffsets,
}

/// Structurally checked MKA posture; the ICV has not been cryptographically verified
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MkaPosture {
    pub(super) version: u8,
    pub(super) key_server_priority: u8,
    pub(super) basic_flags: u8,
    pub(super) capability: MkaMacsecCapability,
    pub(super) sci: [u8; 8],
    pub(super) parameter_flags: u8,
    pub(super) cipher_suite: Option<[u8; 8]>,
}

impl MkaPosture {
    /// Return the MKA version claim
    #[must_use]
    pub const fn version(self) -> u8 {
        self.version
    }

    /// Return the advertised key-server election priority
    #[must_use]
    pub const fn key_server_priority(self) -> u8 {
        self.key_server_priority
    }

    /// Return whether this participant claims key-server role
    #[must_use]
    pub const fn key_server(self) -> bool {
        self.basic_flags & 0x80 != 0
    }

    /// Return whether this participant requests `MACsec` protection
    #[must_use]
    pub const fn macsec_desired(self) -> bool {
        self.basic_flags & 0x40 != 0
    }

    /// Return the claimed `MACsec` capability
    #[must_use]
    pub const fn capability(self) -> MkaMacsecCapability {
        self.capability
    }

    /// Return the eight-byte Secure Channel Identifier
    #[must_use]
    pub const fn sci(self) -> [u8; 8] {
        self.sci
    }

    /// Return whether a SAK-use parameter set was structurally present
    #[must_use]
    pub const fn key_use_present(self) -> bool {
        self.parameter_flags & 1 != 0
    }

    /// Return whether a distributed-SAK parameter set was structurally present
    #[must_use]
    pub const fn distributed_sak_present(self) -> bool {
        self.parameter_flags & 2 != 0
    }

    /// Return a recognized explicitly advertised cipher suite, when present
    #[must_use]
    pub const fn cipher_suite(self) -> Option<[u8; 8]> {
        self.cipher_suite
    }

    /// Return whether the packet ended in a 16-byte integrity field
    #[must_use]
    pub const fn icv_present(self) -> bool {
        true
    }

    /// MKA claims are never authenticated without a configured CAK/ICK
    #[must_use]
    pub const fn cryptographically_verified(self) -> bool {
        false
    }
}

/// One retained MKA posture claim
pub struct MkaObservation {
    pub(super) frame: CapturedFrame,
    pub(super) source: MacAddress,
    pub(super) posture: MkaPosture,
}

impl fmt::Debug for MkaObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("MkaObservation")
            .field("source", &self.source)
            .field("posture", &self.posture)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl MkaObservation {
    /// Return the unauthenticated Ethernet source claim
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source
    }

    /// Return the structurally checked, cryptographically unverified posture
    #[must_use]
    pub const fn posture(&self) -> MkaPosture {
        self.posture
    }

    /// Borrow the captured frame, including unverified MKA values
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Result of one EAPOL-Start-triggered MKA posture window
#[derive(Debug)]
pub struct MkaReport {
    pub(super) observations: Vec<MkaObservation>,
    pub(super) malformed_candidates: u32,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl MkaReport {
    /// Borrow retained MKA claims
    #[must_use]
    pub fn observations(&self) -> &[MkaObservation] {
        &self.observations
    }

    /// Return recognizable MKA candidates that failed structural checks
    #[must_use]
    pub const fn malformed_candidates(&self) -> u32 {
        self.malformed_candidates
    }

    /// Return traffic outside the MKA profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow bounded transport accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
