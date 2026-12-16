//! Bounded `MACsec` Key Agreement posture observation without key or ICV forgery

use std::{fmt, sync::atomic::AtomicBool, time::Instant};

use l2_capture::CapturedFrame;
use l2_codecs::dot1x::{EAPOL_ETHERTYPE, EAPOL_PACKET_MKA, decode_eapol};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    dot1x::Dot1xProbe,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until, deadline_for},
};

const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x03];
const BASIC_PARAMETER_LEN: usize = 32;
const DEFAULT_ICV_LEN: usize = 16;
const MAX_PARAMETER_SETS: usize = 64;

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
    version: u8,
    key_server_priority: u8,
    basic_flags: u8,
    capability: MkaMacsecCapability,
    sci: [u8; 8],
    parameter_flags: u8,
    cipher_suite: Option<[u8; 8]>,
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
    frame: CapturedFrame,
    source: MacAddress,
    posture: MkaPosture,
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
    observations: Vec<MkaObservation>,
    malformed_candidates: u32,
    unmatched_packets: u32,
    summary: RunSummary,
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

/// One canonical EAPOL-Start followed by strict passive MKA posture collection
#[derive(Clone, Debug)]
pub struct MkaPostureProbe {
    start: Dot1xProbe,
}

impl MkaPostureProbe {
    /// Construct the assessment from the already-supported canonical EAPOL-Start primitive
    ///
    /// # Errors
    /// Returns an encoder error if the canonical Start frame cannot be built
    pub fn new(source: MacAddress, limits: Limits) -> Result<Self, l2_core::EncodeError> {
        Ok(Self {
            start: Dot1xProbe::new(source, limits)?,
        })
    }

    /// Return the selected interface identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.start.source_mac()
    }
    /// Return admitted collection limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.start.limits()
    }
    /// Borrow the canonical EAPOL-Start frame
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        self.start.frame()
    }

    /// Send one canonical Start and collect MKA posture claims
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MkaReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits())?)
    }

    /// Run under a shared deadline that cannot extend the admitted timeout
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MkaReport, RunError> {
        let mut malformed_candidates = 0_u32;
        let collected = collect_single_until(
            link,
            self.frame(),
            self.limits(),
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| match decode_frame(frame.bytes(), self.source_mac()) {
                MkaClassification::Posture(source, posture) => {
                    CollectAction::Retain(MkaObservation {
                        frame,
                        source,
                        posture,
                    })
                }
                MkaClassification::Malformed => {
                    malformed_candidates = malformed_candidates.saturating_add(1);
                    CollectAction::Ignore
                }
                MkaClassification::Unrelated => CollectAction::Unmatched,
            },
        )?;
        Ok(MkaReport {
            observations: collected.observations,
            malformed_candidates,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

enum MkaClassification {
    Posture(MacAddress, MkaPosture),
    Malformed,
    Unrelated,
}

fn decode_frame(bytes: &[u8], local: MacAddress) -> MkaClassification {
    let Ok(ethernet) = l2_core::decode(bytes) else {
        return MkaClassification::Unrelated;
    };
    if ethernet.field != FrameField::EtherType(EAPOL_ETHERTYPE)
        || !ethernet.vlan_tags.is_empty()
        || (ethernet.destination != PAE_GROUP && ethernet.destination != local.bytes())
        || ethernet.source == local.bytes()
    {
        return MkaClassification::Unrelated;
    }
    let Ok(source) = MacAddress::new(ethernet.source) else {
        return MkaClassification::Malformed;
    };
    let Ok(eapol) = decode_eapol(ethernet.payload) else {
        return MkaClassification::Malformed;
    };
    if eapol.header.packet_type != EAPOL_PACKET_MKA {
        return MkaClassification::Unrelated;
    }
    parse_posture(eapol.body).map_or(MkaClassification::Malformed, |posture| {
        MkaClassification::Posture(source, posture)
    })
}

fn parse_posture(body: &[u8]) -> Option<MkaPosture> {
    if body.len() < BASIC_PARAMETER_LEN + DEFAULT_ICV_LEN || !body.len().is_multiple_of(4) {
        return None;
    }
    let version = *body.first()?;
    if !(1..=3).contains(&version) {
        return None;
    }
    let flags_length = *body.get(2)?;
    let basic_body_len = usize::from(flags_length & 0x0f) * 256 + usize::from(*body.get(3)?);
    if basic_body_len < 28 {
        return None;
    }
    let basic_end = 4_usize.checked_add(align_word(basic_body_len)?)?;
    let parameter_end = body.len().checked_sub(DEFAULT_ICV_LEN)?;
    if basic_end > parameter_end {
        return None;
    }
    let sci = body.get(4..12)?.try_into().ok()?;
    let capability = match (flags_length >> 4) & 3 {
        0 => MkaMacsecCapability::NotImplemented,
        1 => MkaMacsecCapability::Integrity,
        2 => MkaMacsecCapability::Confidentiality,
        _ => MkaMacsecCapability::ConfidentialityWithOffsets,
    };
    let mut cursor = basic_end;
    let mut count = 0_usize;
    let mut parameter_flags = 0_u8;
    let mut cipher_suite = None;
    while cursor < parameter_end {
        count += 1;
        if count > MAX_PARAMETER_SETS {
            return None;
        }
        let kind = *body.get(cursor)?;
        let high = *body.get(cursor + 2)?;
        let low = *body.get(cursor + 3)?;
        let length = usize::from(high & 0x0f) * 256 + usize::from(low);
        let value_start = cursor.checked_add(4)?;
        let next = value_start.checked_add(align_word(length)?)?;
        if next > parameter_end {
            return None;
        }
        match kind & 0x7f {
            3 if length >= 8 => parameter_flags |= 1,
            4 if length == 0 || length == 28 || length >= 36 => {
                parameter_flags |= 2;
                // A 28-byte Distributed SAK uses implicit GCM-AES-128 (4-byte KN + 24-byte wrapped key);
                // only extended layouts (>= 36 bytes) carry an explicit 8-byte cipher suite after the KN
                if length >= 36 {
                    cipher_suite = body.get(value_start + 4..value_start + 12)?.try_into().ok();
                }
            }
            _ => {}
        }
        cursor = next;
    }
    Some(MkaPosture {
        version,
        key_server_priority: *body.get(1)?,
        basic_flags: flags_length & 0xf0,
        capability,
        sci,
        parameter_flags,
        cipher_suite,
    })
}

const fn align_word(length: usize) -> Option<usize> {
    match length.checked_add(3) {
        Some(padded) => Some(padded & !3),
        None => None,
    }
}
