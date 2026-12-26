//! Bounded typed MSTP CIST configuration assessments and shared errors

use std::{
    fmt,
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;
use l2_core::{FrameField, MacAddress};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

use super::wire::{STP_DESTINATION, STP_LLC, encode_mstp, strict_mstp_region};

/// Fixed lower bound between extended spanning-tree stimuli
pub const EXTENDED_STP_INTERVAL: Duration = Duration::from_millis(100);
/// Hard ceiling for one finite extended spanning-tree sequence
pub const EXTENDED_STP_MAX_SENDS: u8 = 8;

/// A typed MSTP or PVST+ assessment could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum ExtendedStpError {
    /// The send count is outside the finite one-through-eight budget
    InvalidSendCount,
    /// The complete send schedule cannot finish before the operation timeout
    ScheduleExceedsTimeout,
    /// The MST region name is empty, too long, or contains non-printable bytes
    InvalidRegionName,
    /// A port number or remaining-hop value is outside its wire domain
    InvalidControlField,
    /// MSTP identities must be distinct enough to describe a meaningful topology
    AmbiguousIdentity,
    /// The PVST+ VLAN matrix is empty, too large, duplicated, or reserved
    InvalidVlanMatrix,
    /// The shared Ethernet encoder rejected the typed frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for ExtendedStpError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSendCount => write!(
                output,
                "extended STP assessments require 1 through {EXTENDED_STP_MAX_SENDS} sends"
            ),
            Self::ScheduleExceedsTimeout => {
                output.write_str("extended STP send schedule exceeds the admitted timeout")
            }
            Self::InvalidRegionName => {
                output.write_str("MST region name must contain 1 through 32 printable ASCII bytes")
            }
            Self::InvalidControlField => {
                output.write_str("MSTP port and remaining-hop fields must be nonzero and in range")
            }
            Self::AmbiguousIdentity => {
                output.write_str("MSTP source, external root, and regional root must be distinct")
            }
            Self::InvalidVlanMatrix => write!(
                output,
                "PVST+ matrix requires 1 through {EXTENDED_STP_MAX_SENDS} distinct VLANs from 1 through 4094"
            ),
            Self::Encode(error) => write!(output, "cannot encode extended STP frame: {error}"),
        }
    }
}

impl std::error::Error for ExtendedStpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// One correlated MSTP peer BPDU and its original capture metadata
#[derive(Debug)]
pub struct MstpObservation {
    frame: CapturedFrame,
}

impl MstpObservation {
    /// Borrow the exact captured peer BPDU
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Result of one bounded MSTP configuration assessment
#[derive(Debug)]
pub struct MstpReport {
    observations: Vec<MstpObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl MstpReport {
    /// Borrow correlated peer BPDUs in capture order
    #[must_use]
    pub fn observations(&self) -> &[MstpObservation] {
        &self.observations
    }

    /// Return candidate frames outside the exact assessed MST region
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow common transport and capture accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

/// A finite MSTP CIST Configuration BPDU sequence without opaque MSTI records
#[derive(Clone)]
pub struct MstpProbe {
    source_mac: MacAddress,
    external_root: MacAddress,
    regional_root: MacAddress,
    region_name: [u8; 32],
    region_name_len: u8,
    revision: u16,
    digest: [u8; 16],
    external_root_cost: u32,
    internal_root_cost: u32,
    port_number: NonZeroU16,
    remaining_hops: NonZeroU8,
    sends: NonZeroU8,
    limits: Limits,
    frame: Vec<u8>,
}

impl fmt::Debug for MstpProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("MstpProbe")
            .field("source_mac", &self.source_mac)
            .field("external_root", &self.external_root)
            .field("regional_root", &self.regional_root)
            .field("region_name_len", &self.region_name_len)
            .field("revision", &self.revision)
            .field("external_root_cost", &self.external_root_cost)
            .field("internal_root_cost", &self.internal_root_cost)
            .field("port_number", &self.port_number)
            .field("remaining_hops", &self.remaining_hops)
            .field("sends", &self.sends)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl MstpProbe {
    /// Build one standards-shaped CIST BPDU with a complete MST Configuration Identifier
    ///
    /// # Errors
    /// Rejects ambiguous identities, invalid bounded fields, an impossible schedule, or encoding failure
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor receives the complete typed CIST and region profile"
    )]
    pub fn new(
        source_mac: MacAddress,
        external_root: MacAddress,
        regional_root: MacAddress,
        region_name: &[u8],
        revision: u16,
        digest: [u8; 16],
        external_root_cost: u32,
        internal_root_cost: u32,
        port_number: NonZeroU16,
        remaining_hops: NonZeroU8,
        sends: NonZeroU8,
        limits: Limits,
    ) -> Result<Self, ExtendedStpError> {
        if source_mac == external_root
            || source_mac == regional_root
            || external_root == regional_root
        {
            return Err(ExtendedStpError::AmbiguousIdentity);
        }
        if region_name.is_empty()
            || region_name.len() > 32
            || !region_name.iter().all(|byte| (0x20..=0x7e).contains(byte))
        {
            return Err(ExtendedStpError::InvalidRegionName);
        }
        if port_number.get() > 0x0fff {
            return Err(ExtendedStpError::InvalidControlField);
        }
        validate_schedule(sends, limits)?;
        let mut padded_name = [0_u8; 32];
        padded_name
            .get_mut(..region_name.len())
            .ok_or(ExtendedStpError::InvalidRegionName)?
            .copy_from_slice(region_name);
        let frame = encode_mstp(
            source_mac,
            external_root,
            regional_root,
            &padded_name,
            revision,
            digest,
            external_root_cost,
            internal_root_cost,
            port_number.get(),
            remaining_hops.get(),
        )?;
        Ok(Self {
            source_mac,
            external_root,
            regional_root,
            region_name: padded_name,
            region_name_len: u8::try_from(region_name.len())
                .map_err(|_| ExtendedStpError::InvalidRegionName)?,
            revision,
            digest,
            external_root_cost,
            internal_root_cost,
            port_number,
            remaining_hops,
            sends,
            limits,
            frame,
        })
    }

    /// Borrow the exact FCS-free MSTP frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the advertising bridge identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected external CIST root identity
    #[must_use]
    pub const fn external_root(&self) -> MacAddress {
        self.external_root
    }

    /// Return the selected regional root identity
    #[must_use]
    pub const fn regional_root(&self) -> MacAddress {
        self.regional_root
    }

    /// Borrow the unpadded printable region name
    #[must_use]
    pub fn region_name(&self) -> &[u8] {
        // Construction validates the retained length; fail closed if that invariant is ever broken
        self.region_name
            .get(..usize::from(self.region_name_len))
            .unwrap_or_default()
    }

    /// Return the region configuration revision
    #[must_use]
    pub const fn revision(&self) -> u16 {
        self.revision
    }

    /// Return the region configuration digest
    #[must_use]
    pub const fn digest(&self) -> [u8; 16] {
        self.digest
    }

    /// Return the external root path cost
    #[must_use]
    pub const fn external_root_cost(&self) -> u32 {
        self.external_root_cost
    }

    /// Return the internal regional-root path cost
    #[must_use]
    pub const fn internal_root_cost(&self) -> u32 {
        self.internal_root_cost
    }

    /// Return the nonzero twelve-bit port number
    #[must_use]
    pub const fn port_number(&self) -> NonZeroU16 {
        self.port_number
    }

    /// Return the remaining CIST hop count
    #[must_use]
    pub const fn remaining_hops(&self) -> NonZeroU8 {
        self.remaining_hops
    }

    /// Return the exact finite send count
    #[must_use]
    pub const fn sends(&self) -> NonZeroU8 {
        self.sends
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the finite CIST advertisement and correlate same-region peer BPDUs
    ///
    /// # Errors
    /// Returns a bounded transport, allocation, deadline, or capture-accounting error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<MstpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline no later than the admitted timeout
    ///
    /// # Errors
    /// Returns a bounded transport, allocation, deadline, or capture-accounting error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MstpReport, RunError> {
        let collected = collect_burst_until(
            link,
            self.frame(),
            self.sends,
            EXTENDED_STP_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                if self.matches_peer(&frame) {
                    CollectAction::Retain(MstpObservation { frame })
                } else {
                    CollectAction::Unmatched
                }
            },
        )?;
        Ok(MstpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }

    fn matches_peer(&self, frame: &CapturedFrame) -> bool {
        let Ok(ethernet) = l2_core::decode(frame.bytes()) else {
            return false;
        };
        if ethernet.destination != STP_DESTINATION
            || ethernet.source == self.source_mac.bytes()
            || MacAddress::new(ethernet.source).is_err()
            || !ethernet.vlan_tags.is_empty()
            || !matches!(ethernet.field, FrameField::Length(_))
        {
            return false;
        }
        let Some(bpdu) = ethernet.payload.strip_prefix(&STP_LLC) else {
            return false;
        };
        strict_mstp_region(bpdu).is_some_and(|(name, revision, digest)| {
            name == self.region_name && revision == self.revision && digest == self.digest
        })
    }
}

pub(super) fn validate_schedule(sends: NonZeroU8, limits: Limits) -> Result<(), ExtendedStpError> {
    if sends.get() > EXTENDED_STP_MAX_SENDS {
        return Err(ExtendedStpError::InvalidSendCount);
    }
    if !crate::wire::fits_burst_timeout(sends.get(), EXTENDED_STP_INTERVAL, limits.timeout()) {
        return Err(ExtendedStpError::ScheduleExceedsTimeout);
    }
    Ok(())
}
