//! Bounded typed MSTP and Cisco PVST+ assessment cores

use std::{
    fmt,
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{
        CollectAction, MAX_OBSERVATIONS, collect_burst_until, collect_sequence_until, deadline_for,
    },
    wire::zero_pad,
};

const STP_DESTINATION: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
const PVST_DESTINATION: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd];
const STP_LLC: [u8; 3] = [0x42, 0x42, 0x03];
const PVST_SNAP: [u8; 8] = [0xaa, 0xaa, 0x03, 0, 0, 0x0c, 0x01, 0x0b];
const MSTP_BPDU_LEN: usize = 102;
const MSTP_PAYLOAD_LEN: usize = STP_LLC.len() + MSTP_BPDU_LEN;
const PVST_BPDU_LEN: usize = 35;
const PVST_ORIGIN_TLV_LEN: usize = 6;
const PVST_PAYLOAD_LEN: usize = PVST_SNAP.len() + PVST_BPDU_LEN + PVST_ORIGIN_TLV_LEN;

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

/// One correlated PVST+ peer Configuration BPDU and originating VLAN
#[derive(Debug)]
pub struct PvstObservation {
    frame: CapturedFrame,
    vlan: u16,
}

impl PvstObservation {
    /// Borrow the exact captured peer frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }

    /// Return the correlated originating VLAN
    #[must_use]
    pub const fn vlan(&self) -> u16 {
        self.vlan
    }
}

/// Result of one finite per-VLAN PVST+ matrix
#[derive(Debug)]
pub struct PvstReport {
    observations: Vec<PvstObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl PvstReport {
    /// Borrow correlated peer advertisements
    #[must_use]
    pub fn observations(&self) -> &[PvstObservation] {
        &self.observations
    }

    /// Return candidate packets outside the selected VLAN matrix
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

/// One exact PVST+ Configuration BPDU per selected VLAN
#[derive(Clone, Debug)]
pub struct PvstProbe {
    source_mac: MacAddress,
    root_mac: MacAddress,
    vlans: Vec<u16>,
    limits: Limits,
    frames: Vec<Vec<u8>>,
}

impl PvstProbe {
    /// Build a finite per-VLAN matrix using priority-zero extended system IDs
    ///
    /// # Errors
    /// Rejects ambiguous identities, invalid VLAN matrices, impossible schedules, or encoding failure
    pub fn new(
        source_mac: MacAddress,
        root_mac: MacAddress,
        vlans: &[u16],
        limits: Limits,
    ) -> Result<Self, ExtendedStpError> {
        if source_mac == root_mac {
            return Err(ExtendedStpError::AmbiguousIdentity);
        }
        if vlans.is_empty()
            || vlans.len() > usize::from(EXTENDED_STP_MAX_SENDS)
            || vlans.iter().any(|vlan| !crate::wire::valid_vlan(*vlan))
            || vlans
                .iter()
                .enumerate()
                .any(|(index, vlan)| vlans.get(..index).is_some_and(|prior| prior.contains(vlan)))
        {
            return Err(ExtendedStpError::InvalidVlanMatrix);
        }
        let sends = NonZeroU8::new(
            u8::try_from(vlans.len()).map_err(|_| ExtendedStpError::InvalidVlanMatrix)?,
        )
        .ok_or(ExtendedStpError::InvalidVlanMatrix)?;
        validate_schedule(sends, limits)?;
        let frames = vlans
            .iter()
            .map(|vlan| encode_pvst(source_mac, root_mac, *vlan))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            source_mac,
            root_mac,
            vlans: vlans.to_vec(),
            limits,
            frames,
        })
    }

    /// Borrow the VLAN matrix in exact execution order
    #[must_use]
    pub fn vlans(&self) -> &[u16] {
        &self.vlans
    }

    /// Borrow the exact indexed frame sequence
    #[must_use]
    pub fn frames(&self) -> &[Vec<u8>] {
        &self.frames
    }

    /// Return the advertising source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the claimed root identity
    #[must_use]
    pub const fn root_mac(&self) -> MacAddress {
        self.root_mac
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the finite matrix and correlate PVST+ peer advertisements
    ///
    /// # Errors
    /// Returns a bounded transport, allocation, deadline, or capture-accounting error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<PvstReport, RunError> {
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
    ) -> Result<PvstReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(Vec::as_slice),
            EXTENDED_STP_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                self.matching_vlan(&frame)
                    .map_or(CollectAction::Unmatched, |vlan| {
                        CollectAction::Retain(PvstObservation { frame, vlan })
                    })
            },
        )?;
        Ok(PvstReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }

    fn matching_vlan(&self, frame: &CapturedFrame) -> Option<u16> {
        let ethernet = l2_core::decode(frame.bytes()).ok()?;
        if ethernet.destination != PVST_DESTINATION
            || ethernet.source == self.source_mac.bytes()
            || MacAddress::new(ethernet.source).is_err()
            || !ethernet.vlan_tags.is_empty()
            || !matches!(ethernet.field, FrameField::Length(_))
        {
            return None;
        }
        let bpdu = ethernet.payload.strip_prefix(&PVST_SNAP)?;
        let vlan = strict_pvst_vlan(bpdu)?;
        self.vlans.contains(&vlan).then_some(vlan)
    }
}

fn validate_schedule(sends: NonZeroU8, limits: Limits) -> Result<(), ExtendedStpError> {
    if sends.get() > EXTENDED_STP_MAX_SENDS {
        return Err(ExtendedStpError::InvalidSendCount);
    }
    let intervals = u32::from(sends.get().saturating_sub(1));
    let required = EXTENDED_STP_INTERVAL
        .checked_mul(intervals)
        .ok_or(ExtendedStpError::ScheduleExceedsTimeout)?;
    if required >= limits.timeout() {
        return Err(ExtendedStpError::ScheduleExceedsTimeout);
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder receives the already validated complete CIST profile"
)]
fn encode_mstp(
    source: MacAddress,
    external_root: MacAddress,
    regional_root: MacAddress,
    region_name: &[u8; 32],
    revision: u16,
    digest: [u8; 16],
    external_cost: u32,
    internal_cost: u32,
    port_number: u16,
    remaining_hops: u8,
) -> Result<Vec<u8>, ExtendedStpError> {
    let mut payload = [0_u8; MSTP_PAYLOAD_LEN];
    put(&mut payload, 0, &STP_LLC)?;
    let bpdu = payload
        .get_mut(STP_LLC.len()..)
        .ok_or(ExtendedStpError::InvalidControlField)?;
    put(bpdu, 0, &[0, 0, 3, 2, 0])?;
    bridge_id(bpdu, 5, 0x8000, external_root)?;
    put(bpdu, 13, &external_cost.to_be_bytes())?;
    bridge_id(bpdu, 17, 0x8000, regional_root)?;
    put(bpdu, 25, &(0x8000 | port_number).to_be_bytes())?;
    put(bpdu, 27, &[0, 0, 0x14, 0, 0x02, 0, 0x0f, 0])?;
    put(bpdu, 35, &[0])?;
    put(bpdu, 36, &64_u16.to_be_bytes())?;
    put(bpdu, 38, &[0])?;
    put(bpdu, 39, region_name)?;
    put(bpdu, 71, &revision.to_be_bytes())?;
    put(bpdu, 73, &digest)?;
    put(bpdu, 89, &internal_cost.to_be_bytes())?;
    bridge_id(bpdu, 93, 0x8000, source)?;
    put(bpdu, 101, &[remaining_hops])?;
    encode_length_frame(STP_DESTINATION, source, &payload)
}

fn encode_pvst(
    source: MacAddress,
    root: MacAddress,
    vlan: u16,
) -> Result<Vec<u8>, ExtendedStpError> {
    let mut payload = [0_u8; PVST_PAYLOAD_LEN];
    put(&mut payload, 0, &PVST_SNAP)?;
    let bpdu = payload
        .get_mut(PVST_SNAP.len()..PVST_SNAP.len() + PVST_BPDU_LEN)
        .ok_or(ExtendedStpError::InvalidVlanMatrix)?;
    put(bpdu, 0, &[0, 0, 0, 0, 0])?;
    bridge_id(bpdu, 5, vlan, root)?;
    put(bpdu, 13, &0_u32.to_be_bytes())?;
    bridge_id(bpdu, 17, vlan, source)?;
    put(bpdu, 25, &0x8001_u16.to_be_bytes())?;
    put(bpdu, 27, &[0, 0, 0x14, 0, 0x02, 0, 0x0f, 0])?;
    let [vlan_high, vlan_low] = vlan.to_be_bytes();
    put(
        &mut payload,
        PVST_SNAP.len() + PVST_BPDU_LEN,
        &[0, 0, 0, 2, vlan_high, vlan_low],
    )?;
    encode_length_frame(PVST_DESTINATION, source, &payload)
}

fn bridge_id(
    bpdu: &mut [u8],
    offset: usize,
    priority_extension: u16,
    mac: MacAddress,
) -> Result<(), ExtendedStpError> {
    let field = bpdu
        .get_mut(offset..offset + 8)
        .ok_or(ExtendedStpError::InvalidControlField)?;
    put(field, 0, &priority_extension.to_be_bytes())?;
    put(field, 2, &mac.bytes())?;
    Ok(())
}

fn put(output: &mut [u8], offset: usize, value: &[u8]) -> Result<(), ExtendedStpError> {
    let end = offset
        .checked_add(value.len())
        .ok_or(ExtendedStpError::InvalidControlField)?;
    output
        .get_mut(offset..end)
        .ok_or(ExtendedStpError::InvalidControlField)?
        .copy_from_slice(value);
    Ok(())
}

fn encode_length_frame(
    destination: [u8; 6],
    source: MacAddress,
    payload: &[u8],
) -> Result<Vec<u8>, ExtendedStpError> {
    let padding_len = 46_usize.saturating_sub(payload.len());
    let length = u16::try_from(payload.len()).map_err(|_| ExtendedStpError::InvalidControlField)?;
    let ethernet = EthernetFrame {
        destination,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::Length(length),
        payload,
        padding: zero_pad(padding_len).ok_or(ExtendedStpError::InvalidControlField)?,
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet).map_err(ExtendedStpError::Encode)?];
    l2_core::encode(&ethernet, &mut frame).map_err(ExtendedStpError::Encode)?;
    Ok(frame)
}

fn strict_mstp_region(bpdu: &[u8]) -> Option<([u8; 32], u16, [u8; 16])> {
    let header = bpdu.get(..MSTP_BPDU_LEN)?;
    let [0, 0, 3, 2, _] = *header.first_chunk::<5>()? else {
        return None;
    };
    let version_len = usize::from(u16::from_be_bytes(header.get(36..38)?.try_into().ok()?));
    if header.get(35).copied() != Some(0)
        || header.get(38).copied() != Some(0)
        || version_len < 64
        || (version_len - 64) % 16 != 0
        || 38 + version_len > bpdu.len()
    {
        return None;
    }
    let name = header.get(39..71)?.try_into().ok()?;
    let revision = u16::from_be_bytes(header.get(71..73)?.try_into().ok()?);
    let digest = header.get(73..89)?.try_into().ok()?;
    Some((name, revision, digest))
}

fn strict_pvst_vlan(bpdu: &[u8]) -> Option<u16> {
    let (tree, trailer) = bpdu.split_at_checked(PVST_BPDU_LEN)?;
    let decoded = l2_codecs::decode_stp(tree).ok()?;
    if decoded.version_id != 0 || decoded.type_id != 0 {
        return None;
    }
    let [0, 0, 0, 2, high, low, ..] = trailer else {
        return None;
    };
    let vlan = u16::from_be_bytes([*high, *low]);
    let root_extension = decoded.root?.wire_priority_and_extension() & 0x0fff;
    let bridge_extension = decoded.bridge?.wire_priority_and_extension() & 0x0fff;
    (crate::wire::valid_vlan(vlan) && root_extension == vlan && bridge_extension == vlan)
        .then_some(vlan)
}
