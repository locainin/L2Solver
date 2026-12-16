//! Bounded Cisco `PAgP` information-PDU assessment

use std::{
    fmt,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    cisco_snap::{self, CISCO_MULTICAST, Candidate},
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
    wire::ETHERNET_HEADER_LEN,
};

const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x04];
const INFO_VERSION: u8 = 1;
const INFO_HEADER_LEN: usize = 46;
const PAGP_PAYLOAD_LEN: usize = SNAP.len() + INFO_HEADER_LEN;
const PAGP_FRAME_LEN: usize = ETHERNET_HEADER_LEN + PAGP_PAYLOAD_LEN;
const MAX_TLVS: u16 = 16;
const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(1);
/// Largest finite `PAgP` information sequence admitted by one assessment
pub const PAGP_MAX_SENDS: u8 = 8;

/// A typed `PAgP` assessment cannot be prepared
#[derive(Debug)]
pub enum PagpError {
    /// Local and partner participants cannot name the same device and port
    IdenticalParticipants,
    /// Participant fields or partner count are inconsistent or unusable
    InvalidParticipant,
    /// The send interval is outside 100 ms through one second
    InvalidInterval,
    /// The finite sequence cannot complete inside the admitted limits
    InvalidSchedule,
    /// The Ethernet encoder rejected the canonical information PDU
    Encode(l2_core::EncodeError),
}

impl fmt::Display for PagpError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdenticalParticipants => {
                output.write_str("PAgP local and partner participants must be distinct")
            }
            Self::InvalidParticipant => {
                output.write_str("PAgP participant fields or partner count are invalid")
            }
            Self::InvalidInterval => {
                output.write_str("PAgP interval must be between 100 and 1000 milliseconds")
            }
            Self::InvalidSchedule => {
                output.write_str("PAgP sequence exceeds the finite send or timeout budget")
            }
            Self::Encode(error) => write!(output, "cannot encode PAgP information PDU: {error}"),
        }
    }
}

impl std::error::Error for PagpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::IdenticalParticipants
            | Self::InvalidParticipant
            | Self::InvalidInterval
            | Self::InvalidSchedule => None,
        }
    }
}

/// Typed `PAgP` information flags
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagpFlags(u8);

impl PagpFlags {
    /// Construct the three defined information-PDU flags
    #[must_use]
    pub const fn new(slow_hello: bool, auto_mode: bool, consistent_state: bool) -> Self {
        Self((slow_hello as u8) | ((auto_mode as u8) << 1) | ((consistent_state as u8) << 2))
    }

    /// Return the complete defined flag bitmap
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// `PAgP` distribution-learning capability
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PagpLearnCapability {
    /// Source-based distribution
    SourceBased = 1,
    /// Arbitrary distribution
    Arbitrary = 2,
}

impl PagpLearnCapability {
    const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::SourceBased),
            2 => Some(Self::Arbitrary),
            _ => None,
        }
    }
}

/// One typed `PAgP` local or partner participant block
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagpParticipant {
    device_id: MacAddress,
    learn_capability: PagpLearnCapability,
    port_priority: u8,
    sent_port_ifindex: u32,
    group_capability: u32,
    group_ifindex: u32,
}

impl PagpParticipant {
    /// Construct a complete information-PDU participant
    ///
    /// # Errors
    /// Rejects zero priority or interface indexes
    pub const fn new(
        device_id: MacAddress,
        learn_capability: PagpLearnCapability,
        port_priority: u8,
        sent_port_ifindex: u32,
        group_capability: u32,
        group_ifindex: u32,
    ) -> Result<Self, PagpError> {
        if port_priority == 0 || sent_port_ifindex == 0 || group_ifindex == 0 {
            return Err(PagpError::InvalidParticipant);
        }
        Ok(Self {
            device_id,
            learn_capability,
            port_priority,
            sent_port_ifindex,
            group_capability,
            group_ifindex,
        })
    }

    /// Return the participant device identifier
    #[must_use]
    pub const fn device_id(self) -> MacAddress {
        self.device_id
    }

    /// Return the learning capability
    #[must_use]
    pub const fn learn_capability(self) -> PagpLearnCapability {
        self.learn_capability
    }

    /// Return the advertised port priority
    #[must_use]
    pub const fn port_priority(self) -> u8 {
        self.port_priority
    }

    /// Return the advertised physical port index
    #[must_use]
    pub const fn sent_port_ifindex(self) -> u32 {
        self.sent_port_ifindex
    }

    /// Return the advertised group capability bitmap
    #[must_use]
    pub const fn group_capability(self) -> u32 {
        self.group_capability
    }

    /// Return the advertised aggregation-group index
    #[must_use]
    pub const fn group_ifindex(self) -> u32 {
        self.group_ifindex
    }
}

/// One structurally valid unauthenticated `PAgP` peer claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagpClaim {
    source: MacAddress,
    flags: PagpFlags,
    local: PagpParticipant,
    partner: Option<PagpParticipant>,
    partner_count: u16,
}

impl PagpClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(self) -> MacAddress {
        self.source
    }
    /// Return the peer flags
    #[must_use]
    pub const fn flags(self) -> PagpFlags {
        self.flags
    }
    /// Return the peer's local participant block
    #[must_use]
    pub const fn local(self) -> PagpParticipant {
        self.local
    }
    /// Return the optional peer-advertised partner block
    #[must_use]
    pub const fn partner(self) -> Option<PagpParticipant> {
        self.partner
    }
    /// Return the peer-advertised partner count
    #[must_use]
    pub const fn partner_count(self) -> u16 {
        self.partner_count
    }
}

/// One captured `PAgP` claim and its source frame
pub struct PagpObservation {
    frame: CapturedFrame,
    claim: PagpClaim,
}

impl fmt::Debug for PagpObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("PagpObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl PagpObservation {
    /// Return the decoded unauthenticated claim
    #[must_use]
    pub const fn claim(&self) -> PagpClaim {
        self.claim
    }
    /// Borrow the original capture
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded `PAgP` assessment result
#[derive(Debug)]
pub struct PagpReport {
    observations: Vec<PagpObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl PagpReport {
    /// Borrow exact peer-correlated `PAgP` observations
    #[must_use]
    pub fn observations(&self) -> &[PagpObservation] {
        &self.observations
    }
    /// Return admitted candidates outside the exact correlation profile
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

/// Finite typed `PAgP` information sequence and correlated response collection
#[derive(Clone, Debug)]
pub struct PagpProbe {
    source_mac: MacAddress,
    flags: PagpFlags,
    local: PagpParticipant,
    partner: Option<PagpParticipant>,
    partner_count: u16,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: [u8; PAGP_FRAME_LEN],
}

impl PagpProbe {
    /// Prepare an exact finite `PAgP` information sequence
    ///
    /// # Errors
    /// Rejects inconsistent participants/counts, interval/count bounds, or encoding errors
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor retains each typed PAgP scope field explicitly"
    )]
    pub fn new(
        source_mac: MacAddress,
        flags: PagpFlags,
        local: PagpParticipant,
        partner: Option<PagpParticipant>,
        partner_count: u16,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, PagpError> {
        if partner.is_none() != (partner_count == 0) {
            return Err(PagpError::InvalidParticipant);
        }
        if partner.is_some_and(|peer| {
            peer.device_id == local.device_id && peer.sent_port_ifindex == local.sent_port_ifindex
        }) {
            return Err(PagpError::IdenticalParticipants);
        }
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval)
            || !interval.subsec_nanos().is_multiple_of(1_000_000)
        {
            return Err(PagpError::InvalidInterval);
        }
        if repetitions.get() > PAGP_MAX_SENDS
            || interval
                .checked_mul(u32::from(repetitions.get().saturating_sub(1)))
                .is_none_or(|required| required >= limits.timeout())
        {
            return Err(PagpError::InvalidSchedule);
        }
        let frame = encode(source_mac, flags, local, partner, partner_count)?;
        Ok(Self {
            source_mac,
            flags,
            local,
            partner,
            partner_count,
            repetitions,
            interval,
            limits,
            frame,
        })
    }

    /// Return the Ethernet source selected for this assessment
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }
    /// Return the typed local participant
    #[must_use]
    pub const fn local(&self) -> PagpParticipant {
        self.local
    }
    /// Return the typed optional partner
    #[must_use]
    pub const fn partner(&self) -> Option<PagpParticipant> {
        self.partner
    }
    /// Return the advertised flags
    #[must_use]
    pub const fn flags(&self) -> PagpFlags {
        self.flags
    }
    /// Return the advertised partner count
    #[must_use]
    pub const fn partner_count(&self) -> u16 {
        self.partner_count
    }
    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }
    /// Return the enforced interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }
    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
    /// Borrow the exact FCS-free `PAgP` information frame
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run the finite assessment
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<PagpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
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
    ) -> Result<PagpReport, RunError> {
        let collected = collect_burst_until(
            link,
            &self.frame,
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                decode(frame.bytes(), self.source_mac, self.local.device_id)
                    .map_or(CollectAction::Unmatched, |claim| {
                        CollectAction::Retain(PagpObservation { frame, claim })
                    })
            },
        )?;
        Ok(PagpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn encode(
    source: MacAddress,
    flags: PagpFlags,
    local: PagpParticipant,
    partner: Option<PagpParticipant>,
    partner_count: u16,
) -> Result<[u8; PAGP_FRAME_LEN], PagpError> {
    // PAgP is carried as an IEEE 802.3 length frame followed by Cisco LLC/SNAP,
    // so the declared length covers the SNAP header and PAgP body together.
    let mut payload = [0_u8; PAGP_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&SNAP);
    payload[8] = INFO_VERSION;
    payload[9] = flags.raw();
    payload[10..30].copy_from_slice(&encode_participant(local));
    if let Some(peer) = partner {
        payload[30..50].copy_from_slice(&encode_participant(peer));
    }
    payload[50..52].copy_from_slice(&partner_count.to_be_bytes());
    let ethernet = EthernetFrame {
        destination: CISCO_MULTICAST,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::Length(u16::try_from(PAGP_PAYLOAD_LEN).unwrap_or(u16::MAX)),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; PAGP_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(PagpError::Encode)?;
    Ok(frame)
}

fn encode_participant(participant: PagpParticipant) -> [u8; 20] {
    let mut output = [0_u8; 20];
    output[..6].copy_from_slice(&participant.device_id.bytes());
    output[6] = participant.learn_capability as u8;
    output[7] = participant.port_priority;
    output[8..12].copy_from_slice(&participant.sent_port_ifindex.to_be_bytes());
    output[12..16].copy_from_slice(&participant.group_capability.to_be_bytes());
    output[16..20].copy_from_slice(&participant.group_ifindex.to_be_bytes());
    output
}

fn decode(bytes: &[u8], local_source: MacAddress, local_device: MacAddress) -> Option<PagpClaim> {
    let Candidate::Payload { source, bytes } = cisco_snap::classify(bytes, 0x0104)? else {
        return None;
    };
    if source == local_source.bytes() {
        return None;
    }
    let source = MacAddress::new(source).ok()?;
    let header = bytes.get(..INFO_HEADER_LEN)?;
    let &[version, flags_byte, ..] = header else {
        return None;
    };
    if version != INFO_VERSION || flags_byte & !0x07 != 0 {
        return None;
    }
    let flags = PagpFlags(flags_byte);
    let local = decode_participant(header.get(2..22)?)?;
    let partner_bytes = header.get(22..42)?;
    let partner = if partner_bytes.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(decode_participant(partner_bytes)?)
    };
    let partner_count = u16::from_be_bytes(header.get(42..44)?.try_into().ok()?);
    if partner.is_none() != (partner_count == 0)
        || partner.is_none_or(|peer| peer.device_id != local_device)
    {
        return None;
    }
    let tlv_count = u16::from_be_bytes(header.get(44..46)?.try_into().ok()?);
    validate_tlvs(bytes.get(INFO_HEADER_LEN..)?, tlv_count)?;
    Some(PagpClaim {
        source,
        flags,
        local,
        partner,
        partner_count,
    })
}

fn decode_participant(input: &[u8]) -> Option<PagpParticipant> {
    PagpParticipant::new(
        MacAddress::new(input.get(..6)?.try_into().ok()?).ok()?,
        PagpLearnCapability::from_wire(*input.get(6)?)?,
        *input.get(7)?,
        u32::from_be_bytes(input.get(8..12)?.try_into().ok()?),
        u32::from_be_bytes(input.get(12..16)?.try_into().ok()?),
        u32::from_be_bytes(input.get(16..20)?.try_into().ok()?),
    )
    .ok()
}

fn validate_tlvs(mut input: &[u8], count: u16) -> Option<()> {
    if count > MAX_TLVS {
        return None;
    }
    for _ in 0..count {
        let kind = u16::from_be_bytes(input.get(..2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(input.get(2..4)?.try_into().ok()?));
        if !(4..=68).contains(&length) || !matches!(kind, 1..=4) {
            return None;
        }
        let value = input.get(4..length)?;
        // Retain no arbitrary extension bytes: validate only the four TLV forms
        // described by the maintained Wireshark PAgP dissector.
        match kind {
            1 | 2 if value.len() <= 64 && value.iter().all(|byte| (0x20..=0x7e).contains(byte)) => {
            }
            3 if value.len() == 6 => {}
            4 => {}
            _ => return None,
        }
        input = input.get(length..)?;
    }
    input.is_empty().then_some(())
}
