//! Bounded IEEE 802.1AX LACP negotiation and guard assessment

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
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

const SLOW_PROTOCOLS_ETHERTYPE: u16 = 0x8809;
const SLOW_PROTOCOLS_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x02];
const LACP_SUBTYPE: u8 = 1;
const LACP_VERSION: u8 = 1;
const LACP_PAYLOAD_LEN: usize = 110;
const LACP_FRAME_LEN: usize = 124;
const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(1);
/// Largest finite LACP sequence admitted by one assessment
pub const LACP_MAX_SENDS: u8 = 8;

/// One LACP assessment profile cannot be prepared
#[derive(Debug)]
pub enum LacpError {
    /// Actor and partner identities cannot describe the same system and port
    IdenticalParticipants,
    /// Port, key, or priority fields must be nonzero
    InvalidParticipant,
    /// The send interval is outside 100 ms through one second
    InvalidInterval,
    /// More than eight sends or an impossible schedule was requested
    InvalidSchedule,
    /// The Ethernet encoder rejected the canonical LACPDU
    Encode(l2_core::EncodeError),
}

impl fmt::Display for LacpError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdenticalParticipants => {
                output.write_str("LACP actor and partner must be distinct")
            }
            Self::InvalidParticipant => {
                output.write_str("LACP priorities, key, and port must be nonzero")
            }
            Self::InvalidInterval => {
                output.write_str("LACP interval must be between 100 and 1000 milliseconds")
            }
            Self::InvalidSchedule => {
                output.write_str("LACP sequence exceeds the finite send or timeout budget")
            }
            Self::Encode(error) => write!(output, "cannot encode LACPDU: {error}"),
        }
    }
}

impl std::error::Error for LacpError {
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

/// Typed LACP state flags advertised by one participant
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpState(u8);

impl LacpState {
    /// Construct the complete LACP state bitmap from named protocol flags
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "each boolean is one named LACP state bit"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one named LACP state bit"
    )]
    pub const fn new(
        active: bool,
        fast_timeout: bool,
        aggregatable: bool,
        synchronized: bool,
        collecting: bool,
        distributing: bool,
        defaulted: bool,
        expired: bool,
    ) -> Self {
        Self(
            (active as u8)
                | ((fast_timeout as u8) << 1)
                | ((aggregatable as u8) << 2)
                | ((synchronized as u8) << 3)
                | ((collecting as u8) << 4)
                | ((distributing as u8) << 5)
                | ((defaulted as u8) << 6)
                | ((expired as u8) << 7),
        )
    }

    /// Return the complete standards-defined state bitmap
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// One typed LACP actor or partner description
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpParticipant {
    system_priority: u16,
    system: MacAddress,
    key: u16,
    port_priority: u16,
    port: u16,
    state: LacpState,
}

impl LacpParticipant {
    /// Construct a participant with nonzero priority, key, and port fields
    ///
    /// # Errors
    /// Rejects zero-valued identifiers that cannot describe an operational member
    pub const fn new(
        system_priority: u16,
        system: MacAddress,
        key: u16,
        port_priority: u16,
        port: u16,
        state: LacpState,
    ) -> Result<Self, LacpError> {
        if system_priority == 0 || key == 0 || port_priority == 0 || port == 0 {
            return Err(LacpError::InvalidParticipant);
        }
        Ok(Self {
            system_priority,
            system,
            key,
            port_priority,
            port,
            state,
        })
    }

    /// Return the advertised system identity
    #[must_use]
    pub const fn system(self) -> MacAddress {
        self.system
    }
    /// Return the advertised aggregation key
    #[must_use]
    pub const fn key(self) -> u16 {
        self.key
    }
    /// Return the advertised port identifier
    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }
    /// Return the advertised state bitmap
    #[must_use]
    pub const fn state(self) -> LacpState {
        self.state
    }
}

/// One structurally valid unauthenticated LACP claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpClaim {
    source: MacAddress,
    actor: LacpParticipant,
    partner: LacpParticipant,
    collector_max_delay: u16,
}

impl LacpClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(self) -> MacAddress {
        self.source
    }
    /// Return the claimed actor
    #[must_use]
    pub const fn actor(self) -> LacpParticipant {
        self.actor
    }
    /// Return the claimed partner
    #[must_use]
    pub const fn partner(self) -> LacpParticipant {
        self.partner
    }
    /// Return the claimed collector maximum delay
    #[must_use]
    pub const fn collector_max_delay(self) -> u16 {
        self.collector_max_delay
    }
}

/// One captured LACP claim and its source bytes
pub struct LacpObservation {
    frame: CapturedFrame,
    claim: LacpClaim,
}

impl fmt::Debug for LacpObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("LacpObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl LacpObservation {
    /// Borrow the decoded unauthenticated claim
    #[must_use]
    pub const fn claim(&self) -> LacpClaim {
        self.claim
    }
    /// Borrow the original capture
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded LACP assessment report
#[derive(Debug)]
pub struct LacpReport {
    observations: Vec<LacpObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl LacpReport {
    /// Borrow structurally valid peer claims
    #[must_use]
    pub fn observations(&self) -> &[LacpObservation] {
        &self.observations
    }
    /// Return capture candidates outside the exact LACP profile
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

/// Finite typed LACP negotiation stimulus and peer-claim collection
#[derive(Clone, Debug)]
pub struct LacpProbe {
    source_mac: MacAddress,
    actor: LacpParticipant,
    partner: LacpParticipant,
    collector_max_delay: u16,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: [u8; LACP_FRAME_LEN],
}

impl LacpProbe {
    /// Prepare an exact finite LACP sequence
    ///
    /// # Errors
    /// Rejects invalid participants, interval/count bounds, impossible schedules, or encoding errors
    pub fn new(
        source_mac: MacAddress,
        actor: LacpParticipant,
        partner: LacpParticipant,
        collector_max_delay: u16,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, LacpError> {
        if actor.system == partner.system && actor.port == partner.port {
            return Err(LacpError::IdenticalParticipants);
        }
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval)
            || !interval.subsec_nanos().is_multiple_of(1_000_000)
        {
            return Err(LacpError::InvalidInterval);
        }
        if repetitions.get() > LACP_MAX_SENDS
            || interval
                .checked_mul(u32::from(repetitions.get().saturating_sub(1)))
                .is_none_or(|required| required >= limits.timeout())
        {
            return Err(LacpError::InvalidSchedule);
        }
        let frame = encode(source_mac, actor, partner, collector_max_delay)?;
        Ok(Self {
            source_mac,
            actor,
            partner,
            collector_max_delay,
            repetitions,
            interval,
            limits,
            frame,
        })
    }

    /// Return the selected interface identity encoded as Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }
    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }
    /// Return the enforced inter-frame interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }
    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
    /// Borrow the exact FCS-free LACPDU
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        &self.frame
    }
    /// Return the typed actor
    #[must_use]
    pub const fn actor(&self) -> LacpParticipant {
        self.actor
    }
    /// Return the typed partner
    #[must_use]
    pub const fn partner(&self) -> LacpParticipant {
        self.partner
    }
    /// Return collector maximum delay
    #[must_use]
    pub const fn collector_max_delay(&self) -> u16 {
        self.collector_max_delay
    }

    /// Run the finite assessment
    ///
    /// # Errors
    /// Returns bounded session allocation or transport errors
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<LacpReport, RunError> {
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
    ) -> Result<LacpReport, RunError> {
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
                decode(frame.bytes(), self.source_mac).map_or(CollectAction::Unmatched, |claim| {
                    CollectAction::Retain(LacpObservation { frame, claim })
                })
            },
        )?;
        Ok(LacpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn encode(
    source: MacAddress,
    actor: LacpParticipant,
    partner: LacpParticipant,
    collector_max_delay: u16,
) -> Result<[u8; LACP_FRAME_LEN], LacpError> {
    // Twelve Collector-reserved bytes, a two-byte Terminator, and 48 reserved bytes stay zeroed
    let mut payload = [0_u8; LACP_PAYLOAD_LEN];
    payload[..2].copy_from_slice(&[LACP_SUBTYPE, LACP_VERSION]);
    payload[2..22].copy_from_slice(&encode_participant(1, actor));
    payload[22..42].copy_from_slice(&encode_participant(2, partner));
    // IEEE 802.1AX Collector TLV: type (3), length (16), 2-byte Collector_Max_Delay, 12 reserved zero bytes
    payload[42..44].copy_from_slice(&[3, 16]);
    payload[44..46].copy_from_slice(&collector_max_delay.to_be_bytes());
    let ethernet = EthernetFrame {
        destination: SLOW_PROTOCOLS_GROUP,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(SLOW_PROTOCOLS_ETHERTYPE),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; LACP_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(LacpError::Encode)?;
    Ok(frame)
}

const fn encode_participant(kind: u8, participant: LacpParticipant) -> [u8; 20] {
    let [system_priority_high, system_priority_low] = participant.system_priority.to_be_bytes();
    let [mac0, mac1, mac2, mac3, mac4, mac5] = participant.system.bytes();
    let [key_high, key_low] = participant.key.to_be_bytes();
    let [port_priority_high, port_priority_low] = participant.port_priority.to_be_bytes();
    let [port_high, port_low] = participant.port.to_be_bytes();
    [
        kind,
        20,
        system_priority_high,
        system_priority_low,
        mac0,
        mac1,
        mac2,
        mac3,
        mac4,
        mac5,
        key_high,
        key_low,
        port_priority_high,
        port_priority_low,
        port_high,
        port_low,
        participant.state.raw(),
        0,
        0,
        0,
    ]
}

fn decode(bytes: &[u8], local: MacAddress) -> Option<LacpClaim> {
    let ethernet = l2_core::decode(bytes).ok()?;
    if ethernet.field != FrameField::EtherType(SLOW_PROTOCOLS_ETHERTYPE)
        || !ethernet.vlan_tags.is_empty()
        || ethernet.destination != SLOW_PROTOCOLS_GROUP
        || ethernet.source == local.bytes()
        || ethernet.payload.len() != LACP_PAYLOAD_LEN
        || ethernet.payload.get(..2)? != [LACP_SUBTYPE, LACP_VERSION]
    {
        return None;
    }
    let source = MacAddress::new(ethernet.source).ok()?;
    let actor = decode_participant(ethernet.payload.get(2..22)?, 1)?;
    let partner = decode_participant(ethernet.payload.get(22..42)?, 2)?;
    if ethernet.payload.get(42..44)? != [3, 16]
        || ethernet.payload.get(46..)?.iter().any(|byte| *byte != 0)
    {
        return None;
    }
    let collector_max_delay = u16::from_be_bytes(ethernet.payload.get(44..46)?.try_into().ok()?);
    Some(LacpClaim {
        source,
        actor,
        partner,
        collector_max_delay,
    })
}

fn decode_participant(input: &[u8], kind: u8) -> Option<LacpParticipant> {
    if input.get(..2)? != [kind, 20] || input.get(17..20)?.iter().any(|byte| *byte != 0) {
        return None;
    }
    LacpParticipant::new(
        u16::from_be_bytes(input.get(2..4)?.try_into().ok()?),
        MacAddress::new(input.get(4..10)?.try_into().ok()?).ok()?,
        u16::from_be_bytes(input.get(10..12)?.try_into().ok()?),
        u16::from_be_bytes(input.get(12..14)?.try_into().ok()?),
        u16::from_be_bytes(input.get(14..16)?.try_into().ok()?),
        LacpState(*input.get(16)?),
    )
    .ok()
}
