//! Finite typed Cisco `PAgP` information sequence and assessment runner

use std::{
    fmt,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

use super::{PagpObservation, PagpReport, wire};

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
pub struct PagpFlags(pub(super) u8);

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
    pub(super) const fn from_wire(value: u8) -> Option<Self> {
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
    frame: [u8; wire::PAGP_FRAME_LEN],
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
        let frame = wire::encode(source_mac, flags, local, partner, partner_count)?;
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
                wire::decode(frame.bytes(), self.source_mac, self.local.device_id)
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
