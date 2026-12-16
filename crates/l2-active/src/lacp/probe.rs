//! Bounded typed LACP negotiation stimulus and peer-claim collection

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

use super::{LacpObservation, LacpParticipant, LacpReport, wire};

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
    frame: [u8; wire::LACP_FRAME_LEN],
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
        if actor.system() == partner.system() && actor.port() == partner.port() {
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
        let frame = wire::encode(source_mac, actor, partner, collector_max_delay)?;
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
                wire::decode(frame.bytes(), self.source_mac)
                    .map_or(CollectAction::Unmatched, |claim| {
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
