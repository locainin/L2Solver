//! Bounded unauthenticated `GLBPv1` Hello stimulus

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_codecs::{GlbpAuthPosture, GlbpGatewayState};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

use super::{
    GlbpClaim, GlbpObservation, GlbpReport,
    wire::{self, Candidate, FRAME_LEN},
};

const MAX_SENDS: u8 = 8;

/// A strict GLBP monitor or advertisement profile could not be prepared
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GlbpProbeError {
    /// The source or virtual IPv4 address is not usable for the selected operation
    InvalidAddress,
    /// The group, state, priority, timer, or send count is outside the bounded profile
    InvalidProfile,
    /// The learned Hello is authenticated and cannot be reconstructed without verified key handling
    AuthenticatedPeer,
    /// The complete finite advertisement schedule cannot finish before the timeout
    InvalidSchedule,
    /// The exact Ethernet/IPv4/UDP/GLBP frame could not be encoded
    Encode,
}

impl fmt::Display for GlbpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => output.write_str("invalid GLBP source or virtual IPv4 address"),
            Self::InvalidProfile => output.write_str("invalid bounded GLBP Hello profile"),
            Self::AuthenticatedPeer => output
                .write_str("authenticated GLBP peer cannot be used by this unauthenticated probe"),
            Self::InvalidSchedule => {
                output.write_str("GLBP Hello schedule exceeds the admitted timeout")
            }
            Self::Encode => output.write_str("cannot encode GLBP Hello"),
        }
    }
}

impl std::error::Error for GlbpProbeError {}

/// Validated fields for one unauthenticated `GLBPv1` IPv4 multicast Hello
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpProfile {
    group: u16,
    virtual_ip: Ipv4Addr,
    state: GlbpGatewayState,
    priority: u8,
    hello_millis: u32,
    hold_millis: u32,
    redirect_seconds: u16,
    forwarder_timeout_seconds: u16,
}

impl GlbpProfile {
    /// Validate one finite, unauthenticated GLBP election profile
    ///
    /// # Errors
    /// Rejects unsupported states, a group above 1023, zero priority, unusable virtual addresses,
    /// and inconsistent or impractically large timer fields.
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor validates the complete fixed GLBP Hello profile"
    )]
    pub const fn new(
        group: u16,
        virtual_ip: Ipv4Addr,
        state: GlbpGatewayState,
        priority: u8,
        hello_millis: u32,
        hold_millis: u32,
        redirect_seconds: u16,
        forwarder_timeout_seconds: u16,
    ) -> Result<Self, GlbpProbeError> {
        if group > 1023
            || priority == 0
            || !matches!(state, GlbpGatewayState::Speak | GlbpGatewayState::Active)
            || crate::validate_ipv4_target(virtual_ip).is_err()
            || hello_millis < 10
            || hello_millis > 60_000
            || hold_millis <= hello_millis
            || hold_millis > 180_000
            || redirect_seconds == 0
            || forwarder_timeout_seconds <= redirect_seconds
        {
            return Err(GlbpProbeError::InvalidProfile);
        }
        Ok(Self {
            group,
            virtual_ip,
            state,
            priority,
            hello_millis,
            hold_millis,
            redirect_seconds,
            forwarder_timeout_seconds,
        })
    }

    /// Return the selected ten-bit group
    #[must_use]
    pub const fn group(self) -> u16 {
        self.group
    }

    /// Return the virtual IPv4 address copied into the Hello TLV
    #[must_use]
    pub const fn virtual_ip(self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// Return the claimed election state
    #[must_use]
    pub const fn state(self) -> GlbpGatewayState {
        self.state
    }

    /// Return the claimed election priority
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.priority
    }

    /// Return the learned or configured Hello interval
    #[must_use]
    pub const fn hello_millis(self) -> u32 {
        self.hello_millis
    }

    /// Return the learned or configured hold interval
    #[must_use]
    pub const fn hold_millis(self) -> u32 {
        self.hold_millis
    }

    /// Return the forwarder redirect interval
    #[must_use]
    pub const fn redirect_seconds(self) -> u16 {
        self.redirect_seconds
    }

    /// Return the forwarder timeout interval
    #[must_use]
    pub const fn forwarder_timeout_seconds(self) -> u16 {
        self.forwarder_timeout_seconds
    }
}

/// A finite unauthenticated `GLBPv1` Hello stimulus
#[derive(Clone, Debug)]
pub struct GlbpProbe {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: GlbpProfile,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: [u8; FRAME_LEN],
}

impl GlbpProbe {
    /// Build a finite typed Hello sequence
    ///
    /// # Errors
    /// Rejects invalid source scope, fewer than two or more than eight sends, a schedule that
    /// cannot complete before the timeout, and encoding failures.
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        profile: GlbpProfile,
        repetitions: NonZeroU8,
        limits: Limits,
    ) -> Result<Self, GlbpProbeError> {
        if source_ip == profile.virtual_ip || crate::validate_ipv4_target(source_ip).is_err() {
            return Err(GlbpProbeError::InvalidAddress);
        }
        if !(2..=MAX_SENDS).contains(&repetitions.get()) {
            return Err(GlbpProbeError::InvalidProfile);
        }
        let interval = Duration::from_millis(u64::from(profile.hello_millis));
        let gaps = u32::from(repetitions.get().saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
            return Err(GlbpProbeError::InvalidSchedule);
        }
        let frame = wire::encode(source_mac, source_ip, profile)?;
        Ok(Self {
            source_mac,
            source_ip,
            profile,
            repetitions,
            interval,
            limits,
            frame,
        })
    }

    /// Derive a finite unauthenticated profile from a strictly decoded peer Hello
    ///
    /// # Errors
    /// Rejects authenticated peers, invalid source scope, unsupported state, invalid schedules,
    /// and wire-encoding failures.
    pub fn from_peer(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        peer: &GlbpClaim,
        priority: u8,
        state: GlbpGatewayState,
        repetitions: NonZeroU8,
        limits: Limits,
    ) -> Result<Self, GlbpProbeError> {
        let learned = peer.hello();
        if learned.authentication != GlbpAuthPosture::None {
            return Err(GlbpProbeError::AuthenticatedPeer);
        }
        let profile = GlbpProfile::new(
            learned.group,
            learned.virtual_ip,
            state,
            priority,
            learned.hello_millis,
            learned.hold_millis,
            learned.redirect_seconds,
            learned.forwarder_timeout_seconds,
        )?;
        Self::new(source_mac, source_ip, profile, repetitions, limits)
    }

    /// Borrow the exact FCS-free frame admitted for every send
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frame
    }

    /// Return the selected IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Return the selected source and owner identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the complete typed Hello profile
    #[must_use]
    pub const fn profile(&self) -> GlbpProfile {
        self.profile
    }

    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }

    /// Return the enforced delay between advertisements
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return the finite operation budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the finite Hello sequence and collect strict peer claims
    ///
    /// Socket acceptance and peer claims do not prove preemption, AVG ownership, or forwarding.
    ///
    /// # Errors
    /// Returns allocation or deadline failures before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<GlbpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run the finite Hello sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns allocation, transport, accounting, or deadline failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<GlbpReport, RunError> {
        let mut malformed_packets = 0_u32;
        let collected = collect_burst_until(
            link,
            &self.frame,
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| match wire::classify(frame.bytes(), Some(self.profile.group)) {
                Candidate::Claim(claim)
                    if claim.source_mac != self.source_mac && claim.source_ip != self.source_ip =>
                {
                    CollectAction::Retain(GlbpObservation { frame, claim })
                }
                Candidate::Claim(_) | Candidate::Unmatched => CollectAction::Unmatched,
                Candidate::Malformed => {
                    malformed_packets = malformed_packets.saturating_add(1);
                    CollectAction::Ignore
                }
            },
        )?;
        Ok(GlbpReport {
            observations: collected.observations,
            malformed_packets,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
