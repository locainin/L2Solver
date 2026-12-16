//! Bounded `HSRPv1` Active-role election assessment

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::FrameField;
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{
        CollectAction, MAX_OBSERVATIONS, collect_burst_until, collect_sequence_until, deadline_for,
    },
    wire::{ARP_ETHER_TYPE, arp_reply_payload, encode_ethernet_array, encode_ipv4_udp_array},
};

use super::{HsrpAdvertisement, HsrpObservation, HsrpOpcode, HsrpReport, HsrpState, wire};

/// Fixed number of frames in one Coup, Active Hello, and gratuitous-ARP assessment
pub const HSRP_ACTIVE_SENDS: u8 = 3;
/// Fixed delay between frames in the takeover sequence
pub const HSRP_ACTIVE_INTERVAL: Duration = Duration::from_millis(100);
/// Fixed FCS-free length shared by every frame in the takeover sequence
pub const HSRP_ACTIVE_FRAME_LEN: usize = 62;
/// Largest finite advertisement sequence admitted by one typed assessment
pub const HSRP_ADVERTISEMENT_MAX_SENDS: u8 = 8;

const HSRP_DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 2];
const HSRP_DESTINATION_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
const HSRP_PORT: u16 = 1985;
const HSRP_BODY_LEN: usize = 20;
const FRAME_LEN: usize = HSRP_ACTIVE_FRAME_LEN;
const HSRP_COUP: u8 = 1;
const HSRP_HELLO: u8 = 0;
const HSRP_SPEAK_STATE: u8 = 4;
const HSRP_ACTIVE_STATE: u8 = 16;
const HSRP_DEFAULT_HELLO_SECONDS: u8 = 3;
const HSRP_DEFAULT_HOLD_SECONDS: u8 = 10;

#[derive(Clone, Copy)]
struct HsrpProfile {
    virtual_ip: Ipv4Addr,
    group: u8,
    hello_seconds: u8,
    hold_seconds: u8,
    authentication: [u8; 8],
}

/// An HSRP Active-role claim could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum HsrpProbeError {
    /// Source and virtual addresses must be distinct usable unicast IPv4 addresses
    InvalidAddress,
    /// A learned target must be a Hello with a hold time longer than its hello time
    InvalidPeerHello,
    /// Opcode, state, timers, priority, or repetition schedule is not a valid bounded profile
    InvalidProfile,
    /// The finite advertisement schedule cannot complete before the operation timeout
    InvalidSchedule,
    /// The fixed Ethernet/IPv4/UDP frame could not be encoded
    Encode,
}

impl fmt::Display for HsrpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => output.write_str(
                "HSRP source and virtual addresses must be distinct usable unicast IPv4 addresses",
            ),
            Self::InvalidPeerHello => output.write_str(
                "HSRP learned target must be a Hello with a valid hello and hold interval",
            ),
            Self::InvalidProfile => output.write_str("invalid typed HSRPv1 advertisement profile"),
            Self::InvalidSchedule => {
                output.write_str("HSRP advertisement schedule exceeds the admitted timeout")
            }
            Self::Encode => output.write_str("cannot encode HSRP Active-role claim"),
        }
    }
}

impl std::error::Error for HsrpProbeError {}

/// Validated fields for one typed `HSRPv1` control advertisement
#[derive(Clone, Copy)]
pub struct HsrpAdvertisementProfile {
    virtual_ip: Ipv4Addr,
    group: u8,
    hello_seconds: u8,
    hold_seconds: u8,
    priority: u8,
    opcode: HsrpOpcode,
    state: HsrpState,
    authentication: [u8; 8],
}

impl fmt::Debug for HsrpAdvertisementProfile {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpAdvertisementProfile")
            .field("virtual_ip", &self.virtual_ip)
            .field("group", &self.group)
            .field("hello_seconds", &self.hello_seconds)
            .field("hold_seconds", &self.hold_seconds)
            .field("priority", &self.priority)
            .field("opcode", &self.opcode)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl HsrpAdvertisementProfile {
    /// Validate a standards-shaped fixed-header advertisement
    ///
    /// # Errors
    /// Rejects unusable virtual addresses, invalid timers, and opcode/state combinations that do
    /// not represent a supported `HSRPv1` transition
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor validates the complete fixed HSRPv1 header as explicit typed fields"
    )]
    pub const fn new(
        virtual_ip: Ipv4Addr,
        group: u8,
        hello_seconds: u8,
        hold_seconds: u8,
        priority: u8,
        opcode: HsrpOpcode,
        state: HsrpState,
        authentication: [u8; 8],
    ) -> Result<Self, HsrpProbeError> {
        let valid_transition = matches!(
            (opcode, state),
            (
                HsrpOpcode::Hello,
                HsrpState::Speak | HsrpState::Standby | HsrpState::Active
            ) | (HsrpOpcode::Coup, HsrpState::Speak)
                | (HsrpOpcode::Resign, HsrpState::Active)
        );
        if crate::validate_ipv4_target(virtual_ip).is_err()
            || hello_seconds == 0
            || hold_seconds <= hello_seconds
            || !valid_transition
        {
            return Err(HsrpProbeError::InvalidProfile);
        }
        Ok(Self {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            priority,
            opcode,
            state,
            authentication,
        })
    }

    /// Return the advertised virtual IPv4 address
    #[must_use]
    pub const fn virtual_ip(self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// Return the advertised HSRP group
    #[must_use]
    pub const fn group(self) -> u8 {
        self.group
    }

    /// Return the advertised Hello interval
    #[must_use]
    pub const fn hello_seconds(self) -> u8 {
        self.hello_seconds
    }

    /// Return the advertised hold interval
    #[must_use]
    pub const fn hold_seconds(self) -> u8 {
        self.hold_seconds
    }

    /// Return the advertised election priority
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.priority
    }

    /// Return the advertised operation
    #[must_use]
    pub const fn opcode(self) -> HsrpOpcode {
        self.opcode
    }

    /// Return the advertised role state
    #[must_use]
    pub const fn state(self) -> HsrpState {
        self.state
    }

    /// Return the fixed-width authentication field
    #[must_use]
    pub const fn authentication(self) -> [u8; 8] {
        self.authentication
    }
}

/// A bounded sequence of one typed `HSRPv1` advertisement
#[derive(Clone)]
pub struct HsrpAdvertisementProbe {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpAdvertisementProfile,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: [u8; FRAME_LEN],
}

impl fmt::Debug for HsrpAdvertisementProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpAdvertisementProbe")
            .field("source_mac", &self.source_mac)
            .field("source_ip", &self.source_ip)
            .field("profile", &self.profile)
            .field("repetitions", &self.repetitions)
            .field("interval", &self.interval)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl HsrpAdvertisementProbe {
    /// Build a finite typed advertisement sequence
    ///
    /// # Errors
    /// Rejects invalid source scope, more than eight sends, sub-millisecond intervals, schedules
    /// that cannot finish before the timeout, and wire-encoding failures
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        profile: HsrpAdvertisementProfile,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if source_ip == profile.virtual_ip || crate::validate_ipv4_target(source_ip).is_err() {
            return Err(HsrpProbeError::InvalidAddress);
        }
        if repetitions.get() > HSRP_ADVERTISEMENT_MAX_SENDS
            || interval < Duration::from_millis(10)
            || !interval.subsec_nanos().is_multiple_of(1_000_000)
        {
            return Err(HsrpProbeError::InvalidProfile);
        }
        let gaps = u32::from(repetitions.get().saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
            return Err(HsrpProbeError::InvalidSchedule);
        }
        let frame = encode_hsrp_profile(source_mac, source_ip, profile)?;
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

    /// Derive a finite Active-Hello maintenance profile from one decoded peer Hello
    ///
    /// # Errors
    /// Rejects a non-Hello peer, invalid timers or addresses, an excessive count, an impossible
    /// schedule, or encoding failures
    pub fn from_peer_hello(
        source_ip: Ipv4Addr,
        peer: &HsrpAdvertisement,
        authentication: [u8; 8],
        repetitions: NonZeroU8,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if peer.opcode() != HsrpOpcode::Hello {
            return Err(HsrpProbeError::InvalidPeerHello);
        }
        let profile = HsrpAdvertisementProfile::new(
            peer.virtual_ip(),
            peer.group(),
            peer.hello_seconds(),
            peer.hold_seconds(),
            255,
            HsrpOpcode::Hello,
            HsrpState::Active,
            authentication,
        )?;
        let source_mac = MacAddress::new([0, 0, 0x0c, 0x07, 0xac, peer.group()])
            .map_err(|_| HsrpProbeError::Encode)?;
        Self::new(
            source_mac,
            source_ip,
            profile,
            repetitions,
            Duration::from_secs(u64::from(peer.hello_seconds())),
            limits,
        )
    }

    /// Borrow the exact FCS-free advertisement
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frame
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Return the complete typed advertisement profile
    #[must_use]
    pub const fn profile(&self) -> HsrpAdvertisementProfile {
        self.profile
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

    /// Return the finite operation budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the typed advertisement sequence under its configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<HsrpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run the typed advertisement sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<HsrpReport, RunError> {
        let collected = collect_burst_until(
            link,
            self.frame(),
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_hsrp(frame, self.profile.group),
        )?;
        Ok(HsrpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

/// A priority-255 `HSRPv1` takeover sequence and bounded response window
#[derive(Clone)]
pub struct HsrpActiveProbe {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    virtual_ip: Ipv4Addr,
    group: u8,
    hello_seconds: u8,
    hold_seconds: u8,
    authentication: [u8; 8],
    limits: Limits,
    virtual_mac: MacAddress,
    frames: [[u8; FRAME_LEN]; HSRP_ACTIVE_SENDS as usize],
}

impl fmt::Debug for HsrpActiveProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpActiveProbe")
            .field("source_mac", &self.source_mac)
            .field("source_ip", &self.source_ip)
            .field("virtual_ip", &self.virtual_ip)
            .field("virtual_mac", &self.virtual_mac)
            .field("group", &self.group)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl HsrpActiveProbe {
    /// Build a maximum-priority Active-role claim for one `HSRPv1` group
    ///
    /// # Errors
    /// Rejects unusable or identical addresses and encoding failures
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        group: u8,
        authentication: [u8; 8],
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        Self::build(
            source_mac,
            source_ip,
            HsrpProfile {
                virtual_ip,
                group,
                hello_seconds: HSRP_DEFAULT_HELLO_SECONDS,
                hold_seconds: HSRP_DEFAULT_HOLD_SECONDS,
                authentication,
            },
            limits,
        )
    }

    /// Build a takeover sequence scoped from one decoded peer Hello
    ///
    /// Authentication remains explicit because passive reports deliberately do not retain its
    /// cleartext bytes. The peer's unauthenticated group, virtual address, and election timers are
    /// copied into the finite sequence so an assessment can target the observed profile exactly.
    ///
    /// # Errors
    /// Rejects non-Hello input, invalid timers, unusable addresses, or encoding failures
    pub fn from_peer_hello(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        peer: &HsrpAdvertisement,
        authentication: [u8; 8],
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if peer.opcode() != HsrpOpcode::Hello
            || peer.hello_seconds() == 0
            || peer.hold_seconds() <= peer.hello_seconds()
        {
            return Err(HsrpProbeError::InvalidPeerHello);
        }
        Self::build(
            source_mac,
            source_ip,
            HsrpProfile {
                virtual_ip: peer.virtual_ip(),
                group: peer.group(),
                hello_seconds: peer.hello_seconds(),
                hold_seconds: peer.hold_seconds(),
                authentication,
            },
            limits,
        )
    }

    fn build(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        profile: HsrpProfile,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        let HsrpProfile {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            authentication,
        } = profile;
        if source_ip == virtual_ip
            || crate::validate_ipv4_target(source_ip).is_err()
            || crate::validate_ipv4_target(virtual_ip).is_err()
        {
            return Err(HsrpProbeError::InvalidAddress);
        }
        let virtual_mac =
            MacAddress::new([0, 0, 0x0c, 0x07, 0xac, group]).map_err(|_| HsrpProbeError::Encode)?;
        let frames = [
            encode_hsrp(source_mac, source_ip, profile, HSRP_COUP)?,
            encode_hsrp(virtual_mac, source_ip, profile, HSRP_HELLO)?,
            encode_gratuitous_arp(virtual_mac, virtual_ip)?,
        ];
        Ok(Self {
            source_mac,
            source_ip,
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            authentication,
            limits,
            virtual_mac,
            frames,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the assigned IPv4 source used by the claim
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Return the claimed virtual IPv4 address
    #[must_use]
    pub const fn virtual_ip(&self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// Return the selected `HSRPv1` group
    #[must_use]
    pub const fn group(&self) -> u8 {
        self.group
    }

    /// Return the Hello interval encoded in both HSRP messages
    #[must_use]
    pub const fn hello_seconds(&self) -> u8 {
        self.hello_seconds
    }

    /// Return the hold interval encoded in both HSRP messages
    #[must_use]
    pub const fn hold_seconds(&self) -> u8 {
        self.hold_seconds
    }

    /// Return the canonical `HSRPv1` virtual MAC for the selected group
    #[must_use]
    pub const fn virtual_mac(&self) -> MacAddress {
        self.virtual_mac
    }

    /// Return the fixed maximum election priority
    #[must_use]
    pub const fn priority(&self) -> u8 {
        255
    }

    /// Return the exact eight-byte cleartext `HSRPv1` authentication field
    #[must_use]
    pub const fn authentication(&self) -> [u8; 8] {
        self.authentication
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free Coup frame used to open the helper session
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frames[0]
    }

    /// Borrow the exact Coup, Active Hello, and gratuitous ARP sequence
    #[must_use]
    pub const fn frames(&self) -> &[[u8; FRAME_LEN]; HSRP_ACTIVE_SENDS as usize] {
        &self.frames
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<HsrpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<HsrpReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(<[u8; FRAME_LEN]>::as_slice),
            HSRP_ACTIVE_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_hsrp(frame, self.group),
        )?;
        Ok(HsrpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn classify_hsrp(frame: l2_capture::CapturedFrame, group: u8) -> CollectAction<HsrpObservation> {
    wire::classify(frame.bytes(), Some(group)).map_or(CollectAction::Unmatched, |evidence| {
        CollectAction::Retain(HsrpObservation { frame, evidence })
    })
}

fn encode_hsrp(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpProfile,
    opcode: u8,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    let HsrpProfile {
        virtual_ip,
        group,
        hello_seconds,
        hold_seconds,
        authentication,
    } = profile;
    let (opcode, state) = if opcode == HSRP_COUP {
        (HsrpOpcode::Coup, HsrpState::Speak)
    } else {
        (HsrpOpcode::Hello, HsrpState::Active)
    };
    encode_hsrp_profile(
        source_mac,
        source_ip,
        HsrpAdvertisementProfile {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            priority: 255,
            opcode,
            state,
            authentication,
        },
    )
}

fn encode_hsrp_profile(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpAdvertisementProfile,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    let mut body = [0_u8; HSRP_BODY_LEN];
    // HSRPv1 starts with the protocol version followed by the opcode. Reversing these fields
    // still produces a checksummed datagram but changes the control message on the wire.
    body[..8].copy_from_slice(&[
        0,
        opcode_byte(profile.opcode),
        state_byte(profile.state),
        profile.hello_seconds,
        profile.hold_seconds,
        profile.priority,
        profile.group,
        0,
    ]);
    body[8..16].copy_from_slice(&profile.authentication);
    body[16..20].copy_from_slice(&profile.virtual_ip.octets());

    encode_ipv4_udp_array::<FRAME_LEN>(
        HSRP_DESTINATION_MAC,
        source_mac.bytes(),
        source_ip,
        HSRP_DESTINATION_IP,
        1,
        HSRP_PORT,
        HSRP_PORT,
        &body,
    )
    .ok_or(HsrpProbeError::Encode)
}

const fn opcode_byte(opcode: HsrpOpcode) -> u8 {
    match opcode {
        HsrpOpcode::Hello => HSRP_HELLO,
        HsrpOpcode::Coup => HSRP_COUP,
        HsrpOpcode::Resign => 2,
    }
}

const fn state_byte(state: HsrpState) -> u8 {
    match state {
        HsrpState::Initial => 0,
        HsrpState::Learn => 1,
        HsrpState::Listen => 2,
        HsrpState::Speak => HSRP_SPEAK_STATE,
        HsrpState::Standby => 8,
        HsrpState::Active => HSRP_ACTIVE_STATE,
    }
}

fn encode_gratuitous_arp(
    virtual_mac: MacAddress,
    virtual_ip: Ipv4Addr,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    // A broadcast ARP reply makes both sender and target name the virtual binding
    let payload = arp_reply_payload(virtual_mac.bytes(), virtual_ip, [0xff; 6], virtual_ip);
    encode_ethernet_array::<FRAME_LEN>(
        [0xff; 6],
        virtual_mac.bytes(),
        Vec::new(),
        FrameField::EtherType(ARP_ETHER_TYPE),
        &payload,
        20,
    )
    .ok_or(HsrpProbeError::Encode)
}
