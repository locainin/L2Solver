//! Strict `GLBPv1` IPv4 Hello observation and bounded unauthenticated election stimulus

use std::{fmt, net::Ipv4Addr, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_capture::CapturedFrame;
use l2_codecs::{GlbpAuthPosture, GlbpHello, decode_glbp_hello};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{MAX_OBSERVATIONS, collect_bounded, deadline_for},
};

pub use l2_codecs::GlbpGatewayState;

const DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x66];
const DESTINATION_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 102);
const PORT: u16 = 3222;
const GLBP_LEN: usize = 40;
const UDP_LEN: usize = 8 + GLBP_LEN;
const IPV4_LEN: usize = 20 + UDP_LEN;
const FRAME_LEN: usize = 14 + IPV4_LEN;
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
}

/// One strictly decoded peer Hello with packet-source scope
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpClaim {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    hello: GlbpHello,
}

impl GlbpClaim {
    /// Return the Ethernet source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the IPv4 source claim
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Borrow the redacted decoded Hello
    #[must_use]
    pub const fn hello(&self) -> &GlbpHello {
        &self.hello
    }
}

/// A packet-backed valid GLBP Hello observation
pub struct GlbpObservation {
    frame: CapturedFrame,
    claim: GlbpClaim,
}

impl fmt::Debug for GlbpObservation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("GlbpObservation")
            .field("claim", &self.claim)
            .field("captured_len", &self.frame.captured_len())
            .finish_non_exhaustive()
    }
}

impl GlbpObservation {
    /// Borrow the exact captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }

    /// Borrow the strictly decoded claim
    #[must_use]
    pub const fn claim(&self) -> &GlbpClaim {
        &self.claim
    }
}

/// Bounded GLBP observation or advertisement result
pub struct GlbpReport {
    observations: Vec<GlbpObservation>,
    malformed_packets: u32,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl fmt::Debug for GlbpReport {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("GlbpReport")
            .field("observations", &self.observations)
            .field("malformed_packets", &self.malformed_packets)
            .field("unmatched_packets", &self.unmatched_packets)
            .field("stop_reason", &self.summary.stop_reason())
            .finish_non_exhaustive()
    }
}

impl GlbpReport {
    /// Borrow valid packet-backed peer claims in capture order
    #[must_use]
    pub fn observations(&self) -> &[GlbpObservation] {
        &self.observations
    }

    /// Return the count of GLBP-shaped candidates that failed strict validation
    #[must_use]
    pub const fn malformed_packets(&self) -> u32 {
        self.malformed_packets
    }

    /// Return complete captured frames outside the selected GLBP profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow transport, receive-budget, loss, and termination accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

/// One receive-only `GLBPv1` IPv4 Hello window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlbpMonitor {
    group: Option<u16>,
    limits: Limits,
}

impl GlbpMonitor {
    /// Select one group or all groups under finite receive limits
    #[must_use]
    pub const fn new(group: Option<u16>, limits: Limits) -> Self {
        Self { group, limits }
    }

    /// Collect valid multicast Hellos without transmitting
    ///
    /// # Errors
    /// Returns allocation or deadline failures before collection begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<GlbpReport, RunError> {
        let mut malformed_packets = 0_u32;
        let collected = collect_bounded(
            link,
            self.limits,
            cancelled,
            deadline_for(self.limits)?,
            |frame| match classify(frame.bytes(), self.group) {
                Candidate::Claim(claim) => Some(GlbpObservation { frame, claim }),
                Candidate::Malformed => {
                    malformed_packets = malformed_packets.saturating_add(1);
                    None
                }
                Candidate::Unmatched => None,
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
        let frame = encode(source_mac, source_ip, profile)?;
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
        let mut malformed_packets = 0_u32;
        let collected = crate::session::collect_burst_until(
            link,
            &self.frame,
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline_for(self.limits)?,
            MAX_OBSERVATIONS,
            |frame, _| match classify(frame.bytes(), Some(self.profile.group)) {
                Candidate::Claim(claim)
                    if claim.source_mac != self.source_mac && claim.source_ip != self.source_ip =>
                {
                    crate::session::CollectAction::Retain(GlbpObservation { frame, claim })
                }
                Candidate::Claim(_) | Candidate::Unmatched => {
                    crate::session::CollectAction::Unmatched
                }
                Candidate::Malformed => {
                    malformed_packets = malformed_packets.saturating_add(1);
                    crate::session::CollectAction::Ignore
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

enum Candidate {
    Claim(GlbpClaim),
    Malformed,
    Unmatched,
}

fn classify(bytes: &[u8], selected_group: Option<u16>) -> Candidate {
    let Ok(frame) = l2_core::decode(bytes) else {
        return Candidate::Unmatched;
    };
    if frame.field != FrameField::EtherType(0x0800)
        || !frame.vlan_tags.is_empty()
        || frame.destination != DESTINATION_MAC
    {
        return Candidate::Unmatched;
    }
    decode_claim(&frame, selected_group).map_or(Candidate::Malformed, Candidate::Claim)
}

fn decode_claim(frame: &EthernetFrame<'_>, selected_group: Option<u16>) -> Option<GlbpClaim> {
    let source_mac = MacAddress::new(frame.source).ok()?;
    // Parse IPv4 once and reject fragmented or reserved-flag datagrams directly
    let ip = Ipv4Packet::new_checked(frame.payload).ok()?;
    if ip.version() != 4
        || ip.hop_limit() != 255
        || ip.next_header() != IpProtocol::Udp
        || ip.dst_addr() != DESTINATION_IP
        || ip.more_frags()
        || ip.frag_offset() != 0
        || frame.payload.get(6).is_none_or(|flags| flags & 0x80 != 0)
        || !ip.verify_checksum()
        || crate::validate_ipv4_target(ip.src_addr()).is_err()
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.src_port() != PORT
        || udp.dst_port() != PORT
        || usize::from(udp.len()) != ip.payload().len()
        || udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        )
    {
        return None;
    }
    let hello = decode_glbp_hello(udp.payload()).ok()?;
    if selected_group.is_some_and(|group| hello.group != group) {
        return None;
    }
    Some(GlbpClaim {
        source_mac,
        source_ip: ip.src_addr(),
        hello,
    })
}

fn encode(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: GlbpProfile,
) -> Result<[u8; FRAME_LEN], GlbpProbeError> {
    let glbp = encode_glbp(source_mac, profile);
    crate::wire::encode_ipv4_udp_array::<FRAME_LEN>(
        DESTINATION_MAC,
        source_mac.bytes(),
        source_ip,
        DESTINATION_IP,
        255,
        PORT,
        PORT,
        &glbp,
    )
    .ok_or(GlbpProbeError::Encode)
}

fn encode_glbp(source_mac: MacAddress, profile: GlbpProfile) -> [u8; GLBP_LEN] {
    let mut glbp = [0_u8; GLBP_LEN];
    let [group_high, group_low] = profile.group.to_be_bytes();
    let [m0, m1, m2, m3, m4, m5] = source_mac.bytes();
    glbp[..12].copy_from_slice(&[1, 0, group_high, group_low, 0, 0, m0, m1, m2, m3, m4, m5]);
    let [h0, h1, h2, h3] = profile.hello_millis.to_be_bytes();
    let [d0, d1, d2, d3] = profile.hold_millis.to_be_bytes();
    let [r0, r1] = profile.redirect_seconds.to_be_bytes();
    let [f0, f1] = profile.forwarder_timeout_seconds.to_be_bytes();
    let [a, b, c, d] = profile.virtual_ip.octets();
    glbp[12..].copy_from_slice(&[
        1,
        28,
        0,
        profile.state.wire(),
        0,
        profile.priority,
        0,
        0,
        h0,
        h1,
        h2,
        h3,
        d0,
        d1,
        d2,
        d3,
        r0,
        r1,
        f0,
        f1,
        0,
        0,
        1,
        4,
        a,
        b,
        c,
        d,
    ]);
    glbp
}
