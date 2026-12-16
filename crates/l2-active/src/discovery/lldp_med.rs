//! Bounded typed LLDP-MED network-policy assessment

use std::{
    fmt,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_codecs::{LldpFrame, Tlv, Validity};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, deadline_for, run_burst_until},
};

use super::{
    DiscoveryObservation, DiscoveryProtocol, DiscoveryReport, decode,
    lldp_wire::{LLDP_DESTINATION, LldpWireError, encode_lldp_frame},
};

/// Hard ceiling for one finite LLDP-MED refresh assessment
pub const LLDP_MED_MAX_SENDS: u8 = 8;
const TIA_OUI: [u8; 3] = [0, 0x12, 0xbb];
const MED_CAPABILITIES_SUBTYPE: u8 = 1;
const MED_NETWORK_POLICY_SUBTYPE: u8 = 2;
const MED_CAPABILITIES_AND_POLICY: u16 = 3;
const MED_NETWORK_DEVICE_CLASS: u8 = 4;
const MAX_PORT_ID: usize = 64;

/// LLDP-MED application selected for one network-policy claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LldpMedApplication {
    /// Voice media application
    Voice,
    /// Voice signaling application
    VoiceSignaling,
}

impl LldpMedApplication {
    const fn wire(self) -> u8 {
        match self {
            Self::Voice => 1,
            Self::VoiceSignaling => 2,
        }
    }
}

/// A typed LLDP-MED network policy and lifecycle could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum LldpMedError {
    /// Port identifiers must be short printable ASCII values
    InvalidPort,
    /// LLDP-MED refresh assessments require a nonzero TTL
    InvalidTtl,
    /// Tagged policies require an ordinary VLAN identifier
    InvalidVlan,
    /// IEEE 802.1p priority occupies three bits
    InvalidPriority,
    /// `DiffServ` code point occupies six bits
    InvalidDscp,
    /// Refresh assessments require two through eight advertisements
    InvalidSendCount,
    /// The complete refresh schedule does not fit the admitted timeout
    InvalidRefreshWindow,
    /// The LLDP codec rejected the typed data unit
    LldpEncode(l2_codecs::EncodeError),
    /// The Ethernet encoder rejected the complete frame
    EthernetEncode(l2_core::EncodeError),
}

impl fmt::Display for LldpMedError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPort => output.write_str(
                "LLDP-MED port identifiers must contain 1 through 64 printable ASCII bytes",
            ),
            Self::InvalidTtl => output.write_str("LLDP-MED refresh requires a nonzero TTL"),
            Self::InvalidVlan => {
                output.write_str("LLDP-MED network-policy VLAN must be 1 through 4094")
            }
            Self::InvalidPriority => output.write_str("LLDP-MED L2 priority must be 0 through 7"),
            Self::InvalidDscp => output.write_str("LLDP-MED DSCP must be 0 through 63"),
            Self::InvalidSendCount => write!(
                output,
                "LLDP-MED refresh requires 2 through {LLDP_MED_MAX_SENDS} advertisements",
            ),
            Self::InvalidRefreshWindow => output
                .write_str("LLDP-MED refresh schedule must finish before the admitted timeout"),
            Self::LldpEncode(error) => write!(output, "cannot encode LLDP-MED data unit: {error}"),
            Self::EthernetEncode(error) => write!(output, "cannot encode LLDP-MED frame: {error}"),
        }
    }
}

impl std::error::Error for LldpMedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LldpEncode(error) => Some(error),
            Self::EthernetEncode(error) => Some(error),
            Self::InvalidPort
            | Self::InvalidTtl
            | Self::InvalidVlan
            | Self::InvalidPriority
            | Self::InvalidDscp
            | Self::InvalidSendCount
            | Self::InvalidRefreshWindow => None,
        }
    }
}

/// Validated fields for one LLDP-MED voice network-policy advertisement
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LldpMedProfile {
    port_id: Vec<u8>,
    ttl_seconds: u16,
    application: LldpMedApplication,
    tagged: bool,
    vlan: u16,
    priority: u8,
    dscp: u8,
}

impl LldpMedProfile {
    /// Construct one typed network-policy profile
    ///
    /// # Errors
    /// Rejects invalid identifiers, TTL, VLAN, priority, or DSCP values
    pub fn new(
        port_id: &[u8],
        ttl_seconds: u16,
        application: LldpMedApplication,
        tagged: bool,
        vlan: u16,
        priority: u8,
        dscp: u8,
    ) -> Result<Self, LldpMedError> {
        if port_id.is_empty()
            || port_id.len() > MAX_PORT_ID
            || !port_id
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            return Err(LldpMedError::InvalidPort);
        }
        if ttl_seconds == 0 {
            return Err(LldpMedError::InvalidTtl);
        }
        if !(1..=4094).contains(&vlan) {
            return Err(LldpMedError::InvalidVlan);
        }
        if priority > 7 {
            return Err(LldpMedError::InvalidPriority);
        }
        if dscp > 63 {
            return Err(LldpMedError::InvalidDscp);
        }
        Ok(Self {
            port_id: port_id.to_vec(),
            ttl_seconds,
            application,
            tagged,
            vlan,
            priority,
            dscp,
        })
    }

    /// Borrow the printable port identifier
    #[must_use]
    pub fn port_id(&self) -> &[u8] {
        &self.port_id
    }

    /// Return the advertised lifetime
    #[must_use]
    pub const fn ttl_seconds(&self) -> u16 {
        self.ttl_seconds
    }

    /// Return the selected MED application
    #[must_use]
    pub const fn application(&self) -> LldpMedApplication {
        self.application
    }

    /// Return whether the policy requests tagged traffic
    #[must_use]
    pub const fn tagged(&self) -> bool {
        self.tagged
    }

    /// Return the advertised VLAN identifier
    #[must_use]
    pub const fn vlan(&self) -> u16 {
        self.vlan
    }

    /// Return the advertised IEEE 802.1p priority
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.priority
    }

    /// Return the advertised `DiffServ` code point
    #[must_use]
    pub const fn dscp(&self) -> u8 {
        self.dscp
    }
}

/// Outcome of the bounded LLDP-MED peer-response window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LldpMedAssessmentStatus {
    /// A nonlocal peer advertised LLDP-MED network-policy capability
    PeerMedObserved,
    /// LLDP traffic was observed, but no correlated MED peer was identified
    LldpActivityObserved,
    /// No qualifying LLDP activity was observed
    Inconclusive,
}

/// Packet-backed result of one finite LLDP-MED policy assessment
#[derive(Debug)]
pub struct LldpMedReport {
    discovery: DiscoveryReport,
    peer_responses: usize,
}

impl LldpMedReport {
    /// Classify packet evidence without treating transmission as endpoint acceptance
    #[must_use]
    pub fn status(&self) -> LldpMedAssessmentStatus {
        if self.peer_responses != 0 {
            LldpMedAssessmentStatus::PeerMedObserved
        } else if self.discovery.observations().is_empty() {
            LldpMedAssessmentStatus::Inconclusive
        } else {
            LldpMedAssessmentStatus::LldpActivityObserved
        }
    }

    /// Return the number of correlated peer advertisements retained
    #[must_use]
    pub const fn peer_responses(&self) -> usize {
        self.peer_responses
    }

    /// Borrow complete discovery evidence and transport accounting
    #[must_use]
    pub const fn discovery(&self) -> &DiscoveryReport {
        &self.discovery
    }
}

/// A finite LLDP-MED policy advertisement and peer-response window
#[derive(Clone, Debug)]
pub struct LldpMedProbe {
    source_mac: MacAddress,
    profile: LldpMedProfile,
    send_count: u8,
    interval: Duration,
    limits: Limits,
    frame: Vec<u8>,
}

impl LldpMedProbe {
    /// Prepare a finite refresh schedule derived from the selected TTL
    ///
    /// The refresh interval is one quarter of the advertised TTL, matching
    /// common LLDP lifecycle behavior, with a one-second minimum.
    ///
    /// # Errors
    /// Rejects invalid counts, schedules that exceed the timeout, or encoding failures
    pub fn new(
        source_mac: MacAddress,
        profile: LldpMedProfile,
        send_count: u8,
        limits: Limits,
    ) -> Result<Self, LldpMedError> {
        if !(2..=LLDP_MED_MAX_SENDS).contains(&send_count) {
            return Err(LldpMedError::InvalidSendCount);
        }
        let interval = Duration::from_secs(u64::from((profile.ttl_seconds / 4).max(1)));
        let gaps = u32::from(send_count.saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
            return Err(LldpMedError::InvalidRefreshWindow);
        }
        let frame = encode_frame(source_mac, &profile)?;
        Ok(Self {
            source_mac,
            profile,
            send_count,
            interval,
            limits,
            frame,
        })
    }

    /// Return the selected source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the typed LLDP-MED profile
    #[must_use]
    pub const fn profile(&self) -> &LldpMedProfile {
        &self.profile
    }

    /// Return the exact finite advertisement count
    #[must_use]
    pub const fn send_count(&self) -> u8 {
        self.send_count
    }

    /// Return the TTL-derived refresh interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return admitted operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the complete FCS-free LLDP-MED frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation, transport, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<LldpMedReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under one shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, transport, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<LldpMedReport, RunError> {
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(MAX_OBSERVATIONS)
            .map_err(|_| RunError::Allocation)?;
        let mut unmatched_packets = 0_u32;
        let mut peer_responses = 0_usize;
        let repetitions = NonZeroU8::new(self.send_count).unwrap_or(NonZeroU8::MIN);
        let summary = run_burst_until(
            link,
            self.frame(),
            repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            |frame| {
                let (decoded, correlated) =
                    decode::decode_with_lldp(frame.bytes(), |source, destination, lldp| {
                        destination == LLDP_DESTINATION
                            && source != self.source_mac.bytes()
                            && is_med_peer_lldp(lldp)
                    });
                let correlated = correlated.unwrap_or(false);
                // Retain only LLDP evidence so unrelated CDP frames cannot report LLDP activity
                match decoded {
                    Some(decoded) if decoded.protocol == DiscoveryProtocol::Lldp => {
                        observations.push(DiscoveryObservation::new(frame, decoded));
                    }
                    _ => unmatched_packets = unmatched_packets.saturating_add(1),
                }
                peer_responses = peer_responses.saturating_add(usize::from(correlated));
                correlated || observations.len() == MAX_OBSERVATIONS
            },
        )?;
        Ok(LldpMedReport {
            discovery: DiscoveryReport {
                summary,
                observations,
                unmatched_packets,
            },
            peer_responses,
        })
    }
}

fn encode_frame(source_mac: MacAddress, profile: &LldpMedProfile) -> Result<Vec<u8>, LldpMedError> {
    let med_capabilities = [
        TIA_OUI[0],
        TIA_OUI[1],
        TIA_OUI[2],
        MED_CAPABILITIES_SUBTYPE,
        MED_CAPABILITIES_AND_POLICY.to_be_bytes()[0],
        MED_CAPABILITIES_AND_POLICY.to_be_bytes()[1],
        MED_NETWORK_DEVICE_CLASS,
    ];
    let policy = (u32::from(profile.tagged) << 22)
        | (u32::from(profile.vlan) << 9)
        | (u32::from(profile.priority) << 6)
        | u32::from(profile.dscp);
    let policy_bytes = policy.to_be_bytes();
    let med_policy = [
        TIA_OUI[0],
        TIA_OUI[1],
        TIA_OUI[2],
        MED_NETWORK_POLICY_SUBTYPE,
        profile.application.wire(),
        policy_bytes[1],
        policy_bytes[2],
        policy_bytes[3],
    ];
    encode_lldp_frame(
        source_mac,
        &profile.port_id,
        profile.ttl_seconds,
        &[
            Tlv {
                kind: 127,
                value: &med_capabilities,
                offset: 0,
            },
            Tlv {
                kind: 127,
                value: &med_policy,
                offset: 0,
            },
        ],
    )
    .map_err(|error| match error {
        LldpWireError::Lldp(inner) => LldpMedError::LldpEncode(inner),
        LldpWireError::Ethernet(inner) => LldpMedError::EthernetEncode(inner),
    })
}

fn is_med_peer_lldp(decoded: &LldpFrame<'_>) -> bool {
    decoded.validity == Validity::Valid
        && decoded.tlvs.iter().any(|tlv| {
            tlv.kind == 127
                && tlv.value.len() == 7
                && tlv.value.get(..4)
                    == Some(
                        [TIA_OUI[0], TIA_OUI[1], TIA_OUI[2], MED_CAPABILITIES_SUBTYPE].as_slice(),
                    )
                && tlv.value.get(4..6).is_some_and(|value| {
                    <[u8; 2]>::try_from(value)
                        .is_ok_and(|capabilities| u16::from_be_bytes(capabilities) & 2 != 0)
                })
                && tlv
                    .value
                    .get(6)
                    .is_some_and(|class| (1..=4).contains(class))
        })
}
