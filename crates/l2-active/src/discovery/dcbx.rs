//! Bounded IEEE DCBX advertisement and peer-posture assessment
//!
//! The organizational TLV layouts follow IEEE 802.1Q Annex D as independently
//! decoded by Wireshark `packet-lldp.c` at commit
//! `c26995a9f4a2df22aabf2cebacfbd5bb927eb064`.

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

/// Hard ceiling for one finite DCBX refresh assessment
pub const DCBX_MAX_SENDS: u8 = 8;
/// Hard ceiling for application-priority entries in one assessment
pub const DCBX_MAX_APPLICATIONS: usize = 16;

const IEEE_8021_OUI: [u8; 3] = [0, 0x80, 0xc2];
const ETS_CONFIGURATION_SUBTYPE: u8 = 9;
const PFC_CONFIGURATION_SUBTYPE: u8 = 11;
const APPLICATION_PRIORITY_SUBTYPE: u8 = 12;
const MAX_PORT_ID: usize = 64;

/// Transmission-selection algorithm for one DCBX traffic class
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DcbxTsa {
    /// Strict-priority scheduling
    Strict,
    /// Credit-based shaping
    CreditBasedShaper,
    /// Enhanced Transmission Selection
    EnhancedTransmissionSelection,
    /// Vendor-specific algorithm value defined by IEEE DCBX
    VendorSpecific,
}

impl DcbxTsa {
    const fn wire(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::CreditBasedShaper => 1,
            Self::EnhancedTransmissionSelection => 2,
            Self::VendorSpecific => u8::MAX,
        }
    }

    const fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Strict),
            1 => Some(Self::CreditBasedShaper),
            2 => Some(Self::EnhancedTransmissionSelection),
            u8::MAX => Some(Self::VendorSpecific),
            _ => None,
        }
    }
}

/// IEEE DCBX application selector
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DcbxApplicationSelector {
    /// Default application or `EtherType`
    EtherType,
    /// TCP or SCTP destination port
    TcpOrSctp,
    /// UDP or DCCP destination port
    UdpOrDccp,
    /// Port shared by TCP/SCTP and UDP/DCCP
    AnyTransportPort,
}

impl DcbxApplicationSelector {
    const fn wire(self) -> u8 {
        match self {
            Self::EtherType => 1,
            Self::TcpOrSctp => 2,
            Self::UdpOrDccp => 3,
            Self::AnyTransportPort => 4,
        }
    }

    const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::EtherType),
            2 => Some(Self::TcpOrSctp),
            3 => Some(Self::UdpOrDccp),
            4 => Some(Self::AnyTransportPort),
            _ => None,
        }
    }
}

/// One typed DCBX application-priority entry
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DcbxApplication {
    priority: u8,
    selector: DcbxApplicationSelector,
    protocol: u16,
}

impl DcbxApplication {
    /// Construct one application-priority entry
    ///
    /// # Errors
    /// Rejects priorities outside the three-bit field or a zero transport-port identifier
    pub const fn new(
        priority: u8,
        selector: DcbxApplicationSelector,
        protocol: u16,
    ) -> Result<Self, DcbxError> {
        if priority > 7 {
            return Err(DcbxError::InvalidPriority);
        }
        if protocol == 0 && !matches!(selector, DcbxApplicationSelector::EtherType) {
            return Err(DcbxError::InvalidApplication);
        }
        Ok(Self {
            priority,
            selector,
            protocol,
        })
    }

    /// Return the selected IEEE 802.1p priority
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.priority
    }

    /// Return the application selector
    #[must_use]
    pub const fn selector(self) -> DcbxApplicationSelector {
        self.selector
    }

    /// Return the selected `EtherType` or transport port
    #[must_use]
    pub const fn protocol(self) -> u16 {
        self.protocol
    }
}

/// Typed ETS configuration carried by the DCBX assessment
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DcbxEts {
    willing: bool,
    credit_based_shaper: bool,
    max_traffic_classes: u8,
    priority_to_class: [u8; 8],
    class_bandwidth: [u8; 8],
    algorithms: [DcbxTsa; 8],
}

impl DcbxEts {
    /// Construct one complete ETS configuration
    ///
    /// # Errors
    /// Rejects invalid class counts/mappings or a bandwidth table that does not total 100
    pub fn new(
        willing: bool,
        credit_based_shaper: bool,
        max_traffic_classes: u8,
        priority_to_class: [u8; 8],
        class_bandwidth: [u8; 8],
        algorithms: [DcbxTsa; 8],
    ) -> Result<Self, DcbxError> {
        if !(1..=8).contains(&max_traffic_classes)
            || priority_to_class
                .iter()
                .any(|class| *class >= max_traffic_classes)
            || class_bandwidth.iter().any(|share| *share > 100)
            || class_bandwidth
                .iter()
                .map(|share| u16::from(*share))
                .sum::<u16>()
                != 100
        {
            return Err(DcbxError::InvalidEts);
        }
        Ok(Self {
            willing,
            credit_based_shaper,
            max_traffic_classes,
            priority_to_class,
            class_bandwidth,
            algorithms,
        })
    }

    /// Return whether the peer may select the operational ETS configuration
    #[must_use]
    pub const fn willing(&self) -> bool {
        self.willing
    }

    /// Return whether credit-based shaping is supported
    #[must_use]
    pub const fn credit_based_shaper(&self) -> bool {
        self.credit_based_shaper
    }

    /// Return the maximum supported traffic-class count
    #[must_use]
    pub const fn max_traffic_classes(&self) -> u8 {
        self.max_traffic_classes
    }

    /// Return priority-to-class assignments for priorities zero through seven
    #[must_use]
    pub const fn priority_to_class(&self) -> &[u8; 8] {
        &self.priority_to_class
    }

    /// Return bandwidth percentages for traffic classes zero through seven
    #[must_use]
    pub const fn class_bandwidth(&self) -> &[u8; 8] {
        &self.class_bandwidth
    }

    /// Return transmission-selection algorithms for traffic classes zero through seven
    #[must_use]
    pub const fn algorithms(&self) -> &[DcbxTsa; 8] {
        &self.algorithms
    }
}

/// Typed Priority Flow Control configuration
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DcbxPfc {
    willing: bool,
    macsec_bypass_capable: bool,
    max_traffic_classes: u8,
    enabled_priorities: u8,
}

impl DcbxPfc {
    /// Construct an explicit PFC posture
    ///
    /// `enabled_priorities` is an explicit bit mask; no lossless priority is enabled implicitly
    ///
    /// # Errors
    /// Rejects traffic-class counts outside one through eight
    pub const fn new(
        willing: bool,
        macsec_bypass_capable: bool,
        max_traffic_classes: u8,
        enabled_priorities: u8,
    ) -> Result<Self, DcbxError> {
        if max_traffic_classes == 0 || max_traffic_classes > 8 {
            return Err(DcbxError::InvalidPfc);
        }
        Ok(Self {
            willing,
            macsec_bypass_capable,
            max_traffic_classes,
            enabled_priorities,
        })
    }

    /// Return whether the peer may select the operational PFC configuration
    #[must_use]
    pub const fn willing(self) -> bool {
        self.willing
    }

    /// Return whether `MACsec` bypass is advertised
    #[must_use]
    pub const fn macsec_bypass_capable(self) -> bool {
        self.macsec_bypass_capable
    }

    /// Return the maximum supported traffic-class count
    #[must_use]
    pub const fn max_traffic_classes(self) -> u8 {
        self.max_traffic_classes
    }

    /// Return the explicit priority-enable bit mask
    #[must_use]
    pub const fn enabled_priorities(self) -> u8 {
        self.enabled_priorities
    }
}

/// A bounded DCBX assessment could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DcbxError {
    /// Port identifiers must be bounded printable ASCII
    InvalidPort,
    /// DCBX refresh requires a nonzero TTL
    InvalidTtl,
    /// ETS fields are inconsistent or outside their wire bounds
    InvalidEts,
    /// PFC fields are inconsistent or outside their wire bounds
    InvalidPfc,
    /// Application priority occupies three bits
    InvalidPriority,
    /// Application selector/protocol values are not usable
    InvalidApplication,
    /// Application entries are empty, duplicated, or exceed the local bound
    InvalidApplications,
    /// A refresh requires two through eight advertisements
    InvalidSendCount,
    /// The complete refresh schedule does not fit the admitted timeout
    InvalidRefreshWindow,
    /// The LLDP codec rejected the typed data unit
    LldpEncode(l2_codecs::EncodeError),
    /// The Ethernet encoder rejected the complete frame
    EthernetEncode(l2_core::EncodeError),
}

impl fmt::Display for DcbxError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPort => output
                .write_str("DCBX port identifiers must contain 1 through 64 printable ASCII bytes"),
            Self::InvalidTtl => output.write_str("DCBX refresh requires a nonzero TTL"),
            Self::InvalidEts => output.write_str(
                "DCBX ETS requires 1 through 8 classes, valid mappings, and 100 percent bandwidth",
            ),
            Self::InvalidPfc => output.write_str("DCBX PFC requires 1 through 8 traffic classes"),
            Self::InvalidPriority => output.write_str("DCBX priority must be 0 through 7"),
            Self::InvalidApplication => {
                output.write_str("DCBX transport application protocol identifiers must be nonzero")
            }
            Self::InvalidApplications => write!(
                output,
                "DCBX requires 1 through {DCBX_MAX_APPLICATIONS} unique application entries",
            ),
            Self::InvalidSendCount => write!(
                output,
                "DCBX refresh requires 2 through {DCBX_MAX_SENDS} advertisements",
            ),
            Self::InvalidRefreshWindow => {
                output.write_str("DCBX refresh schedule must finish before the admitted timeout")
            }
            Self::LldpEncode(error) => write!(output, "cannot encode DCBX LLDPDU: {error}"),
            Self::EthernetEncode(error) => write!(output, "cannot encode DCBX frame: {error}"),
        }
    }
}

impl std::error::Error for DcbxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LldpEncode(error) => Some(error),
            Self::EthernetEncode(error) => Some(error),
            Self::InvalidPort
            | Self::InvalidTtl
            | Self::InvalidEts
            | Self::InvalidPfc
            | Self::InvalidPriority
            | Self::InvalidApplication
            | Self::InvalidApplications
            | Self::InvalidSendCount
            | Self::InvalidRefreshWindow => None,
        }
    }
}

/// Complete typed DCBX configuration advertised by one assessment
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DcbxProfile {
    port_id: Vec<u8>,
    ttl_seconds: u16,
    ets: DcbxEts,
    pfc: DcbxPfc,
    applications: Vec<DcbxApplication>,
}

impl DcbxProfile {
    /// Construct one bounded typed DCBX profile
    ///
    /// # Errors
    /// Rejects invalid identifiers, TTLs, duplicate applications, or oversized lists
    pub fn new(
        port_id: &[u8],
        ttl_seconds: u16,
        ets: DcbxEts,
        pfc: DcbxPfc,
        mut applications: Vec<DcbxApplication>,
    ) -> Result<Self, DcbxError> {
        if port_id.is_empty()
            || port_id.len() > MAX_PORT_ID
            || !port_id
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            return Err(DcbxError::InvalidPort);
        }
        if ttl_seconds == 0 {
            return Err(DcbxError::InvalidTtl);
        }
        if applications.is_empty() || applications.len() > DCBX_MAX_APPLICATIONS {
            return Err(DcbxError::InvalidApplications);
        }
        applications.sort_unstable();
        if applications
            .windows(2)
            .any(|pair| matches!(pair, [left, right] if left == right))
        {
            return Err(DcbxError::InvalidApplications);
        }
        Ok(Self {
            port_id: port_id.to_vec(),
            ttl_seconds,
            ets,
            pfc,
            applications,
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

    /// Borrow the ETS configuration
    #[must_use]
    pub const fn ets(&self) -> &DcbxEts {
        &self.ets
    }

    /// Return the PFC configuration
    #[must_use]
    pub const fn pfc(&self) -> DcbxPfc {
        self.pfc
    }

    /// Borrow the sorted application-priority entries
    #[must_use]
    pub fn applications(&self) -> &[DcbxApplication] {
        &self.applications
    }
}

/// Packet-backed DCBX peer comparison
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DcbxAssessmentStatus {
    /// A peer advertised the exact selected DCBX posture
    PeerMatched,
    /// A peer advertised a different complete DCBX posture
    PeerMismatch,
    /// LLDP activity was observed without a complete DCBX posture
    LldpActivityObserved,
    /// No qualifying LLDP activity was observed
    Inconclusive,
}

/// Result of one finite DCBX refresh and peer-response window
#[derive(Debug)]
pub struct DcbxReport {
    discovery: DiscoveryReport,
    matched_peers: usize,
    mismatched_peers: usize,
}

impl DcbxReport {
    /// Classify packet evidence without inferring switch `QoS` changes
    #[must_use]
    pub fn status(&self) -> DcbxAssessmentStatus {
        if self.mismatched_peers != 0 {
            DcbxAssessmentStatus::PeerMismatch
        } else if self.matched_peers != 0 {
            DcbxAssessmentStatus::PeerMatched
        } else if self.discovery.observations().is_empty() {
            DcbxAssessmentStatus::Inconclusive
        } else {
            DcbxAssessmentStatus::LldpActivityObserved
        }
    }

    /// Return exact-profile peer count
    #[must_use]
    pub const fn matched_peers(&self) -> usize {
        self.matched_peers
    }

    /// Return complete but contradictory peer-profile count
    #[must_use]
    pub const fn mismatched_peers(&self) -> usize {
        self.mismatched_peers
    }

    /// Borrow complete LLDP evidence and transport accounting
    #[must_use]
    pub const fn discovery(&self) -> &DiscoveryReport {
        &self.discovery
    }

    /// Return the assessment evidence boundary
    #[must_use]
    pub const fn limitation() -> &'static str {
        "DCBX advertisements and peer claims do not prove operational ETS, PFC, lossless, or QoS state"
    }
}

/// Finite DCBX advertisement and peer-posture assessment
#[derive(Clone, Debug)]
pub struct DcbxProbe {
    source_mac: MacAddress,
    profile: DcbxProfile,
    send_count: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
struct DcbxPeerIdentity {
    chassis_id: Vec<u8>,
    port_id: Vec<u8>,
}

#[derive(Debug)]
struct DecodedDcbxPeer {
    identity: DcbxPeerIdentity,
    ets: DcbxEts,
    pfc: DcbxPfc,
    applications: Vec<DcbxApplication>,
}

#[derive(Debug)]
struct DcbxPeerEvidence {
    identity: DcbxPeerIdentity,
    mismatched: bool,
}

impl DcbxProbe {
    /// Prepare a finite refresh schedule derived from the selected TTL
    ///
    /// # Errors
    /// Rejects invalid counts, schedules that exceed the timeout, or encoding failures
    pub fn new(
        source_mac: MacAddress,
        profile: DcbxProfile,
        send_count: u8,
        limits: Limits,
    ) -> Result<Self, DcbxError> {
        if !(2..=DCBX_MAX_SENDS).contains(&send_count) {
            return Err(DcbxError::InvalidSendCount);
        }
        let interval = Duration::from_secs(u64::from((profile.ttl_seconds / 4).max(1)));
        let gaps = u32::from(send_count.saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
            return Err(DcbxError::InvalidRefreshWindow);
        }
        let frame = encode_frame(source_mac, &profile)?;
        let send_count = NonZeroU8::new(send_count).ok_or(DcbxError::InvalidSendCount)?;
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

    /// Borrow the exact advertised DCBX profile
    #[must_use]
    pub const fn profile(&self) -> &DcbxProfile {
        &self.profile
    }

    /// Return the exact finite advertisement count
    #[must_use]
    pub const fn send_count(&self) -> u8 {
        self.send_count.get()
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

    /// Borrow the complete FCS-free LLDP/DCBX frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Execute the bounded DCBX assessment
    ///
    /// # Errors
    /// Returns an allocation, transport, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DcbxReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Execute under one shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, transport, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DcbxReport, RunError> {
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(MAX_OBSERVATIONS)
            .map_err(|_| RunError::Allocation)?;
        let mut peers: Vec<DcbxPeerEvidence> = Vec::new();
        peers
            .try_reserve_exact(2)
            .map_err(|_| RunError::Allocation)?;
        let mut unmatched_packets = 0_u32;
        let summary = run_burst_until(
            link,
            self.frame(),
            self.send_count,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            |frame| {
                let (decoded, peer) =
                    decode::decode_with_lldp(frame.bytes(), |source, destination, lldp| {
                        (destination == LLDP_DESTINATION && source != self.source_mac.bytes())
                            .then(|| decode_peer_lldp(lldp))
                            .flatten()
                    });
                if let Some(peer) = peer.flatten() {
                    // Match only DCBX QoS settings so ordinary peers with distinct port IDs or TTLs match
                    let mismatched = peer.ets != self.profile.ets
                        || peer.pfc != self.profile.pfc
                        || peer.applications != self.profile.applications;
                    if let Some(evidence) = peers
                        .iter_mut()
                        .find(|evidence| evidence.identity == peer.identity)
                    {
                        // Once a peer contradicts the selected profile, later refreshes cannot
                        // erase that packet-backed mismatch
                        evidence.mismatched |= mismatched;
                    } else {
                        peers.push(DcbxPeerEvidence {
                            identity: peer.identity,
                            mismatched,
                        });
                    }
                }
                // Retain only LLDP evidence so unrelated CDP frames cannot report LLDP activity
                match decoded {
                    Some(decoded) if decoded.protocol == DiscoveryProtocol::Lldp => {
                        observations.push(DiscoveryObservation::new(frame, decoded));
                    }
                    _ => unmatched_packets = unmatched_packets.saturating_add(1),
                }
                peers.len() >= 2 || observations.len() == MAX_OBSERVATIONS
            },
        )?;
        let mismatched_peers = peers.iter().filter(|peer| peer.mismatched).count();
        let matched_peers = peers.len().saturating_sub(mismatched_peers);
        Ok(DcbxReport {
            discovery: DiscoveryReport {
                summary,
                observations,
                unmatched_packets,
            },
            matched_peers,
            mismatched_peers,
        })
    }
}

fn encode_frame(source_mac: MacAddress, profile: &DcbxProfile) -> Result<Vec<u8>, DcbxError> {
    let ets = encode_ets(&profile.ets);
    let pfc = encode_pfc(profile.pfc);
    let applications = encode_applications(&profile.applications);
    encode_lldp_frame(
        source_mac,
        &profile.port_id,
        profile.ttl_seconds,
        &[
            Tlv {
                kind: 127,
                value: &ets,
                offset: 0,
            },
            Tlv {
                kind: 127,
                value: &pfc,
                offset: 0,
            },
            Tlv {
                kind: 127,
                value: &applications,
                offset: 0,
            },
        ],
    )
    .map_err(|error| match error {
        LldpWireError::Lldp(inner) => DcbxError::LldpEncode(inner),
        LldpWireError::Ethernet(inner) => DcbxError::EthernetEncode(inner),
    })
}

fn encode_ets(ets: &DcbxEts) -> [u8; 25] {
    let mut value = [0_u8; 25];
    value[..3].copy_from_slice(&IEEE_8021_OUI);
    value[3] = ETS_CONFIGURATION_SUBTYPE;
    value[4] = u8::from(ets.willing) << 7
        | u8::from(ets.credit_based_shaper) << 6
        | encode_class_count(ets.max_traffic_classes);
    let (class_pairs, remainder) = ets.priority_to_class.as_chunks::<2>();
    debug_assert_eq!(remainder, []);
    for (destination, [high, low]) in value[5..9].iter_mut().zip(class_pairs) {
        *destination = high << 4 | low;
    }
    value[9..17].copy_from_slice(&ets.class_bandwidth);
    for (destination, algorithm) in value[17..25].iter_mut().zip(ets.algorithms) {
        *destination = algorithm.wire();
    }
    value
}

fn encode_pfc(pfc: DcbxPfc) -> [u8; 6] {
    let mut value = [0_u8; 6];
    value[..3].copy_from_slice(&IEEE_8021_OUI);
    value[3] = PFC_CONFIGURATION_SUBTYPE;
    value[4] = u8::from(pfc.willing) << 7
        | u8::from(pfc.macsec_bypass_capable) << 6
        | encode_class_count(pfc.max_traffic_classes);
    value[5] = pfc.enabled_priorities;
    value
}

fn encode_applications(applications: &[DcbxApplication]) -> Vec<u8> {
    let mut value = Vec::with_capacity(5 + applications.len() * 3);
    value.extend_from_slice(&IEEE_8021_OUI);
    value.push(APPLICATION_PRIORITY_SUBTYPE);
    value.push(0);
    for application in applications {
        value.push(application.priority << 5 | application.selector.wire());
        value.extend_from_slice(&application.protocol.to_be_bytes());
    }
    value
}

const fn encode_class_count(count: u8) -> u8 {
    if count == 8 { 0 } else { count }
}

fn decode_peer_lldp(decoded: &LldpFrame<'_>) -> Option<DecodedDcbxPeer> {
    if decoded.validity != Validity::Valid {
        return None;
    }
    let mut chassis = None;
    let mut port = None;
    let mut ttl = None;
    let mut ets = None;
    let mut pfc = None;
    let mut applications = None;
    for tlv in &decoded.tlvs {
        match (tlv.kind, tlv.value) {
            (1, [subtype, id @ ..]) if *subtype != 0 && !id.is_empty() => {
                set_unique(&mut chassis, tlv.value.to_vec())?;
            }
            // Accept any valid LLDP Port ID subtype (1..=7) and retain the subtype byte in peer identity
            (2, [subtype, id @ ..]) if (1..=7).contains(subtype) && !id.is_empty() => {
                set_unique(&mut port, tlv.value.to_vec())?;
            }
            (3, bytes) => {
                set_unique(&mut ttl, u16::from_be_bytes(bytes.try_into().ok()?))?;
            }
            (127, [0, 0x80, 0xc2, ETS_CONFIGURATION_SUBTYPE, body @ ..]) => {
                set_unique(&mut ets, decode_ets(body)?)?;
            }
            (127, [0, 0x80, 0xc2, PFC_CONFIGURATION_SUBTYPE, body @ ..]) => {
                set_unique(&mut pfc, decode_pfc(body)?)?;
            }
            (127, [0, 0x80, 0xc2, APPLICATION_PRIORITY_SUBTYPE, body @ ..]) => {
                set_unique(&mut applications, decode_applications(body)?)?;
            }
            _ => {}
        }
    }
    if ttl? == 0 {
        return None;
    }
    let mut applications = applications?;
    // Normalize peer application entries with the same sort order used by DcbxProfile::new
    applications.sort_unstable();
    if applications
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left == right))
    {
        return None;
    }
    Some(DecodedDcbxPeer {
        identity: DcbxPeerIdentity {
            chassis_id: chassis?,
            port_id: port?,
        },
        ets: ets?,
        pfc: pfc?,
        applications,
    })
}

fn set_unique<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

fn decode_ets(body: &[u8]) -> Option<DcbxEts> {
    let [flags, mappings @ ..] = body else {
        return None;
    };
    let (mapping_bytes, remainder) = mappings.split_at_checked(4)?;
    let (bandwidth, algorithms) = remainder.split_at_checked(8)?;
    if algorithms.len() != 8 {
        return None;
    }
    let mut priority_to_class = [0_u8; 8];
    let (class_pairs, remainder) = priority_to_class.as_chunks_mut::<2>();
    debug_assert_eq!(remainder, []);
    for (classes, encoded) in class_pairs.iter_mut().zip(mapping_bytes) {
        let [high, low] = classes;
        *high = encoded >> 4;
        *low = encoded & 0x0f;
    }
    let class_bandwidth: [u8; 8] = bandwidth.try_into().ok()?;
    let mut decoded_algorithms = [DcbxTsa::Strict; 8];
    for (slot, value) in decoded_algorithms.iter_mut().zip(algorithms) {
        *slot = DcbxTsa::from_wire(*value)?;
    }
    DcbxEts::new(
        flags & 0x80 != 0,
        flags & 0x40 != 0,
        decode_class_count(flags & 7),
        priority_to_class,
        class_bandwidth,
        decoded_algorithms,
    )
    .ok()
}

fn decode_pfc(body: &[u8]) -> Option<DcbxPfc> {
    let [flags, enabled] = *body else {
        return None;
    };
    DcbxPfc::new(
        flags & 0x80 != 0,
        flags & 0x40 != 0,
        decode_class_count(flags & 0x0f),
        enabled,
    )
    .ok()
}

fn decode_applications(body: &[u8]) -> Option<Vec<DcbxApplication>> {
    let [0, entries @ ..] = body else {
        return None;
    };
    let (entries, tail) = entries.as_chunks::<3>();
    if !tail.is_empty() || entries.is_empty() || entries.len() > DCBX_MAX_APPLICATIONS {
        return None;
    }
    entries
        .iter()
        .map(|[flags, high, low]| {
            DcbxApplication::new(
                flags >> 5,
                DcbxApplicationSelector::from_wire(flags & 7)?,
                u16::from_be_bytes([*high, *low]),
            )
            .ok()
        })
        .collect()
}

const fn decode_class_count(encoded: u8) -> u8 {
    if encoded == 0 { 8 } else { encoded }
}
