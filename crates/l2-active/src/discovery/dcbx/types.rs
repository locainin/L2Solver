//! Typed IEEE DCBX configuration profiles, errors, and assessment reports

use std::fmt;

use super::super::DiscoveryReport;

pub const DCBX_MAX_SENDS: u8 = 8;
/// Hard ceiling for application-priority entries in one assessment
pub const DCBX_MAX_APPLICATIONS: usize = 16;

pub(super) const IEEE_8021_OUI: [u8; 3] = [0, 0x80, 0xc2];
pub(super) const ETS_CONFIGURATION_SUBTYPE: u8 = 9;
pub(super) const PFC_CONFIGURATION_SUBTYPE: u8 = 11;
pub(super) const APPLICATION_PRIORITY_SUBTYPE: u8 = 12;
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
    pub(super) const fn wire(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::CreditBasedShaper => 1,
            Self::EnhancedTransmissionSelection => 2,
            Self::VendorSpecific => u8::MAX,
        }
    }

    pub(super) const fn from_wire(value: u8) -> Option<Self> {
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
    pub(super) const fn wire(self) -> u8 {
        match self {
            Self::EtherType => 1,
            Self::TcpOrSctp => 2,
            Self::UdpOrDccp => 3,
            Self::AnyTransportPort => 4,
        }
    }

    pub(super) const fn from_wire(value: u8) -> Option<Self> {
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
    pub(super) discovery: DiscoveryReport,
    pub(super) matched_peers: usize,
    pub(super) mismatched_peers: usize,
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
