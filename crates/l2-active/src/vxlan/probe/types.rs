//! Typed VXLAN endpoints, steps, errors, observations, and report outcomes

use std::{fmt, net::Ipv4Addr, time::Duration};

use l2_canary::{Canary, VerifiedCanary};
use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::{
    RunSummary,
    wire::{ETHERNET_HEADER_LEN, IPV4_HEADER_LEN, UDP_HEADER_LEN},
};

/// IANA-assigned VXLAN destination port
pub const VXLAN_UDP_PORT: u16 = 4789;
/// Largest 24-bit VXLAN Network Identifier
pub const VXLAN_MAX_VNI: u32 = 0x00ff_ffff;
/// Hard ceiling for one finite MAC-mobility assessment
pub const VXLAN_MAX_MOBILITY_STEPS: u8 = 8;
/// Minimum interval between MAC-mobility steps
pub const VXLAN_MIN_INTERVAL: Duration = Duration::from_millis(10);

pub(super) const VXLAN_HEADER_LEN: usize = 8;
pub(super) const INNER_FRAME_LEN: usize = ETHERNET_HEADER_LEN + l2_canary::WIRE_LEN;
pub(super) const VXLAN_PAYLOAD_LEN: usize = VXLAN_HEADER_LEN + INNER_FRAME_LEN;
pub(super) const VXLAN_FRAME_LEN: usize =
    ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + VXLAN_PAYLOAD_LEN;
pub(super) const VXLAN_VALID_FLAGS: u8 = 0x08;
pub(super) const VXLAN_SOURCE_PORT_BASE: u16 = 49_152;
pub(super) const VXLAN_SOURCE_PORT_MASK: u32 = 0x3fff;

/// One explicitly authorized VXLAN tunnel endpoint
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct VxlanEndpoint {
    mac: MacAddress,
    ip: Ipv4Addr,
}

impl VxlanEndpoint {
    /// Construct one endpoint from a unicast Ethernet and usable unicast IPv4 identity
    ///
    /// # Errors
    /// Rejects IPv4 addresses that cannot name an authorized on-link endpoint
    pub fn new(mac: MacAddress, ip: Ipv4Addr) -> Result<Self, VxlanProbeError> {
        crate::validate_ipv4_target(ip).map_err(|_| VxlanProbeError::InvalidEndpoint)?;
        Ok(Self { mac, ip })
    }

    /// Return the endpoint Ethernet identity
    #[must_use]
    pub const fn mac(self) -> MacAddress {
        self.mac
    }

    /// Return the endpoint IPv4 identity
    #[must_use]
    pub const fn ip(self) -> Ipv4Addr {
        self.ip
    }
}

/// One authenticated mobility step sourced from an explicitly authorized VTEP
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VxlanCanaryStep {
    source: VxlanEndpoint,
    canary: Canary,
}

/// One fixed authenticated canary payload bound to an explicitly authorized VTEP
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VxlanAuthenticatedStep {
    pub(super) source: VxlanEndpoint,
    pub(super) payload: [u8; l2_canary::WIRE_LEN],
}

impl VxlanAuthenticatedStep {
    /// Validate and bind one already authenticated canary payload to its source VTEP
    ///
    /// This type carries the fixed HMAC bytes across the privileged-helper boundary without
    /// accepting an arbitrary outer Ethernet, IPv4, UDP, or VXLAN header.
    ///
    /// # Errors
    /// Rejects a structurally invalid canary payload
    pub fn new(
        source: VxlanEndpoint,
        payload: [u8; l2_canary::WIRE_LEN],
    ) -> Result<Self, VxlanProbeError> {
        crate::wire::structural_canary(&payload).ok_or(VxlanProbeError::InvalidPayload)?;
        Ok(Self { source, payload })
    }

    /// Return the authorized source VTEP
    #[must_use]
    pub const fn source(self) -> VxlanEndpoint {
        self.source
    }

    /// Return the exact fixed authenticated payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; l2_canary::WIRE_LEN] {
        &self.payload
    }
}

impl fmt::Debug for VxlanAuthenticatedStep {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("VxlanAuthenticatedStep")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl VxlanCanaryStep {
    /// Bind one authenticated sequence value to one authorized VTEP identity
    #[must_use]
    pub const fn new(source: VxlanEndpoint, canary: Canary) -> Self {
        Self { source, canary }
    }

    /// Return the originating VTEP identity
    #[must_use]
    pub const fn source(self) -> VxlanEndpoint {
        self.source
    }

    /// Return the authenticated canary fields for this step
    #[must_use]
    pub const fn canary(self) -> Canary {
        self.canary
    }
}

/// A typed VXLAN assessment could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum VxlanProbeError {
    /// VTEP IPv4 addresses must be usable unicast identities
    InvalidEndpoint,
    /// Source and destination VTEP identities must be distinct
    EndpointLoop,
    /// VNI must be a nonzero 24-bit value
    InvalidVni,
    /// Inner Ethernet source and destination must be distinct unicast identities
    InvalidInnerIdentity,
    /// Mobility assessments require two through eight steps
    InvalidStepCount,
    /// Each mobility step requires a distinct authorized VTEP source
    DuplicateVtep,
    /// Mobility canaries must share one identity and use consecutive sequences
    InvalidSequence,
    /// A fixed canary payload is structurally invalid
    InvalidPayload,
    /// Mobility interval is below the fixed minimum
    InvalidInterval,
    /// Mobility schedule cannot finish inside the admitted timeout
    ScheduleExceedsTimeout,
    /// Signing an inner canary failed for the supplied key scope
    Key(l2_canary::KeyError),
    /// An Ethernet envelope could not be encoded
    Encode(l2_core::EncodeError),
    /// A fixed protocol length could not be represented
    Length,
}

impl fmt::Display for VxlanProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => {
                output.write_str("VXLAN VTEP IPv4 address is not usable unicast")
            }
            Self::EndpointLoop => {
                output.write_str("VXLAN source and destination VTEPs must be distinct")
            }
            Self::InvalidVni => output.write_str("VXLAN VNI must be from 1 through 16777215"),
            Self::InvalidInnerIdentity => output.write_str(
                "VXLAN inner source and destination must be distinct unicast MAC addresses",
            ),
            Self::InvalidStepCount => write!(
                output,
                "VXLAN assessment requires 1 through {VXLAN_MAX_MOBILITY_STEPS} steps (2 through {VXLAN_MAX_MOBILITY_STEPS} for mobility)",
            ),
            Self::DuplicateVtep => output.write_str(
                "VXLAN mobility steps require distinct authorized VTEP MAC and IPv4 identities",
            ),
            Self::InvalidSequence => output.write_str(
                "VXLAN mobility canaries must share one identity and use consecutive sequences",
            ),
            Self::InvalidPayload => {
                output.write_str("VXLAN canary payload is structurally invalid")
            }
            Self::InvalidInterval => write!(
                output,
                "VXLAN single-step interval must be zero and mobility interval at least {} ms",
                VXLAN_MIN_INTERVAL.as_millis(),
            ),
            Self::ScheduleExceedsTimeout => {
                output.write_str("VXLAN mobility schedule cannot finish before the timeout")
            }
            Self::Key(error) => write!(output, "cannot authenticate VXLAN canary: {error}"),
            Self::Encode(error) => write!(output, "cannot encode VXLAN Ethernet frame: {error}"),
            Self::Length => output.write_str("VXLAN frame length is not representable"),
        }
    }
}

impl std::error::Error for VxlanProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidEndpoint
            | Self::EndpointLoop
            | Self::InvalidVni
            | Self::InvalidInnerIdentity
            | Self::InvalidStepCount
            | Self::DuplicateVtep
            | Self::InvalidSequence
            | Self::InvalidPayload
            | Self::InvalidInterval
            | Self::ScheduleExceedsTimeout
            | Self::Length => None,
        }
    }
}

/// One packet-backed authenticated VXLAN return observation
pub struct VxlanObservation {
    pub(super) outer_source: VxlanEndpoint,
    pub(super) outer_destination: VxlanEndpoint,
    pub(super) originating_vtep: VxlanEndpoint,
    pub(super) inner_source: MacAddress,
    pub(super) inner_destination: MacAddress,
    pub(super) vni: u32,
    pub(super) verified: VerifiedCanary,
    pub(super) frame: CapturedFrame,
}

impl VxlanObservation {
    /// Return the observed remote outer VTEP
    #[must_use]
    pub const fn outer_source(&self) -> VxlanEndpoint {
        self.outer_source
    }

    /// Return the observed local outer destination
    #[must_use]
    pub const fn outer_destination(&self) -> VxlanEndpoint {
        self.outer_destination
    }

    /// Return the authorized source VTEP associated with the authenticated sequence
    #[must_use]
    pub const fn originating_vtep(&self) -> VxlanEndpoint {
        self.originating_vtep
    }

    /// Return the inner source observed in the returned frame
    #[must_use]
    pub const fn inner_source(&self) -> MacAddress {
        self.inner_source
    }

    /// Return the inner destination observed in the returned frame
    #[must_use]
    pub const fn inner_destination(&self) -> MacAddress {
        self.inner_destination
    }

    /// Return the exact observed VNI
    #[must_use]
    pub const fn vni(&self) -> u32 {
        self.vni
    }

    /// Return the HMAC-verified canary sequence
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.verified.sequence()
    }

    /// Borrow the packet-backed captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

impl_redacted_debug!(VxlanObservation, |s| {
    "outer_source" => s.outer_source,
    "outer_destination" => s.outer_destination,
    "originating_vtep" => s.originating_vtep,
    "inner_source" => s.inner_source,
    "inner_destination" => s.inner_destination,
    "vni" => s.vni,
    "sequence" => s.sequence(),
});

/// Conservative outcome of one bounded VXLAN assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VxlanOutcome {
    /// No exact HMAC-authenticated return was observed
    Inconclusive,
    /// An exact authenticated return associated with one injected canary was observed
    AuthenticatedInjectionReturn,
    /// Exact returns for at least two authorized source VTEPs were observed
    AuthenticatedMobilitySequence,
}

/// Bounded packet-backed VXLAN assessment report
#[derive(Debug)]
pub struct VxlanReport {
    pub(super) expected_steps: u8,
    pub(super) observations: Vec<VxlanObservation>,
    pub(super) invalid_canary_frames: u32,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl VxlanReport {
    /// Classify exact returned evidence without claiming an EVPN control-plane change
    #[must_use]
    pub fn outcome(&self) -> VxlanOutcome {
        let Some((first, rest)) = self.observations.split_first() else {
            return VxlanOutcome::Inconclusive;
        };
        let first_vtep = first.originating_vtep();
        if self.expected_steps >= 2
            && rest
                .iter()
                .any(|item| item.originating_vtep() != first_vtep)
        {
            VxlanOutcome::AuthenticatedMobilitySequence
        } else {
            VxlanOutcome::AuthenticatedInjectionReturn
        }
    }

    /// Borrow retained exact HMAC-authenticated returns
    #[must_use]
    pub fn observations(&self) -> &[VxlanObservation] {
        &self.observations
    }

    /// Return count of in-scope VXLAN frames with invalid canary authentication or fields
    #[must_use]
    pub const fn invalid_canary_frames(&self) -> u32 {
        self.invalid_canary_frames
    }

    /// Return count of packets outside the exact expected VXLAN envelope
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow bounded transport accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }

    /// This data-plane assessment never proves BGP EVPN or remote table mutation
    #[must_use]
    pub const fn proves_control_plane_change(&self) -> bool {
        false
    }

    /// State the evidence boundary for data-plane returns and EVPN control-plane behavior
    #[must_use]
    pub const fn limitation(&self) -> &'static str {
        "authenticated VXLAN returns prove the scoped canary traversed the observed data path; they do not prove BGP EVPN route, MAC-table, or remote policy changes"
    }
}
