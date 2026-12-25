//! Typed RFC 7348 frames carrying fixed authenticated inner canaries

use std::{
    fmt,
    net::Ipv4Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_canary::{Canary, CanaryIdentity, SessionKey, UnverifiedCanary, VerifiedCanary};
use l2_capture::CapturedFrame;
use l2_core::FrameField;
use l2_core::MacAddress;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
    wire::{
        ETHERNET_HEADER_LEN, IPV4_ETHER_TYPE, IPV4_HEADER_LEN, UDP_HEADER_LEN,
        encode_ipv4_udp_array, write_ethernet_header,
    },
};

/// IANA-assigned VXLAN destination port
pub const VXLAN_UDP_PORT: u16 = 4789;
/// Largest 24-bit VXLAN Network Identifier
pub const VXLAN_MAX_VNI: u32 = 0x00ff_ffff;
/// Hard ceiling for one finite MAC-mobility assessment
pub const VXLAN_MAX_MOBILITY_STEPS: u8 = 8;
/// Minimum interval between MAC-mobility steps
pub const VXLAN_MIN_INTERVAL: Duration = Duration::from_millis(10);

const VXLAN_HEADER_LEN: usize = 8;
const INNER_FRAME_LEN: usize = ETHERNET_HEADER_LEN + l2_canary::WIRE_LEN;
const VXLAN_PAYLOAD_LEN: usize = VXLAN_HEADER_LEN + INNER_FRAME_LEN;
const VXLAN_FRAME_LEN: usize =
    ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + VXLAN_PAYLOAD_LEN;
const VXLAN_VALID_FLAGS: u8 = 0x08;
const VXLAN_SOURCE_PORT_BASE: u16 = 49_152;
const VXLAN_SOURCE_PORT_MASK: u32 = 0x3fff;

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
    source: VxlanEndpoint,
    payload: [u8; l2_canary::WIRE_LEN],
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

#[derive(Clone)]
struct PreparedStep {
    source: VxlanEndpoint,
    sequence: u64,
    nonce: [u8; l2_canary::NONCE_LEN],
    payload: [u8; l2_canary::WIRE_LEN],
    frame: [u8; VXLAN_FRAME_LEN],
}

impl fmt::Debug for PreparedStep {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("PreparedStep")
            .field("source", &self.source)
            .field("sequence", &self.sequence)
            .field("frame_len", &self.frame.len())
            .finish_non_exhaustive()
    }
}

/// Zero-allocation view over the prepared Ethernet frames in a [`VxlanProbe`]
#[derive(Clone, Copy, Debug)]
pub struct VxlanFrames<'a>(&'a [PreparedStep]);

impl<'a> IntoIterator for VxlanFrames<'a> {
    type Item = &'a [u8];
    type IntoIter = VxlanFramesIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        VxlanFramesIter(self.0.iter())
    }
}

/// Iterator over borrowed Ethernet frames in a [`VxlanProbe`]
#[derive(Clone, Debug)]
pub struct VxlanFramesIter<'a>(std::slice::Iter<'a, PreparedStep>);

impl<'a> Iterator for VxlanFramesIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|step| step.frame.as_slice())
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for VxlanFramesIter<'_> {}

/// A finite authenticated VXLAN injection or MAC-mobility assessment
#[derive(Clone)]
pub struct VxlanProbe {
    destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
    identity: CanaryIdentity,
    interval: Duration,
    limits: Limits,
    steps: Vec<PreparedStep>,
}

impl_redacted_debug!(VxlanProbe, |s| {
    "destination" => s.destination,
    "vni" => s.vni,
    "inner_source" => s.inner_source,
    "inner_destination" => s.inner_destination,
    "interval" => s.interval,
    "limits" => s.limits,
    "step_count" => s.steps.len(),
});

impl VxlanProbe {
    /// Build one authenticated VXLAN data-plane canary
    ///
    /// # Errors
    /// Rejects invalid VTEPs, VNI, inner identities, key scope, or encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "outer VTEPs, VNI, inner Ethernet identities, authentication, and limits are explicit"
    )]
    pub fn new_single(
        source: VxlanEndpoint,
        destination: VxlanEndpoint,
        vni: u32,
        inner_source: MacAddress,
        inner_destination: MacAddress,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, VxlanProbeError> {
        let step = [VxlanCanaryStep::new(source, *canary)];
        // Validate endpoints, VNI, and identities before performing HMAC authentication
        validate_scope(&step, destination, vni, inner_source, inner_destination)?;
        let payload = l2_canary::encode(canary, key).map_err(VxlanProbeError::Key)?;
        Self::build_prepared(
            std::iter::once((source, *canary, payload)),
            destination,
            vni,
            inner_source,
            inner_destination,
            canary.identity(),
            Duration::ZERO,
            limits,
        )
    }

    /// Build two through eight authenticated advertisements of one inner MAC from distinct VTEPs
    ///
    /// # Errors
    /// Rejects duplicate VTEPs, nonconsecutive canaries, unsafe schedules, or encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "mobility sources, destination, VNI, inner identity, authentication, timing, and limits are explicit"
    )]
    pub fn new_mobility(
        steps: &[VxlanCanaryStep],
        destination: VxlanEndpoint,
        vni: u32,
        inner_source: MacAddress,
        inner_destination: MacAddress,
        key: &SessionKey,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, VxlanProbeError> {
        if !(2..=usize::from(VXLAN_MAX_MOBILITY_STEPS)).contains(&steps.len()) {
            return Err(VxlanProbeError::InvalidStepCount);
        }
        // Validate schedule, scope, and sequence ordering before performing HMAC authentication
        validate_schedule(steps.len(), interval, limits)?;
        validate_scope(steps, destination, vni, inner_source, inner_destination)?;
        let identity = validate_sequences(steps)?;
        let mut prepared = Vec::with_capacity(steps.len());
        for step in steps {
            let canary = step.canary();
            let payload = l2_canary::encode(&canary, key).map_err(VxlanProbeError::Key)?;
            prepared.push(PreparedStep {
                source: step.source(),
                sequence: canary.sequence(),
                nonce: canary.nonce(),
                payload,
                frame: encode_frame(
                    step.source(),
                    destination,
                    vni,
                    inner_source,
                    inner_destination,
                    &payload,
                )?,
            });
        }
        Ok(Self {
            destination,
            vni,
            inner_source,
            inner_destination,
            identity,
            interval,
            limits,
            steps: prepared,
        })
    }

    /// Reconstruct one finite assessment from typed endpoints and fixed authenticated payloads
    ///
    /// The helper-facing boundary independently creates every Ethernet, IPv4, UDP, and VXLAN
    /// header. A single step requires a zero interval; two through eight steps require consecutive
    /// canary sequences and the fixed mobility interval floor.
    ///
    /// # Errors
    /// Rejects invalid payloads, endpoints, VNI, identity sequences, timing, or encoding failures
    pub fn from_authenticated_steps(
        steps: &[VxlanAuthenticatedStep],
        destination: VxlanEndpoint,
        vni: u32,
        inner_source: MacAddress,
        inner_destination: MacAddress,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, VxlanProbeError> {
        if steps.len() == 1 {
            if interval != Duration::ZERO {
                return Err(VxlanProbeError::InvalidInterval);
            }
        } else if (2..=usize::from(VXLAN_MAX_MOBILITY_STEPS)).contains(&steps.len()) {
            validate_schedule(steps.len(), interval, limits)?;
        } else {
            return Err(VxlanProbeError::InvalidStepCount);
        }
        let semantic: Result<Vec<_>, _> = steps
            .iter()
            .map(|step| {
                let canary = crate::wire::structural_canary(&step.payload)
                    .ok_or(VxlanProbeError::InvalidPayload)?;
                Ok(VxlanCanaryStep::new(step.source, canary))
            })
            .collect();
        let semantic = semantic?;
        validate_scope(&semantic, destination, vni, inner_source, inner_destination)?;
        let identity = validate_sequences(&semantic)?;
        Self::build_prepared(
            steps
                .iter()
                .zip(&semantic)
                .map(|(auth, decoded)| (auth.source, decoded.canary(), auth.payload)),
            destination,
            vni,
            inner_source,
            inner_destination,
            identity,
            interval,
            limits,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "prepared VXLAN builder keeps outer, inner, identity, and schedule fields explicit"
    )]
    fn build_prepared(
        items: impl ExactSizeIterator<Item = (VxlanEndpoint, Canary, [u8; l2_canary::WIRE_LEN])>,
        destination: VxlanEndpoint,
        vni: u32,
        inner_source: MacAddress,
        inner_destination: MacAddress,
        identity: CanaryIdentity,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, VxlanProbeError> {
        let mut prepared = Vec::with_capacity(items.len());
        for (source, canary, payload) in items {
            prepared.push(PreparedStep {
                source,
                sequence: canary.sequence(),
                nonce: canary.nonce(),
                payload,
                frame: encode_frame(
                    source,
                    destination,
                    vni,
                    inner_source,
                    inner_destination,
                    &payload,
                )?,
            });
        }
        Ok(Self {
            destination,
            vni,
            inner_source,
            inner_destination,
            identity,
            interval,
            limits,
            steps: prepared,
        })
    }

    /// Return the first authorized source VTEP when the prepared sequence is nonempty
    #[must_use]
    pub fn source(&self) -> Option<VxlanEndpoint> {
        self.steps.first().map(|step| step.source)
    }

    /// Return the target VTEP
    #[must_use]
    pub const fn destination(&self) -> VxlanEndpoint {
        self.destination
    }

    /// Return the selected VNI
    #[must_use]
    pub const fn vni(&self) -> u32 {
        self.vni
    }

    /// Return the single inner source MAC whose movement is assessed
    #[must_use]
    pub const fn inner_source(&self) -> MacAddress {
        self.inner_source
    }

    /// Return the controlled inner destination MAC
    #[must_use]
    pub const fn inner_destination(&self) -> MacAddress {
        self.inner_destination
    }

    /// Return the authenticated directional identity
    #[must_use]
    pub const fn canary_identity(&self) -> CanaryIdentity {
        self.identity
    }

    /// Return the finite inter-step interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return admitted resource limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Return the first exact frame for a single-frame assessment
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.steps.first().map_or(&[], |step| step.frame.as_slice())
    }

    /// Borrow the exact finite frame sequence without allocating
    #[must_use]
    pub fn frames(&self) -> VxlanFrames<'_> {
        VxlanFrames(&self.steps)
    }

    /// Iterate over the typed authenticated steps needed for independent helper reconstruction
    pub fn authenticated_steps(
        &self,
    ) -> impl ExactSizeIterator<Item = VxlanAuthenticatedStep> + '_ {
        self.steps.iter().map(|step| VxlanAuthenticatedStep {
            source: step.source,
            payload: step.payload,
        })
    }

    /// Return the exact independently precomputed frame for a send attempt
    #[must_use]
    pub fn expected_frame(&self, attempt: u32) -> Option<&[u8]> {
        self.steps
            .get(usize::try_from(attempt).ok()?)
            .map(|step| step.frame.as_slice())
    }

    /// Execute under the configured timeout and collect authenticated returned canaries
    ///
    /// # Errors
    /// Returns allocation, deadline, transport, or capture-budget failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        key: &SessionKey,
        cancelled: &AtomicBool,
    ) -> Result<VxlanReport, RunError> {
        self.run_until(link, key, cancelled, deadline_for(self.limits)?)
    }

    /// Execute under a shared absolute deadline that cannot extend the configured timeout
    ///
    /// # Errors
    /// Returns allocation, deadline, transport, or capture-budget failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        key: &SessionKey,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<VxlanReport, RunError> {
        let mut invalid_canary_frames = 0_u32;
        let collected = collect_sequence_until(
            link,
            self.steps.iter().map(|step| step.frame.as_slice()),
            self.interval,
            self.limits,
            cancelled,
            deadline,
            self.steps.len().min(MAX_OBSERVATIONS),
            |frame, observations| {
                self.classify_return(frame, key, observations, &mut invalid_canary_frames)
            },
        )?;
        Ok(VxlanReport {
            expected_steps: u8::try_from(self.steps.len()).unwrap_or(u8::MAX),
            observations: collected.observations,
            invalid_canary_frames,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }

    fn classify_return(
        &self,
        frame: CapturedFrame,
        key: &SessionKey,
        observations: &[VxlanObservation],
        invalid_canary_frames: &mut u32,
    ) -> CollectAction<VxlanObservation> {
        let Some(decoded) = decode_envelope(frame.bytes()) else {
            return CollectAction::Unmatched;
        };
        let Some(step) = self.steps.iter().find(|step| {
            // Reverse evidence must return from the target to the exact authorized source VTEP
            decoded.outer_source == self.destination
                && decoded.outer_destination == step.source
                && decoded.vni == self.vni
                && decoded.inner_destination == self.inner_source
        }) else {
            return CollectAction::Unmatched;
        };
        let Ok(verified) =
            l2_canary::verify_for(UnverifiedCanary::new(decoded.payload), key, &self.identity)
        else {
            *invalid_canary_frames = invalid_canary_frames.saturating_add(1);
            return CollectAction::Ignore;
        };
        let fields = verified.as_canary();
        if fields.sequence() != step.sequence || fields.nonce() != step.nonce {
            *invalid_canary_frames = invalid_canary_frames.saturating_add(1);
            return CollectAction::Ignore;
        }
        // Retransmitted captures do not satisfy an additional mobility step
        if observations.iter().any(|existing| {
            existing.sequence() == verified.sequence()
                && existing.outer_source() == decoded.outer_source
        }) {
            return CollectAction::Ignore;
        }
        CollectAction::Retain(VxlanObservation {
            outer_source: decoded.outer_source,
            outer_destination: decoded.outer_destination,
            originating_vtep: step.source,
            inner_source: decoded.inner_source,
            inner_destination: decoded.inner_destination,
            vni: decoded.vni,
            verified,
            frame,
        })
    }
}

/// One packet-backed authenticated VXLAN return observation
pub struct VxlanObservation {
    outer_source: VxlanEndpoint,
    outer_destination: VxlanEndpoint,
    originating_vtep: VxlanEndpoint,
    inner_source: MacAddress,
    inner_destination: MacAddress,
    vni: u32,
    verified: VerifiedCanary,
    frame: CapturedFrame,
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
    expected_steps: u8,
    observations: Vec<VxlanObservation>,
    invalid_canary_frames: u32,
    unmatched_packets: u32,
    summary: RunSummary,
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

#[derive(Clone, Copy)]
struct DecodedEnvelope<'a> {
    outer_source: VxlanEndpoint,
    outer_destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
    payload: &'a [u8],
}

fn decode_envelope(bytes: &[u8]) -> Option<DecodedEnvelope<'_>> {
    let outer = l2_core::decode(bytes).ok()?;
    if !outer.vlan_tags.is_empty() || outer.field != FrameField::EtherType(IPV4_ETHER_TYPE) {
        return None;
    }
    let ip = Ipv4Packet::new_checked(outer.payload).ok()?;
    let reserved_flag = outer.payload.get(6).is_none_or(|byte| byte & 0x80 != 0);
    if ip.version() != 4
        || reserved_flag
        || !ip.verify_checksum()
        || ip.next_header() != IpProtocol::Udp
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    // IPv4 permits an omitted UDP checksum, but authenticated evidence requires one
    if udp.dst_port() != VXLAN_UDP_PORT
        || usize::from(udp.len()) != ip.payload().len()
        || udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        )
    {
        return None;
    }
    let payload = udp.payload();
    let &[
        flags,
        reserved_a,
        reserved_b,
        reserved_c,
        vni_a,
        vni_b,
        vni_c,
        reserved_d,
    ] = payload.get(..VXLAN_HEADER_LEN)?
    else {
        return None;
    };
    if flags != VXLAN_VALID_FLAGS || [reserved_a, reserved_b, reserved_c, reserved_d] != [0; 4] {
        return None;
    }
    let vni = u32::from_be_bytes([0, vni_a, vni_b, vni_c]);
    if vni == 0 {
        return None;
    }
    let inner = l2_core::decode(payload.get(VXLAN_HEADER_LEN..)?).ok()?;
    if !inner.vlan_tags.is_empty()
        || inner.field != FrameField::EtherType(l2_canary::ETHER_TYPE)
        || inner.source == inner.destination
    {
        return None;
    }
    Some(DecodedEnvelope {
        outer_source: VxlanEndpoint::new(MacAddress::new(outer.source).ok()?, ip.src_addr())
            .ok()?,
        outer_destination: VxlanEndpoint::new(
            MacAddress::new(outer.destination).ok()?,
            ip.dst_addr(),
        )
        .ok()?,
        vni,
        inner_source: MacAddress::new(inner.source).ok()?,
        inner_destination: MacAddress::new(inner.destination).ok()?,
        payload: inner.payload,
    })
}

fn validate_scope(
    steps: &[VxlanCanaryStep],
    destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
) -> Result<(), VxlanProbeError> {
    if !(1..=VXLAN_MAX_VNI).contains(&vni) {
        return Err(VxlanProbeError::InvalidVni);
    }
    if inner_source == inner_destination {
        return Err(VxlanProbeError::InvalidInnerIdentity);
    }
    for (index, step) in steps.iter().enumerate() {
        let source = step.source();
        if source.mac() == destination.mac() || source.ip() == destination.ip() {
            return Err(VxlanProbeError::EndpointLoop);
        }
        if steps.get(..index).is_some_and(|prior| {
            // MAC mobility requires distinct VTEPs rather than aliases of one endpoint
            prior.iter().any(|item| {
                let prev = item.source();
                prev.mac() == source.mac() || prev.ip() == source.ip()
            })
        }) {
            return Err(VxlanProbeError::DuplicateVtep);
        }
    }
    Ok(())
}

fn validate_sequences(steps: &[VxlanCanaryStep]) -> Result<CanaryIdentity, VxlanProbeError> {
    let first = steps.first().ok_or(VxlanProbeError::InvalidStepCount)?;
    let identity = first.canary().identity();
    let mut previous = first.canary().sequence();
    for step in steps.iter().skip(1) {
        let canary = step.canary();
        if canary.identity() != identity || previous.checked_add(1) != Some(canary.sequence()) {
            return Err(VxlanProbeError::InvalidSequence);
        }
        previous = canary.sequence();
    }
    Ok(identity)
}

fn validate_schedule(
    count: usize,
    interval: Duration,
    limits: Limits,
) -> Result<(), VxlanProbeError> {
    if interval < VXLAN_MIN_INTERVAL {
        return Err(VxlanProbeError::InvalidInterval);
    }
    let count = u8::try_from(count).map_err(|_| VxlanProbeError::ScheduleExceedsTimeout)?;
    if !crate::wire::fits_burst_timeout(count, interval, limits.timeout()) {
        return Err(VxlanProbeError::ScheduleExceedsTimeout);
    }
    Ok(())
}

fn encode_frame(
    source: VxlanEndpoint,
    destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
    canary_payload: &[u8; l2_canary::WIRE_LEN],
) -> Result<[u8; VXLAN_FRAME_LEN], VxlanProbeError> {
    let [_, vni_a, vni_b, vni_c] = vni.to_be_bytes();
    let mut vxlan = [0_u8; VXLAN_PAYLOAD_LEN];
    vxlan[..VXLAN_HEADER_LEN].copy_from_slice(&[
        VXLAN_VALID_FLAGS,
        0,
        0,
        0,
        vni_a,
        vni_b,
        vni_c,
        0,
    ]);
    write_ethernet_header(
        vxlan
            .get_mut(VXLAN_HEADER_LEN..)
            .ok_or(VxlanProbeError::Length)?,
        inner_destination.bytes(),
        inner_source.bytes(),
        l2_canary::ETHER_TYPE,
    )
    .ok_or(VxlanProbeError::Length)?;
    vxlan
        .get_mut(VXLAN_HEADER_LEN + ETHERNET_HEADER_LEN..)
        .ok_or(VxlanProbeError::Length)?
        .copy_from_slice(canary_payload);
    // Keep deterministic flow entropy inside the RFC-recommended dynamic port range
    let entropy =
        u16::try_from(vni & VXLAN_SOURCE_PORT_MASK).map_err(|_| VxlanProbeError::Length)?;
    encode_ipv4_udp_array::<VXLAN_FRAME_LEN>(
        destination.mac().bytes(),
        source.mac().bytes(),
        source.ip(),
        destination.ip(),
        64,
        VXLAN_SOURCE_PORT_BASE.saturating_add(entropy),
        VXLAN_UDP_PORT,
        &vxlan,
    )
    .ok_or(VxlanProbeError::Length)
}
