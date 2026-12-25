//! Bounded VXLAN data-plane probe and MAC-mobility execution

use std::{
    fmt,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_canary::{Canary, CanaryIdentity, SessionKey, UnverifiedCanary};
use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
};

use super::types::{
    VXLAN_FRAME_LEN, VXLAN_MAX_MOBILITY_STEPS, VxlanAuthenticatedStep, VxlanCanaryStep,
    VxlanEndpoint, VxlanObservation, VxlanProbeError, VxlanReport,
};
use super::wire::{
    decode_envelope, encode_frame, validate_schedule, validate_scope, validate_sequences,
};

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
