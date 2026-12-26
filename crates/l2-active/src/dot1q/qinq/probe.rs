//! Authenticated provider-QinQ cell probe, receive monitor, and report

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_canary::{Canary, CanaryIdentity, ETHER_TYPE, SessionKey, UnverifiedCanary, WIRE_LEN};
use l2_capture::CapturedFrame;
use l2_core::{FrameField, MacAddress, VlanTag};

use crate::{ActiveLink, Limits, RunError, RunSummary, session};

use super::types::{BROADCAST_MAC, QinQPlanError, QinQStack, QinQTransformation};

/// One authenticated provider-QinQ frame ready for bounded transmission
#[derive(Clone, Debug)]
pub struct ProviderQinQProbe {
    source_mac: MacAddress,
    destination: [u8; 6],
    stack: QinQStack,
    canary_identity: CanaryIdentity,
    payload: [u8; WIRE_LEN],
    limits: Limits,
    frame: Vec<u8>,
}

impl ProviderQinQProbe {
    /// Sign and encode one provider-QinQ assessment cell
    ///
    /// # Errors
    /// Rejects invalid destinations, signing failures, or encoding failures
    pub fn new(
        source_mac: MacAddress,
        destination: [u8; 6],
        stack: QinQStack,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, QinQPlanError> {
        let payload = l2_canary::encode(canary, key).map_err(QinQPlanError::Key)?;
        Self::from_authenticated_payload(
            source_mac,
            destination,
            stack,
            canary.identity(),
            payload,
            limits,
        )
    }

    /// Reconstruct the exact frame from an already authenticated payload
    ///
    /// # Errors
    /// Rejects invalid destinations or Ethernet encoding failures
    pub fn from_payload(
        source_mac: MacAddress,
        destination: [u8; 6],
        stack: QinQStack,
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, QinQPlanError> {
        let canary_identity = crate::wire::structural_canary(&payload)
            .map(l2_canary::Canary::identity)
            .ok_or(QinQPlanError::InvalidPayload)?;
        Self::build(
            source_mac,
            destination,
            stack,
            canary_identity,
            payload,
            limits,
        )
    }

    /// Reconstruct one exact frame from a fixed authenticated payload and typed identity
    ///
    /// This boundary lets a privileged helper validate the fixed canary envelope while encoding
    /// the Ethernet and VLAN headers independently.
    ///
    /// # Errors
    /// Rejects an invalid destination, payload identity mismatch, or Ethernet encoding failure
    pub fn from_authenticated_payload(
        source_mac: MacAddress,
        destination: [u8; 6],
        stack: QinQStack,
        canary_identity: CanaryIdentity,
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, QinQPlanError> {
        if !crate::wire::valid_canary_payload(&payload, canary_identity) {
            return Err(QinQPlanError::InvalidPayload);
        }
        Self::build(
            source_mac,
            destination,
            stack,
            canary_identity,
            payload,
            limits,
        )
    }

    fn build(
        source_mac: MacAddress,
        destination: [u8; 6],
        stack: QinQStack,
        canary_identity: CanaryIdentity,
        payload: [u8; WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, QinQPlanError> {
        if destination != BROADCAST_MAC && MacAddress::new(destination).is_err() {
            return Err(QinQPlanError::InvalidDestination);
        }
        let tags = [stack.outer().wire(), stack.inner().wire()];
        let frame = crate::wire::encode_ethernet_vec(
            destination,
            source_mac.bytes(),
            &tags,
            ETHER_TYPE,
            &payload,
            0,
        )
        .ok_or(QinQPlanError::Encode(l2_core::EncodeError::LengthOverflow))?;
        Ok(Self {
            source_mac,
            destination,
            stack,
            canary_identity,
            payload,
            limits,
            frame,
        })
    }

    /// Submit the exact preauthorized frame once
    ///
    /// # Errors
    /// Returns preparation or transport errors from the shared bounded session
    pub fn send_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        session::send_only_until(link, &self.frame, self.limits, cancelled, deadline)
    }

    /// Return the exact FCS-free Ethernet frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the selected source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected destination MAC
    #[must_use]
    pub const fn destination(&self) -> [u8; 6] {
        self.destination
    }

    /// Return the selected tag stack
    #[must_use]
    pub const fn stack(&self) -> QinQStack {
        self.stack
    }

    /// Return the typed identity bound into the authenticated payload
    #[must_use]
    pub const fn canary_identity(&self) -> CanaryIdentity {
        self.canary_identity
    }

    /// Return the authenticated payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; WIRE_LEN] {
        &self.payload
    }

    /// Return the admitted deadline and receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}

/// Receive-side authenticated classifier for one provider-QinQ matrix cell
#[derive(Debug)]
pub struct ProviderQinQMonitor {
    receiver_mac: MacAddress,
    identity: CanaryIdentity,
    sequence: u64,
    nonce: [u8; l2_canary::NONCE_LEN],
    stack: QinQStack,
    limits: Limits,
}

impl ProviderQinQMonitor {
    /// Prepare one exact receive-side transformation classifier
    #[must_use]
    pub const fn new(
        receiver_mac: MacAddress,
        canary: &Canary,
        stack: QinQStack,
        limits: Limits,
    ) -> Self {
        Self {
            receiver_mac,
            identity: canary.identity(),
            sequence: canary.sequence(),
            nonce: canary.nonce(),
            stack,
            limits,
        }
    }

    /// Return the receive-side physical MAC identity
    #[must_use]
    pub const fn receiver_mac(&self) -> MacAddress {
        self.receiver_mac
    }

    /// Return the authenticated canary identity
    #[must_use]
    pub const fn identity(&self) -> CanaryIdentity {
        self.identity
    }

    /// Return the exact canary sequence expected by this cell
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Return the exact canary nonce expected by this cell
    #[must_use]
    pub const fn nonce(&self) -> [u8; l2_canary::NONCE_LEN] {
        self.nonce
    }

    /// Return the exact transmitted tag stack
    #[must_use]
    pub const fn stack(&self) -> QinQStack {
        self.stack
    }

    /// Return the admitted deadline and receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Collect until one exact HMAC-authenticated transformation is observed
    ///
    /// # Errors
    /// Returns preparation errors from the shared bounded receive session
    pub fn collect_until(
        &self,
        link: &mut impl ActiveLink,
        key: &SessionKey,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<ProviderQinQReport, RunError> {
        let mut observations = Vec::new();
        // Monitor stops on the first authenticated observation
        observations
            .try_reserve_exact(1)
            .map_err(|_| RunError::Allocation)?;
        let mut invalid_canaries = 0_u32;
        let mut unmatched_packets = 0_u32;
        let receiver = self.receiver_mac.bytes();
        let summary = session::run_listen_tag_stack_until(
            link,
            self.limits,
            cancelled,
            deadline,
            self.stack.outer().tpid().wire(),
            self.stack.outer().vlan(),
            self.stack.inner().tpid().wire(),
            self.stack.inner().vlan(),
            |frame| {
                let Ok(ethernet) = l2_core::decode(frame.bytes()) else {
                    unmatched_packets += 1;
                    return false;
                };
                let Some(transformation) =
                    classify_tags(frame.metadata().vlan(), &ethernet.vlan_tags, self.stack)
                else {
                    unmatched_packets += 1;
                    return false;
                };
                if ethernet.field != FrameField::EtherType(ETHER_TYPE)
                    || (ethernet.destination != BROADCAST_MAC && ethernet.destination != receiver)
                {
                    unmatched_packets += 1;
                    return false;
                }
                let Ok(source_mac) = MacAddress::new(ethernet.source) else {
                    invalid_canaries += 1;
                    return false;
                };
                let Ok(verified) = l2_canary::verify_for(
                    UnverifiedCanary::new(ethernet.payload),
                    key,
                    &self.identity,
                ) else {
                    invalid_canaries += 1;
                    return false;
                };
                let canary = verified.as_canary();
                if canary.sequence() != self.sequence || canary.nonce() != self.nonce {
                    invalid_canaries += 1;
                    return false;
                }
                observations.push(ProviderQinQObservation {
                    source_mac,
                    destination_mac: ethernet.destination,
                    transformation,
                    verified,
                    frame,
                });
                true
            },
        )?;
        Ok(ProviderQinQReport {
            observations,
            invalid_canaries,
            unmatched_packets,
            summary,
        })
    }
}

fn classify_tags(
    auxiliary: Option<l2_capture::VlanAuxData>,
    tags: &[VlanTag],
    stack: QinQStack,
) -> Option<QinQTransformation> {
    // Reconstruct the effective tag stack when Linux RX offload strips the outer tag into auxiliary metadata
    let aux = auxiliary.map(|meta| VlanTag {
        tpid: meta.tpid,
        tci: meta.tci,
    });
    match (aux, tags) {
        (None, []) => Some(QinQTransformation::AllTagsPopped),
        (Some(inner), []) => {
            (inner == stack.inner().wire()).then_some(QinQTransformation::OuterTagPopped)
        }
        (None, [inner]) => {
            (*inner == stack.inner().wire()).then_some(QinQTransformation::OuterTagPopped)
        }
        (Some(outer), [inner]) => (outer == stack.outer().wire() && *inner == stack.inner().wire())
            .then_some(QinQTransformation::Intact),
        (None, [outer, inner]) => (*outer == stack.outer().wire()
            && *inner == stack.inner().wire())
        .then_some(QinQTransformation::Intact),
        _ => None,
    }
}

/// One exact authenticated provider-QinQ observation
#[derive(Clone, Debug)]
pub struct ProviderQinQObservation {
    source_mac: MacAddress,
    destination_mac: [u8; 6],
    transformation: QinQTransformation,
    verified: l2_canary::VerifiedCanary,
    frame: CapturedFrame,
}

impl ProviderQinQObservation {
    /// Return the observed Ethernet source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the observed Ethernet destination MAC
    #[must_use]
    pub const fn destination_mac(&self) -> [u8; 6] {
        self.destination_mac
    }

    /// Return the exact observed provider-edge transformation
    #[must_use]
    pub const fn transformation(&self) -> QinQTransformation {
        self.transformation
    }

    /// Return the verified canary metadata
    #[must_use]
    pub const fn verified(&self) -> &l2_canary::VerifiedCanary {
        &self.verified
    }

    /// Return the exact captured frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded provider-QinQ transformation report
#[derive(Debug)]
pub struct ProviderQinQReport {
    observations: Vec<ProviderQinQObservation>,
    invalid_canaries: u32,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl ProviderQinQReport {
    /// Return every exact authenticated observation
    #[must_use]
    pub fn observations(&self) -> &[ProviderQinQObservation] {
        &self.observations
    }

    /// Whether an authenticated matrix-cell canary arrived
    #[must_use]
    pub const fn arrived(&self) -> bool {
        !self.observations.is_empty()
    }

    /// Return authenticated-canary verification failures
    #[must_use]
    pub const fn invalid_canaries(&self) -> u32 {
        self.invalid_canaries
    }

    /// Return admitted frames that did not match the exact profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Return bounded receive accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
