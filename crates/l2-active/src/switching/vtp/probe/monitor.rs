//! Receive-only VTP database acquisition monitor and zero-follower request probe

use std::{sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, run_listen_until, send_only_until},
};

use super::super::{VtpEvidence, VtpMessageKind, wire};
use super::acquisition::{VtpDatabaseAcquisition, VtpDatabaseAcquisitionPlan};
use super::encode::encode_request;
use super::types::{MAX_DOMAIN, VtpDatabaseSnapshot, VtpProbeError, VtpVersion, printable};

/// Typed scope for one active request required by a zero-follower Summary
#[derive(Clone, Eq, PartialEq)]
pub struct VtpDatabaseRequestScope {
    peer: MacAddress,
    version: VtpVersion,
    domain: Vec<u8>,
    revision: u32,
    start_value: u16,
}

impl_redacted_debug!(VtpDatabaseRequestScope, |s| {
    "peer" => s.peer,
    "version" => s.version,
    "domain_len" => s.domain.len(),
    "revision" => s.revision,
    "start_value" => s.start_value,
});

impl VtpDatabaseRequestScope {
    /// Return the exact peer pinned from the Summary
    #[must_use]
    pub const fn peer(&self) -> MacAddress {
        self.peer
    }

    /// Return the observed VTP version
    #[must_use]
    pub const fn version(&self) -> VtpVersion {
        self.version
    }

    /// Borrow the observed management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    /// Return the revision that caused this request plan
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Return the first requested database value
    #[must_use]
    pub const fn start_value(&self) -> u16 {
        self.start_value
    }
}

/// Bounded result of correlating one VTP Summary and its complete follower set
pub struct VtpDatabaseAcquisitionReport {
    snapshot: Option<VtpDatabaseSnapshot>,
    request: Option<VtpDatabaseRequestScope>,
    rejected_messages: u32,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl_redacted_debug!(VtpDatabaseAcquisitionReport, |s| {
    "has_snapshot" => s.snapshot.is_some(),
    "request" => s.request,
    "rejected_messages" => s.rejected_messages,
    "unmatched_packets" => s.unmatched_packets,
    "stop_reason" => s.summary.stop_reason(),
    "received_packets" => s.summary.received_packets(),
});

impl VtpDatabaseAcquisitionReport {
    /// Borrow the complete correlated database when every declared follower arrived
    #[must_use]
    pub const fn snapshot(&self) -> Option<&VtpDatabaseSnapshot> {
        self.snapshot.as_ref()
    }

    /// Borrow the typed request scope when the Summary declared no followers
    #[must_use]
    pub const fn request(&self) -> Option<&VtpDatabaseRequestScope> {
        self.request.as_ref()
    }

    /// Count structurally valid VTP messages rejected by the pinned transaction state
    #[must_use]
    pub const fn rejected_messages(&self) -> u32 {
        self.rejected_messages
    }

    /// Count non-VTP or malformed frames ignored during acquisition
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow termination and capture-quality accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

/// Receive-only correlation of one peer and management domain into a complete database
#[derive(Clone, Eq, PartialEq)]
pub struct VtpDatabaseAcquisitionMonitor {
    peer: MacAddress,
    domain: Vec<u8>,
    limits: Limits,
}

impl_redacted_debug!(VtpDatabaseAcquisitionMonitor, |s| {
    "peer" => s.peer,
    "domain_len" => s.domain.len(),
    "limits" => s.limits,
});

impl VtpDatabaseAcquisitionMonitor {
    /// Pin one expected VTP peer and management domain
    ///
    /// # Errors
    /// Rejects an empty, oversized, or non-printable management domain
    pub fn new(peer: MacAddress, domain: &[u8], limits: Limits) -> Result<Self, VtpProbeError> {
        if !printable(domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        Ok(Self {
            peer,
            domain: domain.to_vec(),
            limits,
        })
    }

    /// Return the pinned peer identity
    #[must_use]
    pub const fn peer(&self) -> MacAddress {
        self.peer
    }

    /// Borrow the pinned management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    /// Return the finite receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Correlate under a shared absolute deadline
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<VtpDatabaseAcquisitionReport, RunError> {
        let mut acquisition: Option<VtpDatabaseAcquisition> = None;
        let mut snapshot = None;
        let mut request = None;
        let mut rejected_messages = 0_u32;
        let mut unmatched_packets = 0_u32;
        let summary = run_listen_until(link, self.limits, cancelled, deadline, |captured| {
            let Some(VtpEvidence::Message(message)) = wire::classify(captured.bytes()) else {
                unmatched_packets = unmatched_packets.saturating_add(1);
                return false;
            };
            if message.source_mac() != self.peer.bytes() || message.domain() != self.domain {
                rejected_messages = rejected_messages.saturating_add(1);
                return false;
            }
            if let Some(current) = acquisition.as_mut() {
                // Any valid Summary supersedes a stalled or outdated multi-follower sequence,
                // including a zero-follower Summary that requires an active Advertisement Request
                if matches!(message.kind(), VtpMessageKind::Summary { .. })
                    && let Ok(plan) = VtpDatabaseAcquisitionPlan::from_message(&message)
                {
                    return apply_acquisition_plan(plan, &mut acquisition, &mut request);
                }
                return match current.accept_owned_message(message) {
                    Ok(Some(complete)) => {
                        snapshot = Some(complete);
                        true
                    }
                    Ok(None) => false,
                    Err(_) => {
                        rejected_messages = rejected_messages.saturating_add(1);
                        false
                    }
                };
            }
            VtpDatabaseAcquisitionPlan::from_message(&message).map_or_else(
                |_| {
                    rejected_messages = rejected_messages.saturating_add(1);
                    false
                },
                |plan| apply_acquisition_plan(plan, &mut acquisition, &mut request),
            )
        })?;
        Ok(VtpDatabaseAcquisitionReport {
            snapshot,
            request,
            rejected_messages,
            unmatched_packets,
            summary,
        })
    }
}

impl_run_with_deadline!(VtpDatabaseAcquisitionMonitor, VtpDatabaseAcquisitionReport);

fn apply_acquisition_plan(
    plan: VtpDatabaseAcquisitionPlan,
    acquisition: &mut Option<VtpDatabaseAcquisition>,
    request: &mut Option<VtpDatabaseRequestScope>,
) -> bool {
    match plan {
        VtpDatabaseAcquisitionPlan::Collect(next) => {
            *acquisition = Some(next);
            false
        }
        VtpDatabaseAcquisitionPlan::Request {
            source_mac,
            version,
            domain,
            revision,
            start_value,
        } => {
            *acquisition = None;
            *request = Some(VtpDatabaseRequestScope {
                peer: source_mac,
                version,
                domain,
                revision,
                start_value,
            });
            true
        }
    }
}

/// One independently reconstructed VTP database advertisement request
#[derive(Clone, Eq, PartialEq)]
pub struct VtpDatabaseRequestProbe {
    source_mac: MacAddress,
    scope: VtpDatabaseRequestScope,
    limits: Limits,
    frame: Vec<u8>,
}

impl_redacted_debug!(VtpDatabaseRequestProbe, |s| {
    "source_mac" => s.source_mac,
    "scope" => s.scope,
    "limits" => s.limits,
    "frame_len" => s.frame.len(),
});

impl VtpDatabaseRequestProbe {
    /// Reconstruct one request from independently validated semantic fields
    ///
    /// This constructor is used across the privileged-helper boundary so the worker recreates the
    /// authorized frame instead of accepting caller-supplied Ethernet bytes.
    ///
    /// # Errors
    /// Rejects a source/peer loop or an invalid domain
    pub fn from_fields(
        source_mac: MacAddress,
        peer: MacAddress,
        version: VtpVersion,
        domain: &[u8],
        revision: u32,
        start_value: u16,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        Self::new(
            source_mac,
            VtpDatabaseRequestScope {
                peer,
                version,
                domain: domain.to_vec(),
                revision,
                start_value,
            },
            limits,
        )
    }

    /// Build one request from a zero-follower Summary scope
    ///
    /// # Errors
    /// Rejects a source/peer loop or an invalid domain
    pub fn new(
        source_mac: MacAddress,
        scope: VtpDatabaseRequestScope,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        if !printable(&scope.domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if source_mac == scope.peer {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        let frame = encode_request(source_mac, scope.version, &scope.domain, scope.start_value)?;
        Ok(Self {
            source_mac,
            scope,
            limits,
            frame,
        })
    }

    /// Return the selected interface source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the exact peer expected to answer
    #[must_use]
    pub const fn peer(&self) -> MacAddress {
        self.scope.peer
    }

    /// Return the requested VTP version
    #[must_use]
    pub const fn version(&self) -> VtpVersion {
        self.scope.version
    }

    /// Borrow the requested management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.scope.domain
    }

    /// Return the peer revision that caused this request
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.scope.revision
    }

    /// Return the requested starting value
    #[must_use]
    pub const fn start_value(&self) -> u16 {
        self.scope.start_value
    }

    /// Return the finite operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact request frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Submit exactly one typed request without claiming a database response
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Submit under a shared absolute deadline
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        send_only_until(link, self.frame(), self.limits, cancelled, deadline)
    }
}
