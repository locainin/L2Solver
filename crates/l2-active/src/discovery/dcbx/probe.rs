//! Finite IEEE DCBX refresh and peer-posture probe

use std::{
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, deadline_for, run_burst_until},
};

use super::super::{
    DiscoveryObservation, DiscoveryProtocol, DiscoveryReport, decode, lldp_wire::LLDP_DESTINATION,
};
use super::types::{
    DCBX_MAX_SENDS, DcbxApplication, DcbxError, DcbxEts, DcbxPfc, DcbxProfile, DcbxReport,
};
use super::wire::{decode_peer_lldp, encode_frame};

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
pub(super) struct DcbxPeerIdentity {
    pub(super) chassis_id: Vec<u8>,
    pub(super) port_id: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct DecodedDcbxPeer {
    pub(super) identity: DcbxPeerIdentity,
    pub(super) ets: DcbxEts,
    pub(super) pfc: DcbxPfc,
    pub(super) applications: Vec<DcbxApplication>,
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
        let interval = Duration::from_secs(u64::from((profile.ttl_seconds() / 4).max(1)));
        if !crate::wire::fits_burst_timeout(send_count, interval, limits.timeout()) {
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
                    let mismatched = peer.ets != *self.profile.ets()
                        || peer.pfc != self.profile.pfc()
                        || peer.applications != self.profile.applications();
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
