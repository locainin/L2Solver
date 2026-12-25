//! Bounded typed Cisco PVST+ per-VLAN matrix assessments

use std::{num::NonZeroU8, sync::atomic::AtomicBool, time::Instant};

use l2_capture::CapturedFrame;
use l2_core::{FrameField, MacAddress};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
};

use super::mstp::{
    EXTENDED_STP_INTERVAL, EXTENDED_STP_MAX_SENDS, ExtendedStpError, validate_schedule,
};
use super::wire::{PVST_DESTINATION, PVST_SNAP, encode_pvst, strict_pvst_vlan};

/// One correlated PVST+ peer Configuration BPDU and originating VLAN
#[derive(Debug)]
pub struct PvstObservation {
    frame: CapturedFrame,
    vlan: u16,
}

impl PvstObservation {
    /// Borrow the exact captured peer frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }

    /// Return the correlated originating VLAN
    #[must_use]
    pub const fn vlan(&self) -> u16 {
        self.vlan
    }
}

/// Result of one finite per-VLAN PVST+ matrix
#[derive(Debug)]
pub struct PvstReport {
    observations: Vec<PvstObservation>,
    unmatched_packets: u32,
    summary: RunSummary,
}

impl PvstReport {
    /// Borrow correlated peer advertisements
    #[must_use]
    pub fn observations(&self) -> &[PvstObservation] {
        &self.observations
    }

    /// Return candidate packets outside the selected VLAN matrix
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Borrow common transport and capture accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

/// One exact PVST+ Configuration BPDU per selected VLAN
#[derive(Clone, Debug)]
pub struct PvstProbe {
    source_mac: MacAddress,
    root_mac: MacAddress,
    vlans: Vec<u16>,
    limits: Limits,
    frames: Vec<Vec<u8>>,
}

impl PvstProbe {
    /// Build a finite per-VLAN matrix using priority-zero extended system IDs
    ///
    /// # Errors
    /// Rejects ambiguous identities, invalid VLAN matrices, impossible schedules, or encoding failure
    pub fn new(
        source_mac: MacAddress,
        root_mac: MacAddress,
        vlans: &[u16],
        limits: Limits,
    ) -> Result<Self, ExtendedStpError> {
        if source_mac == root_mac {
            return Err(ExtendedStpError::AmbiguousIdentity);
        }
        if vlans.is_empty()
            || vlans.len() > usize::from(EXTENDED_STP_MAX_SENDS)
            || vlans.iter().any(|vlan| !crate::wire::valid_vlan(*vlan))
            || vlans
                .iter()
                .enumerate()
                .any(|(index, vlan)| vlans.get(..index).is_some_and(|prior| prior.contains(vlan)))
        {
            return Err(ExtendedStpError::InvalidVlanMatrix);
        }
        let sends = NonZeroU8::new(
            u8::try_from(vlans.len()).map_err(|_| ExtendedStpError::InvalidVlanMatrix)?,
        )
        .ok_or(ExtendedStpError::InvalidVlanMatrix)?;
        validate_schedule(sends, limits)?;
        let frames = vlans
            .iter()
            .map(|vlan| encode_pvst(source_mac, root_mac, *vlan))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            source_mac,
            root_mac,
            vlans: vlans.to_vec(),
            limits,
            frames,
        })
    }

    /// Borrow the VLAN matrix in exact execution order
    #[must_use]
    pub fn vlans(&self) -> &[u16] {
        &self.vlans
    }

    /// Borrow the exact indexed frame sequence
    #[must_use]
    pub fn frames(&self) -> &[Vec<u8>] {
        &self.frames
    }

    /// Return the advertising source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the claimed root identity
    #[must_use]
    pub const fn root_mac(&self) -> MacAddress {
        self.root_mac
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the finite matrix and correlate PVST+ peer advertisements
    ///
    /// # Errors
    /// Returns a bounded transport, allocation, deadline, or capture-accounting error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<PvstReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline no later than the admitted timeout
    ///
    /// # Errors
    /// Returns a bounded transport, allocation, deadline, or capture-accounting error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<PvstReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(Vec::as_slice),
            EXTENDED_STP_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                self.matching_vlan(&frame)
                    .map_or(CollectAction::Unmatched, |vlan| {
                        CollectAction::Retain(PvstObservation { frame, vlan })
                    })
            },
        )?;
        Ok(PvstReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }

    fn matching_vlan(&self, frame: &CapturedFrame) -> Option<u16> {
        let ethernet = l2_core::decode(frame.bytes()).ok()?;
        if ethernet.destination != PVST_DESTINATION
            || ethernet.source == self.source_mac.bytes()
            || MacAddress::new(ethernet.source).is_err()
            || !ethernet.vlan_tags.is_empty()
            || !matches!(ethernet.field, FrameField::Length(_))
        {
            return None;
        }
        let bpdu = ethernet.payload.strip_prefix(&PVST_SNAP)?;
        let vlan = strict_pvst_vlan(bpdu)?;
        self.vlans.contains(&vlan).then_some(vlan)
    }
}
