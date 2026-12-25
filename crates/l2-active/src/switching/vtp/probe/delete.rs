//! Digest-consistent VTP delete-VLAN database transactions

use std::{net::Ipv4Addr, sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{ActiveLink, Limits, RunError, session::deadline_for};

use super::super::VtpReport;
use super::encode::{build_database_frames, run_database_transaction};
use super::types::{
    MAX_DOMAIN, VTP_DATABASE_SENDS, VtpDatabaseSnapshot, VtpEthernetVlan, VtpProbeError,
    VtpVersion, printable, validate_database,
};

/// The bounded database mutation applied before advertising a higher revision
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtpDeleteMode {
    /// Remove one explicit VLAN identifier
    One(u16),
    /// Remove every supplied VLAN except Cisco's immutable default IDs
    AllUserVlans,
}

/// A complete VTP version 1 or 2 Summary/Subset transaction after deletion
#[derive(Clone, Debug)]
pub struct VtpDeleteVlanProbe {
    source_mac: MacAddress,
    version: VtpVersion,
    domain: Vec<u8>,
    revision: u32,
    updater: Ipv4Addr,
    mode: VtpDeleteMode,
    retained_vlans: Vec<VtpEthernetVlan>,
    limits: Limits,
    frames: [Vec<u8>; VTP_DATABASE_SENDS as usize],
}

impl VtpDeleteVlanProbe {
    /// Plan a delete transaction at exactly one revision above a learned database
    ///
    /// # Errors
    /// Rejects revision overflow or any input rejected by [`Self::new`]
    pub fn from_learned_database(
        source_mac: MacAddress,
        domain: &[u8],
        learned_revision: u32,
        updater: Ipv4Addr,
        current_vlans: &[VtpEthernetVlan],
        mode: VtpDeleteMode,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        let revision = learned_revision
            .checked_add(1)
            .ok_or(VtpProbeError::RevisionOverflow)?;
        Self::new(
            source_mac,
            domain,
            revision,
            updater,
            current_vlans,
            mode,
            limits,
        )
    }

    /// Plan a deletion from one complete correlated learned snapshot
    ///
    /// # Errors
    /// Rejects any snapshot or mutation rejected by the typed transaction planner
    pub fn from_snapshot(
        source_mac: MacAddress,
        updater: Ipv4Addr,
        snapshot: &VtpDatabaseSnapshot,
        mode: VtpDeleteMode,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        let revision = snapshot
            .revision
            .checked_add(1)
            .ok_or(VtpProbeError::RevisionOverflow)?;
        Self::new_with_version(
            source_mac,
            snapshot.version,
            &snapshot.domain,
            revision,
            updater,
            &snapshot.vlans,
            mode,
            limits,
        )
    }

    /// Build a digest-consistent Summary/Subset database transaction
    ///
    /// The input is a typed current database snapshot. Delete-one requires the target to be
    /// present. Delete-all-user preserves VLAN IDs 1 and 1002 through 1005 when supplied.
    ///
    /// # Errors
    /// Rejects invalid scope, duplicate records, an absent target, or encoding failures
    pub fn new(
        source_mac: MacAddress,
        domain: &[u8],
        revision: u32,
        updater: Ipv4Addr,
        current_vlans: &[VtpEthernetVlan],
        mode: VtpDeleteMode,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        Self::new_with_version(
            source_mac,
            VtpVersion::Two,
            domain,
            revision,
            updater,
            current_vlans,
            mode,
            limits,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "transaction reconstruction keeps every independently validated wire field explicit"
    )]
    fn new_with_version(
        source_mac: MacAddress,
        version: VtpVersion,
        domain: &[u8],
        revision: u32,
        updater: Ipv4Addr,
        current_vlans: &[VtpEthernetVlan],
        mode: VtpDeleteMode,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        if !printable(domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if revision == 0 {
            return Err(VtpProbeError::InvalidRevision);
        }
        if crate::validate_ipv4_target(updater).is_err() {
            return Err(VtpProbeError::InvalidUpdater);
        }
        validate_database(current_vlans)?;
        let retained_vlans = retained_database(current_vlans, mode)?;
        let frames = build_database_frames(
            source_mac,
            version,
            domain,
            revision,
            updater,
            &retained_vlans,
        )?;
        Ok(Self {
            source_mac,
            version,
            domain: domain.to_vec(),
            revision,
            updater,
            mode,
            retained_vlans,
            limits,
            frames,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the encoded transaction version
    #[must_use]
    pub const fn version(&self) -> VtpVersion {
        self.version
    }

    /// Borrow the VTP management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    /// Return the advertised higher configuration revision
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Return the typed updater address covered by the summary digest
    #[must_use]
    pub const fn updater(&self) -> Ipv4Addr {
        self.updater
    }

    /// Return the requested deletion mode
    #[must_use]
    pub const fn mode(&self) -> VtpDeleteMode {
        self.mode
    }

    /// Borrow the complete retained database advertised in the subset
    #[must_use]
    pub fn retained_vlans(&self) -> &[VtpEthernetVlan] {
        &self.retained_vlans
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact Summary and Subset Ethernet frames in transmit order
    #[must_use]
    pub const fn frames(&self) -> &[Vec<u8>; VTP_DATABASE_SENDS as usize] {
        &self.frames
    }

    /// Run the finite two-message transaction
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<VtpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<VtpReport, RunError> {
        run_database_transaction(&self.frames, self.limits, link, cancelled, deadline)
    }
}

fn retained_database(
    vlans: &[VtpEthernetVlan],
    mode: VtpDeleteMode,
) -> Result<Vec<VtpEthernetVlan>, VtpProbeError> {
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(vlans.len())
        .map_err(|_| VtpProbeError::InvalidDatabase)?;
    let mut removed = false;
    for vlan in vlans {
        let remove = match mode {
            VtpDeleteMode::One(target) => vlan.id == target,
            VtpDeleteMode::AllUserVlans => !matches!(vlan.id, 1 | 1002..=1005),
        };
        if remove {
            removed = true;
        } else {
            retained.push(vlan.clone());
        }
    }
    if !removed {
        return Err(VtpProbeError::MissingTarget);
    }
    // A valid VTP database must advertise at least one retained VLAN
    if retained.is_empty() {
        return Err(VtpProbeError::InvalidDatabase);
    }
    Ok(retained)
}
