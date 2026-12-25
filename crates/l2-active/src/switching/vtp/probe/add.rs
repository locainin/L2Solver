//! Digest-consistent VTP add-VLAN transactions and subset advertisements

use std::{net::Ipv4Addr, num::NonZeroU8, sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, collect_burst_until, deadline_for},
    wire::is_printable_ascii,
};

use super::super::VtpReport;
use super::encode::{
    build_database_frames, classify_vtp_frame, encode_records, encode_subset_database,
    run_database_transaction,
};
use super::types::{
    MAX_DOMAIN, VTP_ADD_INTERVAL, VTP_ADD_SENDS, VTP_DATABASE_SENDS, VTP_MAX_VLANS,
    VtpDatabaseSnapshot, VtpEthernetVlan, VtpProbeError, VtpVersion, printable, validate_database,
};

/// A digest-consistent Summary/Subset transaction adding one VLAN to a learned database
#[derive(Clone, Debug)]
pub struct VtpAddVlanTransactionProbe {
    source_mac: MacAddress,
    version: VtpVersion,
    domain: Vec<u8>,
    learned_revision: u32,
    revision: u32,
    updater: Ipv4Addr,
    added_vlan: VtpEthernetVlan,
    advertised_vlans: Vec<VtpEthernetVlan>,
    limits: Limits,
    frames: [Vec<u8>; VTP_DATABASE_SENDS as usize],
}

impl VtpAddVlanTransactionProbe {
    /// Add one typed VLAN to a complete learned database and advertise the next revision
    ///
    /// The learned database must be complete and contain unique VLAN identifiers. The generated
    /// Summary digest covers the exact complete Subset database sent by [`Self::run`].
    ///
    /// # Errors
    /// Rejects invalid scope, an incomplete database, a duplicate target, revision overflow, or
    /// an encoding failure
    pub fn from_learned_database(
        source_mac: MacAddress,
        domain: &[u8],
        learned_revision: u32,
        updater: Ipv4Addr,
        current_vlans: &[VtpEthernetVlan],
        added_vlan: VtpEthernetVlan,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        Self::build(
            source_mac,
            VtpVersion::Two,
            domain,
            learned_revision,
            updater,
            current_vlans,
            added_vlan,
            limits,
        )
    }

    /// Add one VLAN to a complete correlated snapshot while preserving its version and records
    ///
    /// # Errors
    /// Rejects duplicate IDs, revision overflow, invalid scope, or encoding failure
    pub fn from_snapshot(
        source_mac: MacAddress,
        updater: Ipv4Addr,
        snapshot: &VtpDatabaseSnapshot,
        added_vlan: VtpEthernetVlan,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        Self::build(
            source_mac,
            snapshot.version,
            &snapshot.domain,
            snapshot.revision,
            updater,
            &snapshot.vlans,
            added_vlan,
            limits,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "transaction reconstruction keeps every independently validated wire field explicit"
    )]
    fn build(
        source_mac: MacAddress,
        version: VtpVersion,
        domain: &[u8],
        learned_revision: u32,
        updater: Ipv4Addr,
        current_vlans: &[VtpEthernetVlan],
        added_vlan: VtpEthernetVlan,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        if !printable(domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if crate::validate_ipv4_target(updater).is_err() {
            return Err(VtpProbeError::InvalidUpdater);
        }
        validate_database(current_vlans)?;
        if current_vlans.len() == VTP_MAX_VLANS {
            return Err(VtpProbeError::InvalidDatabase);
        }
        if current_vlans.iter().any(|vlan| vlan.id == added_vlan.id) {
            return Err(VtpProbeError::ExistingTarget);
        }
        let revision = learned_revision
            .checked_add(1)
            .ok_or(VtpProbeError::RevisionOverflow)?;
        let mut advertised_vlans = Vec::new();
        advertised_vlans
            .try_reserve_exact(current_vlans.len() + 1)
            .map_err(|_| VtpProbeError::InvalidDatabase)?;
        advertised_vlans.extend_from_slice(current_vlans);
        advertised_vlans.push(added_vlan.clone());
        // Canonical ordering makes the digest and emitted database independent of capture order
        advertised_vlans.sort_unstable_by_key(|vlan| vlan.id);
        validate_database(&advertised_vlans)?;
        let frames = build_database_frames(
            source_mac,
            version,
            domain,
            revision,
            updater,
            &advertised_vlans,
        )?;
        Ok(Self {
            source_mac,
            version,
            domain: domain.to_vec(),
            learned_revision,
            revision,
            updater,
            added_vlan,
            advertised_vlans,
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

    /// Borrow the learned VTP management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    /// Return the revision observed before planning the transaction
    #[must_use]
    pub const fn learned_revision(&self) -> u32 {
        self.learned_revision
    }

    /// Return the next configuration revision advertised by the transaction
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Return the updater address covered by the Summary digest
    #[must_use]
    pub const fn updater(&self) -> Ipv4Addr {
        self.updater
    }

    /// Borrow the VLAN added to the learned database
    #[must_use]
    pub const fn added_vlan(&self) -> &VtpEthernetVlan {
        &self.added_vlan
    }

    /// Borrow the complete database advertised in the Subset
    #[must_use]
    pub fn advertised_vlans(&self) -> &[VtpEthernetVlan] {
        &self.advertised_vlans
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

/// Three exact `VTPv2` subset advertisements carrying one Ethernet VLAN record
#[derive(Clone, Debug)]
pub struct VtpAddVlanProbe {
    source_mac: MacAddress,
    domain: Vec<u8>,
    revision: u32,
    vlan_id: u16,
    vlan_name: Vec<u8>,
    limits: Limits,
    frame: Vec<u8>,
}

impl VtpAddVlanProbe {
    /// Encode one typed add-VLAN subset advertisement
    ///
    /// # Errors
    /// Rejects invalid domain, revision, VLAN, name, or Ethernet encoding
    pub fn new(
        source_mac: MacAddress,
        domain: &[u8],
        revision: u32,
        vlan_id: u16,
        vlan_name: &[u8],
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        if !is_printable_ascii(domain, 1, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if revision == 0 {
            return Err(VtpProbeError::InvalidRevision);
        }
        let vlan = VtpEthernetVlan::new(vlan_id, vlan_name)?;
        let records = encode_records(&[vlan])?;
        let frame =
            encode_subset_database(source_mac, VtpVersion::Two, domain, revision, &records)?;
        Ok(Self {
            source_mac,
            domain: domain.to_vec(),
            revision,
            vlan_id,
            vlan_name: vlan_name.to_vec(),
            limits,
            frame,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the advertised VTP management domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    /// Return the advertised configuration revision
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Return the advertised VLAN identifier
    #[must_use]
    pub const fn vlan_id(&self) -> u16 {
        self.vlan_id
    }

    /// Borrow the advertised VLAN name
    #[must_use]
    pub fn vlan_name(&self) -> &[u8] {
        &self.vlan_name
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free VTP subset frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run the finite advertisement under the configured timeout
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
        let repetitions = NonZeroU8::new(VTP_ADD_SENDS).unwrap_or(NonZeroU8::MIN);
        let collected = collect_burst_until(
            link,
            self.frame(),
            repetitions,
            VTP_ADD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_vtp_frame(frame),
        )?;
        Ok(VtpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
