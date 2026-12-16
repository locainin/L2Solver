//! Bounded typed VTP VLAN advertisements and database transactions

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_codecs::switching::{VTP_MAX_TLVS, VtpFrame, VtpKind, VtpVlanRecord, VtpVlanTlv};
use l2_onpath::MacAddress;
use md5::{Digest, Md5};

use crate::{
    ActiveLink, Limits, RunError,
    session::{
        CollectAction, MAX_OBSERVATIONS, collect_burst_until, collect_sequence_until, deadline_for,
    },
    wire::{is_printable_ascii, valid_vlan, zero_pad},
};

use super::{VtpObservation, VtpReport, wire};

/// Fixed advertisement count for one VTP add-one-VLAN assessment
pub const VTP_ADD_SENDS: u8 = 3;
/// Fixed delay between VTP subset advertisements
pub const VTP_ADD_INTERVAL: Duration = Duration::from_millis(100);
/// Exact Summary/Subset message count for one database transaction
pub const VTP_DATABASE_SENDS: u8 = 2;
/// Fixed delay between database Summary and Subset messages
pub const VTP_DATABASE_INTERVAL: Duration = Duration::from_millis(100);
/// Exact Summary/Subset message count for a delete assessment
pub const VTP_DELETE_SENDS: u8 = VTP_DATABASE_SENDS;
/// Fixed delay between delete Summary and Subset messages
pub const VTP_DELETE_INTERVAL: Duration = VTP_DATABASE_INTERVAL;

const MAX_DOMAIN: usize = 32;
const MAX_VLAN_NAME: usize = 32;
const VTP_SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 3];
const VTP_MAX_VLANS: usize = 64;
const VTP_SUMMARY_LEN: usize = 72;
const VTP_SUBSET_HEADER_LEN: usize = 40;
const VTP_DIGEST_PADDING: [u8; 16] = [0; 16];

/// A typed VTP assessment could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum VtpProbeError {
    /// The VTP domain must contain one through 32 printable bytes
    InvalidDomain,
    /// The configuration revision must be nonzero
    InvalidRevision,
    /// The VLAN ID must be 1 through 4094
    InvalidVlan,
    /// The VLAN name must contain one through 32 printable bytes
    InvalidName,
    /// A database transaction requires one unique, bounded Ethernet VLAN database
    InvalidDatabase,
    /// The requested deletion did not remove a VLAN from the supplied database
    MissingTarget,
    /// An add transaction would create a duplicate VLAN identifier
    ExistingTarget,
    /// The learned revision cannot be incremented
    RevisionOverflow,
    /// The updater must be a usable unicast IPv4 address
    InvalidUpdater,
    /// The observed VTP message cannot participate in this database acquisition
    AcquisitionMismatch,
    /// The observed VTP version is outside the supported v1/v2 transaction profile
    InvalidVersion,
    /// The shared Ethernet encoder rejected the advertisement
    Encode(l2_core::EncodeError),
}

impl fmt::Display for VtpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain => {
                output.write_str("VTP domain must contain 1 through 32 printable ASCII bytes")
            }
            Self::InvalidRevision => output.write_str("VTP revision must be nonzero"),
            Self::InvalidVlan => output.write_str("VTP VLAN ID must be from 1 through 4094"),
            Self::InvalidName => {
                output.write_str("VTP VLAN name must contain 1 through 32 printable ASCII bytes")
            }
            Self::InvalidDatabase => output.write_str(
                "VTP database must contain 1 through 64 unique typed Ethernet VLAN records",
            ),
            Self::MissingTarget => {
                output.write_str("VTP delete target is absent from the supplied VLAN database")
            }
            Self::ExistingTarget => {
                output.write_str("VTP add target already exists in the supplied VLAN database")
            }
            Self::RevisionOverflow => {
                output.write_str("VTP learned revision cannot be incremented")
            }
            Self::InvalidUpdater => {
                output.write_str("VTP updater must be a usable unicast IPv4 address")
            }
            Self::AcquisitionMismatch => output.write_str(
                "VTP database acquisition received a mixed, duplicate, or unexpected message",
            ),
            Self::InvalidVersion => output.write_str("VTP transaction version must be 1 or 2"),
            Self::Encode(error) => {
                write!(output, "cannot encode VTP subset advertisement: {error}")
            }
        }
    }
}

/// Supported active VTP transaction versions
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtpVersion {
    /// VTP version 1
    One,
    /// VTP version 2
    Two,
}

impl VtpVersion {
    const fn wire(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

impl TryFrom<u8> for VtpVersion {
    type Error = VtpProbeError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            _ => Err(VtpProbeError::InvalidVersion),
        }
    }
}

/// One complete bounded VLAN record used to reconstruct a learned VTP database
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpEthernetVlan {
    id: u16,
    status: u8,
    vlan_type: u8,
    mtu: u16,
    said: u32,
    name: Vec<u8>,
    tlvs: Vec<VtpVlanTlv>,
}

impl VtpEthernetVlan {
    /// Build one active Ethernet VLAN with MTU 1500 and canonical SAID `100000 + id`
    ///
    /// # Errors
    /// Rejects reserved identifiers and non-printable or oversized names
    pub fn new(id: u16, name: &[u8]) -> Result<Self, VtpProbeError> {
        if !valid_vlan(id) {
            return Err(VtpProbeError::InvalidVlan);
        }
        if !is_printable_ascii(name, 1, MAX_VLAN_NAME) {
            return Err(VtpProbeError::InvalidName);
        }
        Ok(Self {
            id,
            status: 0,
            vlan_type: 1,
            mtu: 1500,
            said: 100_000_u32 + u32::from(id),
            name: name.to_vec(),
            tlvs: Vec::new(),
        })
    }

    /// Preserve one structurally decoded VLAN record for a learned-database transaction
    ///
    /// # Errors
    /// Rejects an unusable identifier, oversized name, nested-field overflow, or a record whose
    /// encoded length cannot fit the VTP one-byte record-length field
    pub fn from_record(record: &VtpVlanRecord) -> Result<Self, VtpProbeError> {
        Self::from_fields(
            record.id,
            record.status,
            record.vlan_type,
            record.mtu,
            record.said,
            &record.name,
            &record.tlvs,
        )
    }

    /// Build one complete typed VLAN record for an explicit database snapshot
    ///
    /// # Errors
    /// Applies the same bounds and structural validation as a decoded VTP record
    pub fn from_fields(
        id: u16,
        status: u8,
        vlan_type: u8,
        mtu: u16,
        said: u32,
        name: &[u8],
        tlvs: &[VtpVlanTlv],
    ) -> Result<Self, VtpProbeError> {
        if !valid_vlan(id)
            || name.is_empty()
            || name.len() > MAX_VLAN_NAME
            || tlvs.len() > VTP_MAX_TLVS
        {
            return Err(VtpProbeError::InvalidDatabase);
        }
        let extension_len = tlvs.iter().try_fold(0_usize, |total, tlv| {
            if tlv.values.len() > usize::from(u8::MAX) {
                return None;
            }
            total.checked_add(2 + tlv.values.len() * 2)
        });
        let Some(extension_len) = extension_len else {
            return Err(VtpProbeError::InvalidDatabase);
        };
        let record_len = 12_usize
            .checked_add(name.len().div_ceil(4) * 4)
            .and_then(|length| length.checked_add(extension_len))
            .ok_or(VtpProbeError::InvalidDatabase)?;
        if record_len > usize::from(u8::MAX) {
            return Err(VtpProbeError::InvalidDatabase);
        }
        Ok(Self {
            id,
            status,
            vlan_type,
            mtu,
            said,
            name: name.to_vec(),
            tlvs: tlvs.to_vec(),
        })
    }

    /// Return the VLAN identifier
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Borrow the exact VLAN name bytes
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }
    /// Return the exact learned VLAN status
    #[must_use]
    pub const fn status(&self) -> u8 {
        self.status
    }
    /// Return the exact learned media type
    #[must_use]
    pub const fn vlan_type(&self) -> u8 {
        self.vlan_type
    }
    /// Return the exact learned MTU
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }
    /// Return the exact learned SAID
    #[must_use]
    pub const fn said(&self) -> u32 {
        self.said
    }
    /// Borrow the exact bounded nested information fields
    #[must_use]
    pub fn tlvs(&self) -> &[VtpVlanTlv] {
        &self.tlvs
    }
}

/// One complete correlated VTP database learned from all declared subset followers
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpDatabaseSnapshot {
    source_mac: MacAddress,
    version: VtpVersion,
    domain: Vec<u8>,
    revision: u32,
    vlans: Vec<VtpEthernetVlan>,
}

impl VtpDatabaseSnapshot {
    /// Build one complete explicitly supplied database snapshot
    ///
    /// # Errors
    /// Rejects invalid domains, revisions, duplicate VLAN IDs, or record budgets
    pub fn from_fields(
        source_mac: MacAddress,
        version: VtpVersion,
        domain: &[u8],
        revision: u32,
        vlans: &[VtpEthernetVlan],
    ) -> Result<Self, VtpProbeError> {
        if !printable(domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if revision == 0 {
            return Err(VtpProbeError::InvalidRevision);
        }
        validate_database(vlans)?;
        Ok(Self {
            source_mac,
            version,
            domain: domain.to_vec(),
            revision,
            vlans: vlans.to_vec(),
        })
    }

    /// Return the source identity pinned for the acquisition
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }
    /// Return the learned VTP version
    #[must_use]
    pub const fn version(&self) -> VtpVersion {
        self.version
    }
    /// Borrow the exact learned domain
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.domain
    }
    /// Return the learned configuration revision
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }
    /// Borrow all learned VLAN records in declared subset-sequence order
    #[must_use]
    pub fn vlans(&self) -> &[VtpEthernetVlan] {
        &self.vlans
    }
}

/// Bounded next step after observing one VTP Summary advertisement
#[derive(Debug)]
pub enum VtpDatabaseAcquisitionPlan {
    /// The Summary declared no followers, so request the database from the first value
    Request {
        /// Source identity pinned from the Summary
        source_mac: MacAddress,
        /// Learned VTP version
        version: VtpVersion,
        /// Learned management domain
        domain: Vec<u8>,
        /// Learned configuration revision
        revision: u32,
        /// First requested database value
        start_value: u16,
    },
    /// Collect exactly the declared finite follower set
    Collect(VtpDatabaseAcquisition),
}

impl VtpDatabaseAcquisitionPlan {
    /// Plan a bounded acquisition from one structurally decoded Summary
    ///
    /// # Errors
    /// Rejects a non-Summary frame, invalid version/domain, or follower count above the VLAN
    /// record budget
    pub fn from_summary(source_mac: MacAddress, summary: &VtpFrame) -> Result<Self, VtpProbeError> {
        let version = VtpVersion::try_from(summary.version)?;
        if !is_printable_ascii(&summary.domain, 1, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        let VtpKind::Summary {
            revision,
            followers,
            ..
        } = &summary.kind
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        if *followers == 0 {
            return Ok(Self::Request {
                source_mac,
                version,
                domain: summary.domain.clone(),
                revision: *revision,
                start_value: 1,
            });
        }
        if usize::from(*followers) > VTP_MAX_VLANS {
            return Err(VtpProbeError::InvalidDatabase);
        }
        Ok(Self::Collect(VtpDatabaseAcquisition {
            source_mac,
            version,
            domain: summary.domain.clone(),
            revision: *revision,
            subsets: vec![None; usize::from(*followers)],
            received: 0,
        }))
    }
}

/// Correlates a finite declared set of VTP Subset followers into one complete snapshot
#[derive(Debug)]
pub struct VtpDatabaseAcquisition {
    source_mac: MacAddress,
    version: VtpVersion,
    domain: Vec<u8>,
    revision: u32,
    subsets: Vec<Option<Vec<VtpEthernetVlan>>>,
    received: usize,
}

impl VtpDatabaseAcquisition {
    /// Accept one correlated Subset and return a snapshot only after every sequence is present
    ///
    /// # Errors
    /// Rejects mixed sources, versions, domains, revisions, duplicate/out-of-range sequences,
    /// duplicate VLAN IDs, or a database exceeding the fixed record/TLV budgets
    pub fn accept_subset(
        &mut self,
        source_mac: MacAddress,
        subset: &VtpFrame,
    ) -> Result<Option<VtpDatabaseSnapshot>, VtpProbeError> {
        if source_mac != self.source_mac
            || VtpVersion::try_from(subset.version)? != self.version
            || subset.domain != self.domain
        {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        let VtpKind::Subset {
            revision,
            sequence,
            vlans,
        } = &subset.kind
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        let index = usize::from(*sequence)
            .checked_sub(1)
            .ok_or(VtpProbeError::AcquisitionMismatch)?;
        if *revision != self.revision {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        let slot = self
            .subsets
            .get_mut(index)
            .ok_or(VtpProbeError::AcquisitionMismatch)?;
        if slot.is_some() {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        let decoded = vlans
            .iter()
            .map(VtpEthernetVlan::from_record)
            .collect::<Result<Vec<_>, _>>()?;
        *slot = Some(decoded);
        self.received += 1;
        if self.received != self.subsets.len() {
            return Ok(None);
        }

        let mut database = Vec::new();
        for records in &self.subsets {
            let records = records.as_ref().ok_or(VtpProbeError::AcquisitionMismatch)?;
            if database.len() + records.len() > VTP_MAX_VLANS {
                return Err(VtpProbeError::InvalidDatabase);
            }
            database.extend(records.iter().cloned());
        }
        validate_database(&database)?;
        Ok(Some(VtpDatabaseSnapshot {
            source_mac: self.source_mac,
            version: self.version,
            domain: self.domain.clone(),
            revision: self.revision,
            vlans: database,
        }))
    }
}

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

fn validate_database(vlans: &[VtpEthernetVlan]) -> Result<(), VtpProbeError> {
    if vlans.is_empty() || vlans.len() > VTP_MAX_VLANS {
        return Err(VtpProbeError::InvalidDatabase);
    }
    for (index, vlan) in vlans.iter().enumerate() {
        if vlans
            .iter()
            .take(index)
            .any(|earlier| earlier.id == vlan.id)
        {
            return Err(VtpProbeError::InvalidDatabase);
        }
    }
    if vlans.iter().map(|vlan| vlan.tlvs.len()).sum::<usize>() > VTP_MAX_TLVS {
        return Err(VtpProbeError::InvalidDatabase);
    }
    Ok(())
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
    if removed {
        Ok(retained)
    } else {
        Err(VtpProbeError::MissingTarget)
    }
}

impl std::error::Error for VtpProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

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
        let mut advertised_vlans = Vec::new();
        advertised_vlans
            .try_reserve_exact(current_vlans.len() + 1)
            .map_err(|_| VtpProbeError::InvalidDatabase)?;
        advertised_vlans.extend_from_slice(current_vlans);
        advertised_vlans.push(added_vlan.clone());
        // Canonical ordering makes the digest and emitted database independent of capture order
        advertised_vlans.sort_unstable_by_key(|vlan| vlan.id);

        Self::build(
            source_mac,
            VtpVersion::Two,
            domain,
            learned_revision,
            updater,
            advertised_vlans,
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
        validate_database(&snapshot.vlans)?;
        if snapshot.vlans.len() == VTP_MAX_VLANS {
            return Err(VtpProbeError::InvalidDatabase);
        }
        if snapshot.vlans.iter().any(|vlan| vlan.id == added_vlan.id) {
            return Err(VtpProbeError::ExistingTarget);
        }
        let mut advertised_vlans = snapshot.vlans.clone();
        let insertion = advertised_vlans
            .iter()
            .position(|vlan| vlan.id > added_vlan.id)
            .unwrap_or(advertised_vlans.len());
        advertised_vlans.insert(insertion, added_vlan.clone());
        Self::build(
            source_mac,
            snapshot.version,
            &snapshot.domain,
            snapshot.revision,
            updater,
            advertised_vlans,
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
        advertised_vlans: Vec<VtpEthernetVlan>,
        added_vlan: VtpEthernetVlan,
        limits: Limits,
    ) -> Result<Self, VtpProbeError> {
        if !printable(domain, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if crate::validate_ipv4_target(updater).is_err() {
            return Err(VtpProbeError::InvalidUpdater);
        }
        let revision = learned_revision
            .checked_add(1)
            .ok_or(VtpProbeError::RevisionOverflow)?;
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

fn printable(value: &[u8], maximum: usize) -> bool {
    is_printable_ascii(value, 1, maximum)
}

fn build_database_frames(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    updater: Ipv4Addr,
    vlans: &[VtpEthernetVlan],
) -> Result<[Vec<u8>; VTP_DATABASE_SENDS as usize], VtpProbeError> {
    let records = encode_records(vlans)?;
    let summary = encode_summary(source_mac, version, domain, revision, updater, &records)?;
    let subset = encode_subset_database(source_mac, version, domain, revision, &records)?;
    let target_len = summary.len().max(subset.len());
    Ok([
        pad_frame(summary, target_len),
        pad_frame(subset, target_len),
    ])
}

fn encode_records(vlans: &[VtpEthernetVlan]) -> Result<Vec<u8>, VtpProbeError> {
    let mut total_len = 0_usize;
    for vlan in vlans {
        let padded_name_len = vlan.name.len().div_ceil(4) * 4;
        let extension_len = vlan
            .tlvs
            .iter()
            .try_fold(0_usize, |acc, tlv| {
                acc.checked_add(2 + tlv.values.len() * 2)
            })
            .ok_or(VtpProbeError::InvalidDatabase)?;
        let record_len = 12_usize
            .checked_add(padded_name_len)
            .and_then(|length| length.checked_add(extension_len))
            .ok_or(VtpProbeError::InvalidDatabase)?;
        total_len = total_len
            .checked_add(record_len)
            .ok_or(VtpProbeError::InvalidDatabase)?;
    }
    let mut records = Vec::with_capacity(total_len);
    for vlan in vlans {
        let padded_name_len = vlan.name.len().div_ceil(4) * 4;
        let extension_len: usize = vlan.tlvs.iter().map(|tlv| 2 + tlv.values.len() * 2).sum();
        let record_len = 12 + padded_name_len + extension_len;
        records.extend_from_slice(&[
            u8::try_from(record_len).map_err(|_| VtpProbeError::InvalidDatabase)?,
            vlan.status,
            vlan.vlan_type,
            u8::try_from(vlan.name.len()).map_err(|_| VtpProbeError::InvalidDatabase)?,
        ]);
        records.extend_from_slice(&vlan.id.to_be_bytes());
        records.extend_from_slice(&vlan.mtu.to_be_bytes());
        records.extend_from_slice(&vlan.said.to_be_bytes());
        records.extend_from_slice(&vlan.name);
        records.resize(records.len() + padded_name_len - vlan.name.len(), 0);
        for tlv in &vlan.tlvs {
            records.push(tlv.tag);
            records
                .push(u8::try_from(tlv.values.len()).map_err(|_| VtpProbeError::InvalidDatabase)?);
            for value in &tlv.values {
                records.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
    Ok(records)
}

fn encode_summary(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    updater: Ipv4Addr,
    records: &[u8],
) -> Result<Vec<u8>, VtpProbeError> {
    let mut summary = Vec::with_capacity(VTP_SUMMARY_LEN);
    summary.extend_from_slice(&[
        version.wire(),
        1,
        1,
        u8::try_from(domain.len()).map_err(|_| VtpProbeError::InvalidDomain)?,
    ]);
    summary.extend_from_slice(domain);
    summary.resize(36, 0);
    summary.extend_from_slice(&revision.to_be_bytes());
    summary.extend_from_slice(&updater.octets());
    summary.extend_from_slice(&[0; 12]);
    summary.extend_from_slice(&[0; 16]);
    // Stream the VTP MD5 digest without allocating an intermediate concatenation buffer
    let mut hasher = Md5::new();
    hasher.update(VTP_DIGEST_PADDING);
    hasher.update(&summary);
    hasher.update(records);
    hasher.update(VTP_DIGEST_PADDING);
    let digest: [u8; 16] = hasher.finalize().into();
    summary
        .get_mut(56..72)
        .ok_or(VtpProbeError::InvalidDatabase)?
        .copy_from_slice(&digest);
    encode_vtp_envelope(source_mac, &summary).map_err(VtpProbeError::Encode)
}

fn encode_subset_database(
    source_mac: MacAddress,
    version: VtpVersion,
    domain: &[u8],
    revision: u32,
    records: &[u8],
) -> Result<Vec<u8>, VtpProbeError> {
    let mut subset = Vec::with_capacity(VTP_SUBSET_HEADER_LEN + records.len());
    subset.extend_from_slice(&[
        version.wire(),
        2,
        1,
        u8::try_from(domain.len()).map_err(|_| VtpProbeError::InvalidDomain)?,
    ]);
    subset.extend_from_slice(domain);
    subset.resize(36, 0);
    subset.extend_from_slice(&revision.to_be_bytes());
    subset.extend_from_slice(records);
    encode_vtp_envelope(source_mac, &subset).map_err(VtpProbeError::Encode)
}

fn encode_vtp_envelope(
    source_mac: MacAddress,
    vtp: &[u8],
) -> Result<Vec<u8>, l2_core::EncodeError> {
    let mut payload = Vec::with_capacity(VTP_SNAP.len() + vtp.len());
    payload.extend_from_slice(&VTP_SNAP);
    payload.extend_from_slice(vtp);
    let pad_len = 46_usize.saturating_sub(payload.len());
    let ethernet = l2_core::EthernetFrame {
        destination: crate::cisco_snap::CISCO_MULTICAST,
        source: source_mac.bytes(),
        vlan_tags: Vec::new(),
        field: l2_core::FrameField::Length(u16::try_from(payload.len()).unwrap_or(u16::MAX)),
        payload: &payload,
        padding: zero_pad(pad_len).unwrap_or(&[]),
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

fn pad_frame(mut frame: Vec<u8>, target_len: usize) -> Vec<u8> {
    frame.resize(target_len, 0);
    frame
}

fn classify_vtp_frame(frame: l2_capture::CapturedFrame) -> CollectAction<VtpObservation> {
    wire::classify(frame.bytes()).map_or(CollectAction::Unmatched, |evidence| {
        CollectAction::Retain(VtpObservation { frame, evidence })
    })
}

fn run_database_transaction(
    frames: &[Vec<u8>; VTP_DATABASE_SENDS as usize],
    limits: Limits,
    link: &mut impl ActiveLink,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<VtpReport, RunError> {
    let collected = collect_sequence_until(
        link,
        frames.iter().map(Vec::as_slice),
        VTP_DATABASE_INTERVAL,
        limits,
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
