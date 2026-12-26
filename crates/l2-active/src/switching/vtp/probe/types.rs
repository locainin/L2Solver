//! Shared VTP probe types, error definitions, and database validation

use std::{fmt, time::Duration};

use l2_codecs::switching::{VTP_MAX_TLVS, VtpVlanRecord, VtpVlanTlv};
use l2_core::MacAddress;

use crate::wire::{is_printable_ascii, valid_vlan};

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

pub(super) const MAX_DOMAIN: usize = 32;
pub(super) const MAX_VLAN_NAME: usize = 32;
pub(super) const VTP_SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 3];
pub(super) const VTP_MAX_VLANS: usize = 64;
pub(super) const VTP_SUMMARY_LEN: usize = 72;
pub(super) const VTP_SUBSET_HEADER_LEN: usize = 40;
pub(super) const VTP_DIGEST_PADDING: [u8; 16] = [0; 16];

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
    pub(super) const fn wire(self) -> u8 {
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
    pub(super) id: u16,
    pub(super) status: u8,
    pub(super) vlan_type: u8,
    pub(super) mtu: u16,
    pub(super) said: u32,
    pub(super) name: Vec<u8>,
    pub(super) tlvs: Vec<VtpVlanTlv>,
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
        validate_vlan_fields(id, name, tlvs)?;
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

    pub(super) fn from_parts(
        id: u16,
        status: u8,
        vlan_type: u8,
        mtu: u16,
        said: u32,
        name: Vec<u8>,
        tlvs: Vec<VtpVlanTlv>,
    ) -> Result<Self, VtpProbeError> {
        validate_vlan_fields(id, &name, &tlvs)?;
        Ok(Self {
            id,
            status,
            vlan_type,
            mtu,
            said,
            name,
            tlvs,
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
    pub(super) source_mac: MacAddress,
    pub(super) version: VtpVersion,
    pub(super) domain: Vec<u8>,
    pub(super) revision: u32,
    pub(super) vlans: Vec<VtpEthernetVlan>,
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

fn validate_vlan_fields(id: u16, name: &[u8], tlvs: &[VtpVlanTlv]) -> Result<(), VtpProbeError> {
    if !valid_vlan(id) || name.is_empty() || name.len() > MAX_VLAN_NAME || tlvs.len() > VTP_MAX_TLVS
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
    Ok(())
}

pub(super) fn mark_vlan_id(seen: &mut [u64; 64], id: u16) -> bool {
    let Some(word) = seen.get_mut(usize::from(id >> 6)) else {
        return false;
    };
    let bit = 1_u64 << (id & 63);
    if *word & bit != 0 {
        return false;
    }
    *word |= bit;
    true
}

pub(super) fn validate_database(vlans: &[VtpEthernetVlan]) -> Result<(), VtpProbeError> {
    if vlans.is_empty() || vlans.len() > VTP_MAX_VLANS {
        return Err(VtpProbeError::InvalidDatabase);
    }
    let mut seen = [0_u64; 64];
    let mut total_tlvs = 0_usize;
    for vlan in vlans {
        if !mark_vlan_id(&mut seen, vlan.id) {
            return Err(VtpProbeError::InvalidDatabase);
        }
        total_tlvs += vlan.tlvs.len();
    }
    if total_tlvs > VTP_MAX_TLVS {
        return Err(VtpProbeError::InvalidDatabase);
    }
    Ok(())
}

impl std::error::Error for VtpProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

pub(super) fn printable(value: &[u8], maximum: usize) -> bool {
    is_printable_ascii(value, 1, maximum)
}

pub(super) fn vlan_from_observed(
    vlan: &super::super::VtpVlan,
) -> Result<VtpEthernetVlan, VtpProbeError> {
    VtpEthernetVlan::from_parts(
        vlan.id,
        vlan.status,
        vlan.vlan_type,
        vlan.mtu,
        vlan.said,
        vlan.name.clone(),
        vlan.tlvs.clone(),
    )
}

pub(super) fn vlan_from_owned(
    vlan: super::super::VtpVlan,
) -> Result<VtpEthernetVlan, VtpProbeError> {
    VtpEthernetVlan::from_parts(
        vlan.id,
        vlan.status,
        vlan.vlan_type,
        vlan.mtu,
        vlan.said,
        vlan.name,
        vlan.tlvs,
    )
}
