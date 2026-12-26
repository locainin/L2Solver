//! Correlating VTP Summary and Subset followers into a complete database snapshot

use l2_codecs::switching::{VTP_MAX_TLVS, VtpFrame, VtpKind};
use l2_core::MacAddress;

use crate::wire::is_printable_ascii;

use super::super::{VtpMessage, VtpMessageKind};
use super::types::{
    MAX_DOMAIN, VTP_MAX_VLANS, VtpDatabaseSnapshot, VtpEthernetVlan, VtpProbeError, VtpVersion,
    mark_vlan_id, vlan_from_observed, vlan_from_owned,
};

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
        let VtpKind::Summary {
            revision,
            followers,
            ..
        } = &summary.kind
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        Self::from_summary_parts(
            source_mac,
            summary.version,
            &summary.domain,
            *revision,
            *followers,
        )
    }

    /// Plan from one structurally checked observation without exposing retained raw bytes
    ///
    /// # Errors
    /// Applies the same version, domain, kind, and follower bounds as [`Self::from_summary`]
    pub fn from_message(message: &VtpMessage) -> Result<Self, VtpProbeError> {
        let VtpMessageKind::Summary {
            revision,
            followers,
            ..
        } = message.kind()
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        let source_mac = MacAddress::new(message.source_mac())
            .map_err(|_| VtpProbeError::AcquisitionMismatch)?;
        Self::from_summary_parts(
            source_mac,
            message.version(),
            message.domain(),
            *revision,
            *followers,
        )
    }

    fn from_summary_parts(
        source_mac: MacAddress,
        version: u8,
        domain: &[u8],
        revision: u32,
        followers: u8,
    ) -> Result<Self, VtpProbeError> {
        let version = VtpVersion::try_from(version)?;
        if !is_printable_ascii(domain, 1, MAX_DOMAIN) {
            return Err(VtpProbeError::InvalidDomain);
        }
        if followers == 0 {
            return Ok(Self::Request {
                source_mac,
                version,
                domain: domain.to_vec(),
                revision,
                start_value: 1,
            });
        }
        if revision == 0 {
            return Err(VtpProbeError::InvalidRevision);
        }
        if usize::from(followers) > VTP_MAX_VLANS {
            return Err(VtpProbeError::InvalidDatabase);
        }
        Ok(Self::Collect(VtpDatabaseAcquisition {
            source_mac,
            version,
            domain: domain.to_vec(),
            revision,
            subsets: vec![None; usize::from(followers)],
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
        let VtpKind::Subset {
            revision,
            sequence,
            vlans,
        } = &subset.kind
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        let index = self.validate_subset_header(
            source_mac,
            subset.version,
            &subset.domain,
            *revision,
            *sequence,
        )?;
        let decoded = vlans
            .iter()
            .map(VtpEthernetVlan::from_record)
            .collect::<Result<Vec<_>, _>>()?;
        self.commit_subset(index, decoded)
    }

    /// Accept one structurally checked observed Subset
    ///
    /// # Errors
    /// Applies the same pinned source, revision, sequence, and database checks as
    /// [`Self::accept_subset`]
    pub fn accept_message(
        &mut self,
        message: &VtpMessage,
    ) -> Result<Option<VtpDatabaseSnapshot>, VtpProbeError> {
        let VtpMessageKind::Subset {
            revision,
            sequence,
            vlans,
        } = message.kind()
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        let source_mac = MacAddress::new(message.source_mac())
            .map_err(|_| VtpProbeError::AcquisitionMismatch)?;
        let index = self.validate_subset_header(
            source_mac,
            message.version(),
            message.domain(),
            *revision,
            *sequence,
        )?;
        let decoded = vlans
            .iter()
            .map(vlan_from_observed)
            .collect::<Result<Vec<_>, _>>()?;
        self.commit_subset(index, decoded)
    }

    pub(super) fn accept_owned_message(
        &mut self,
        message: VtpMessage,
    ) -> Result<Option<VtpDatabaseSnapshot>, VtpProbeError> {
        let VtpMessageKind::Subset {
            revision,
            sequence,
            vlans,
        } = message.kind
        else {
            return Err(VtpProbeError::AcquisitionMismatch);
        };
        let source_mac =
            MacAddress::new(message.source).map_err(|_| VtpProbeError::AcquisitionMismatch)?;
        let index = self.validate_subset_header(
            source_mac,
            message.version,
            &message.domain,
            revision,
            sequence,
        )?;
        let mut decoded = Vec::new();
        decoded
            .try_reserve_exact(vlans.len())
            .map_err(|_| VtpProbeError::InvalidDatabase)?;
        for vlan in vlans {
            decoded.push(vlan_from_owned(vlan)?);
        }
        self.commit_subset(index, decoded)
    }

    fn validate_subset_header(
        &self,
        source_mac: MacAddress,
        version: u8,
        domain: &[u8],
        revision: u32,
        sequence: u8,
    ) -> Result<usize, VtpProbeError> {
        if self.received >= self.subsets.len()
            || source_mac != self.source_mac
            || VtpVersion::try_from(version)? != self.version
            || domain != self.domain
            || revision != self.revision
        {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        let index = usize::from(sequence)
            .checked_sub(1)
            .ok_or(VtpProbeError::AcquisitionMismatch)?;
        let slot = self
            .subsets
            .get(index)
            .ok_or(VtpProbeError::AcquisitionMismatch)?;
        if slot.is_some() {
            return Err(VtpProbeError::AcquisitionMismatch);
        }
        Ok(index)
    }

    fn commit_subset(
        &mut self,
        index: usize,
        decoded: Vec<VtpEthernetVlan>,
    ) -> Result<Option<VtpDatabaseSnapshot>, VtpProbeError> {
        let expected = self.subsets.len();
        if self.received + 1 != expected {
            if let Some(slot) = self.subsets.get_mut(index) {
                *slot = Some(decoded);
            }
            self.received += 1;
            return Ok(None);
        }

        // Validate the combined VLAN table before moving any stored subset out of state
        let mut total_vlans = 0_usize;
        let mut total_tlvs = 0_usize;
        let mut seen = [0_u64; 64];
        for (slot_index, records) in self.subsets.iter().enumerate() {
            let records = if slot_index == index {
                decoded.as_slice()
            } else {
                records
                    .as_deref()
                    .ok_or(VtpProbeError::AcquisitionMismatch)?
            };
            total_vlans += records.len();
            if total_vlans > VTP_MAX_VLANS {
                return Err(VtpProbeError::InvalidDatabase);
            }
            for vlan in records {
                if !mark_vlan_id(&mut seen, vlan.id) {
                    return Err(VtpProbeError::InvalidDatabase);
                }
                total_tlvs += vlan.tlvs.len();
            }
        }
        if total_vlans == 0 || total_tlvs > VTP_MAX_TLVS {
            return Err(VtpProbeError::InvalidDatabase);
        }

        let mut database = Vec::new();
        database
            .try_reserve_exact(total_vlans)
            .map_err(|_| VtpProbeError::InvalidDatabase)?;
        let mut decoded = Some(decoded);
        for (slot_index, slot) in self.subsets.iter_mut().enumerate() {
            let chunk = if slot_index == index {
                decoded.take()
            } else {
                slot.take()
            }
            .ok_or(VtpProbeError::AcquisitionMismatch)?;
            database.extend(chunk);
        }
        self.received += 1;
        Ok(Some(VtpDatabaseSnapshot {
            source_mac: self.source_mac,
            version: self.version,
            domain: self.domain.clone(),
            revision: self.revision,
            vlans: database,
        }))
    }
}
