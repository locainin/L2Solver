use crate::AuditError;
use serde::{Deserialize, Serialize};
use wifi_core::MacAddress;
use wifi_discovery::SecurityMode;

const MAX_NETWORKS: usize = 256;
const MAX_BSSIDS_PER_NETWORK: usize = 256;
const MAX_SECURITY_MODES: usize = 16;
const MAX_CHANNELS_PER_NETWORK: usize = 256;

/// Protected management frame expectation
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PmfRequirement {
    Optional,
    Capable,
    Required,
}

/// Expected properties for one SSID
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WirelessNetworkPolicy {
    ssid: Vec<u8>,
    allowed_bssids: Vec<MacAddress>,
    security_modes: Vec<SecurityMode>,
    pmf: PmfRequirement,
    wps_allowed: bool,
    allowed_channels: Vec<u16>,
}

impl WirelessNetworkPolicy {
    /// Create policy for one nonempty SSID
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when the SSID is outside the 1..=32 octet range
    pub fn new(ssid: Vec<u8>) -> Result<Self, AuditError> {
        validate_ssid(&ssid)?;
        Ok(Self {
            ssid,
            allowed_bssids: Vec::new(),
            security_modes: Vec::new(),
            pmf: PmfRequirement::Optional,
            wps_allowed: false,
            allowed_channels: Vec::new(),
        })
    }

    /// Set the bounded allowlist of BSSIDs
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when the list exceeds its resource ceiling
    pub fn with_allowed_bssids(mut self, mut values: Vec<MacAddress>) -> Result<Self, AuditError> {
        validate_count("BSSIDs", values.len(), MAX_BSSIDS_PER_NETWORK)?;
        values.sort();
        values.dedup();
        self.allowed_bssids = values;
        Ok(self)
    }

    /// Set the bounded set of accepted security modes
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when the list exceeds its resource ceiling
    pub fn with_security_modes(
        mut self,
        mut values: Vec<SecurityMode>,
    ) -> Result<Self, AuditError> {
        validate_count("security modes", values.len(), MAX_SECURITY_MODES)?;
        values.sort();
        values.dedup();
        self.security_modes = values;
        Ok(self)
    }

    #[must_use]
    pub const fn with_pmf(mut self, value: PmfRequirement) -> Self {
        self.pmf = value;
        self
    }

    #[must_use]
    pub const fn with_wps_allowed(mut self, value: bool) -> Self {
        self.wps_allowed = value;
        self
    }

    /// Set the bounded set of accepted radio channels
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] for channel zero or an oversized list
    pub fn with_allowed_channels(mut self, mut values: Vec<u16>) -> Result<Self, AuditError> {
        validate_count("channels", values.len(), MAX_CHANNELS_PER_NETWORK)?;
        if values.contains(&0) {
            return Err(AuditError::InvalidPolicy("wireless channel cannot be zero"));
        }
        values.sort_unstable();
        values.dedup();
        self.allowed_channels = values;
        Ok(self)
    }

    /// Validate deserialized or constructed network policy in-place without allocating
    pub(crate) fn validate(&self) -> Result<(), AuditError> {
        validate_ssid(&self.ssid)?;
        validate_count("BSSIDs", self.allowed_bssids.len(), MAX_BSSIDS_PER_NETWORK)?;
        validate_count(
            "security modes",
            self.security_modes.len(),
            MAX_SECURITY_MODES,
        )?;
        validate_count(
            "channels",
            self.allowed_channels.len(),
            MAX_CHANNELS_PER_NETWORK,
        )?;
        if self.allowed_channels.contains(&0) {
            return Err(AuditError::InvalidPolicy("wireless channel cannot be zero"));
        }
        if has_duplicates(&self.allowed_bssids)
            || has_duplicates(&self.security_modes)
            || has_duplicates(&self.allowed_channels)
        {
            return Err(AuditError::InvalidPolicy(
                "duplicate network expectations are not permitted",
            ));
        }
        Ok(())
    }

    pub(crate) fn ssid(&self) -> &[u8] {
        &self.ssid
    }

    pub(crate) fn allowed_bssids(&self) -> &[MacAddress] {
        &self.allowed_bssids
    }

    pub(crate) fn security_modes(&self) -> &[SecurityMode] {
        &self.security_modes
    }

    pub(crate) const fn pmf(&self) -> PmfRequirement {
        self.pmf
    }

    pub(crate) const fn wps_allowed(&self) -> bool {
        self.wps_allowed
    }

    pub(crate) fn allowed_channels(&self) -> &[u16] {
        &self.allowed_channels
    }
}

/// Wireless expectations across all surveyed SSIDs
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WirelessPolicy {
    networks: Vec<WirelessNetworkPolicy>,
    unlisted_ssids_forbidden: bool,
}

impl WirelessPolicy {
    /// Create a checked policy with unique SSIDs
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] for duplicate SSIDs, invalid network policies, or
    /// an oversized network list
    pub fn new(mut networks: Vec<WirelessNetworkPolicy>) -> Result<Self, AuditError> {
        validate_count("networks", networks.len(), MAX_NETWORKS)?;
        for network in &networks {
            network.validate()?;
        }
        networks.sort_by(|left, right| left.ssid.cmp(&right.ssid));
        if networks.windows(2).any(|pair| {
            pair.first()
                .zip(pair.get(1))
                .is_some_and(|(left, right)| left.ssid == right.ssid)
        }) {
            return Err(AuditError::InvalidPolicy("duplicate SSID policy"));
        }
        Ok(Self {
            networks,
            unlisted_ssids_forbidden: false,
        })
    }

    #[must_use]
    pub const fn with_unlisted_ssids_forbidden(mut self, value: bool) -> Self {
        self.unlisted_ssids_forbidden = value;
        self
    }

    /// Validate all network rules and SSID uniqueness in-place without cloning
    pub(crate) fn validate(&self) -> Result<(), AuditError> {
        validate_count("networks", self.networks.len(), MAX_NETWORKS)?;
        for network in &self.networks {
            network.validate()?;
        }
        if has_duplicate_ssids(&self.networks) {
            return Err(AuditError::InvalidPolicy("duplicate SSID policy"));
        }
        Ok(())
    }

    pub(crate) fn network(&self, ssid: &[u8]) -> Option<&WirelessNetworkPolicy> {
        self.networks.iter().find(|network| network.ssid() == ssid)
    }

    pub(crate) const fn unlisted_ssids_forbidden(&self) -> bool {
        self.unlisted_ssids_forbidden
    }
}

const fn validate_ssid(ssid: &[u8]) -> Result<(), AuditError> {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err(AuditError::InvalidPolicy(
            "SSID length must be in 1..=32 octets",
        ));
    }
    Ok(())
}

const fn validate_count(
    field: &'static str,
    count: usize,
    maximum: usize,
) -> Result<(), AuditError> {
    if count > maximum {
        return Err(AuditError::PolicyLimit {
            field,
            count,
            maximum,
        });
    }
    Ok(())
}

fn has_duplicates<T: Ord>(values: &[T]) -> bool {
    // Programmatically constructed policies are sorted: verify uniqueness in O(n) first
    let mut strictly_ascending = true;
    for pair in values.windows(2) {
        let Some((left, right)) = pair.first().zip(pair.get(1)) else {
            continue;
        };
        if left == right {
            return true;
        }
        if left > right {
            strictly_ascending = false;
            break;
        }
    }
    if strictly_ascending {
        return false;
    }
    // Unsorted deserialized policies are bounded by <=256 entries, so pairwise check avoids allocation
    for (index, left) in values.iter().enumerate() {
        if values
            .get(index + 1..)
            .is_some_and(|rest| rest.contains(left))
        {
            return true;
        }
    }
    false
}

fn has_duplicate_ssids(networks: &[WirelessNetworkPolicy]) -> bool {
    let mut strictly_ascending = true;
    for pair in networks.windows(2) {
        let Some((left, right)) = pair.first().zip(pair.get(1)) else {
            continue;
        };
        if left.ssid == right.ssid {
            return true;
        }
        if left.ssid > right.ssid {
            strictly_ascending = false;
            break;
        }
    }
    if strictly_ascending {
        return false;
    }
    for (index, left) in networks.iter().enumerate() {
        if networks
            .get(index + 1..)
            .is_some_and(|rest| rest.iter().any(|right| right.ssid == left.ssid))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_place_validation_rejects_sorted_and_unsorted_duplicates() -> Result<(), AuditError> {
        let addr1 = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let addr2 = MacAddress::new([2, 0, 0, 0, 0, 2]);
        let wpa3 = SecurityMode::Wpa3Personal;
        let wpa2 = SecurityMode::Wpa2Personal;
        let cases = [
            (vec![addr1, addr1], vec![wpa3], vec![36]),
            (vec![addr2, addr1, addr2], vec![wpa3], vec![36]),
            (vec![addr1], vec![wpa3, wpa2, wpa3], vec![36]),
            (vec![addr1], vec![wpa3], vec![36, 1, 36]),
        ];
        for (allowed_bssids, security_modes, allowed_channels) in cases {
            let network = WirelessNetworkPolicy {
                ssid: b"Corp".to_vec(),
                allowed_bssids,
                security_modes,
                pmf: PmfRequirement::Optional,
                wps_allowed: false,
                allowed_channels,
            };
            assert!(network.validate().is_err());
        }

        let corp = WirelessNetworkPolicy::new(b"Corp".to_vec())?;
        let guest = WirelessNetworkPolicy::new(b"Guest".to_vec())?;
        let unsorted_dup = WirelessPolicy {
            networks: vec![guest, corp.clone(), corp],
            unlisted_ssids_forbidden: false,
        };
        assert!(unsorted_dup.validate().is_err());
        Ok(())
    }
}
