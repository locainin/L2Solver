//! Access-point inventory records and observation updates

use super::{PmfStatus, SecurityEvidence, SecurityMode, fingerprint::SecurityFingerprint};
use crate::FrequencyBand;
use serde::Serialize;
use wifi_core::MacAddress;

/// One AP/BSSID derived from beacon or probe-response evidence
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AccessPoint {
    bssid: MacAddress,
    ssid: Option<Vec<u8>>,
    // Keep one conflicting value without allowing unbounded identity growth
    ssid_conflict: Option<Vec<u8>>,
    channel: Option<u16>,
    observed_channels: Vec<u16>,
    // Track operating band to detect cross-band collisions (e.g. 2.4 GHz ch 1 vs 6 GHz ch 1)
    #[serde(skip)]
    band: Option<FrequencyBand>,
    // Retain this derived flag in the serialized inventory for schema compatibility
    channel_changed: bool,
    channel_inconsistent: bool,
    frequency_mhz: Option<u16>,
    signal_dbm: Option<i8>,
    security: SecurityEvidence,
    // Keep an exact audit witness without changing the inventory schema
    #[serde(skip)]
    psk_sae_sequence: Option<u64>,
    #[serde(skip)]
    security_fingerprint: Option<SecurityFingerprint>,
    /// True once any management advertisement (complete or malformed) has updated security state
    #[serde(skip)]
    has_advertisement: bool,
    /// Sequence bounds for management advertisements only, kept distinct from data-frame traffic
    #[serde(skip)]
    advertisement_first_sequence: Option<u64>,
    #[serde(skip)]
    advertisement_last_sequence: Option<u64>,
    first_sequence: u64,
    last_sequence: u64,
    frames: u64,
}

impl AccessPoint {
    #[must_use]
    pub const fn bssid(&self) -> MacAddress {
        self.bssid
    }

    #[must_use]
    pub fn ssid(&self) -> Option<&[u8]> {
        self.ssid.as_deref()
    }

    /// Return one conflicting SSID retained for the same BSSID
    #[must_use]
    pub fn ssid_conflict(&self) -> Option<&[u8]> {
        self.ssid_conflict.as_deref()
    }

    /// Return whether one BSSID advertised more than one visible SSID
    #[must_use]
    pub const fn ssid_inconsistent(&self) -> bool {
        self.ssid_conflict.is_some()
    }

    #[must_use]
    pub const fn channel(&self) -> Option<u16> {
        self.channel
    }

    /// Return the frequency band derived from radio metadata, when observed
    #[must_use]
    pub const fn band(&self) -> Option<FrequencyBand> {
        self.band
    }

    /// Return every distinct channel retained in canonical order
    #[must_use]
    pub fn observed_channels(&self) -> &[u16] {
        &self.observed_channels
    }

    /// Return whether the advertised channel or band changed during this survey
    #[must_use]
    pub const fn channel_changed(&self) -> bool {
        self.channel_changed
    }

    /// Return whether capture and advertisement channel sources disagreed
    #[must_use]
    pub const fn channel_inconsistent(&self) -> bool {
        self.channel_inconsistent
    }

    #[must_use]
    pub const fn frequency_mhz(&self) -> Option<u16> {
        self.frequency_mhz
    }

    #[must_use]
    pub const fn signal_dbm(&self) -> Option<i8> {
        self.signal_dbm
    }

    #[must_use]
    pub const fn security(&self) -> SecurityMode {
        self.security.mode()
    }

    /// Return the first observation containing both PSK and SAE suites
    #[must_use]
    pub const fn psk_sae_sequence(&self) -> Option<u64> {
        self.psk_sae_sequence
    }

    #[must_use]
    pub const fn tkip(&self) -> bool {
        self.security.tkip()
    }

    /// Return whether a WEP cipher suite appeared in a security element
    #[must_use]
    pub const fn wep(&self) -> bool {
        self.security.wep()
    }

    #[must_use]
    pub const fn wps(&self) -> bool {
        self.security.wps()
    }

    #[must_use]
    pub const fn pmf_capable(&self) -> bool {
        matches!(
            self.security.pmf(),
            PmfStatus::Capable | PmfStatus::Required
        )
    }

    #[must_use]
    pub const fn pmf_required(&self) -> bool {
        matches!(self.security.pmf(), PmfStatus::Required)
    }

    #[must_use]
    pub const fn security_complete(&self) -> bool {
        self.security.complete()
    }

    #[must_use]
    pub const fn security_inconsistent(&self) -> bool {
        self.security.inconsistent()
    }

    #[must_use]
    pub const fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Return the first management-advertisement sequence observed for this BSSID, if any
    #[must_use]
    pub const fn advertisement_first_sequence(&self) -> Option<u64> {
        self.advertisement_first_sequence
    }

    /// Return the last management-advertisement sequence observed for this BSSID, if any
    #[must_use]
    pub const fn advertisement_last_sequence(&self) -> Option<u64> {
        self.advertisement_last_sequence
    }

    #[must_use]
    pub const fn frames(&self) -> u64 {
        self.frames
    }

    /// Apply one observation in-place and return whether its security fingerprint conflicted
    pub fn update(&mut self, observed: AccessPointObservation<'_>) -> bool {
        let security_conflict = self.security_conflicts_with(&observed);
        if let Some(observed_ssid) = observed.ssid {
            match self.ssid.as_deref() {
                None => self.ssid = Some(observed_ssid.to_vec()),
                Some(current) if current != observed_ssid => {
                    // Preserve the first identity and one concrete conflicting value
                    if self.ssid_conflict.is_none() {
                        self.ssid_conflict = Some(observed_ssid.to_vec());
                    }
                }
                Some(_) => {}
            }
        }
        if let Some(observed_channel) = observed.channel {
            if !self.observed_channels.contains(&observed_channel) {
                self.observed_channels.push(observed_channel);
                self.observed_channels.sort_unstable();
            }
            if self.observed_channels.len() > 1 {
                self.channel_changed = true;
            }
            // The latest channel represents the end of the observed interval
            self.channel = Some(observed_channel);
        }
        if let (Some(previous_band), Some(next_band)) = (self.band, observed.band)
            && previous_band != next_band
        {
            self.channel_changed = true;
        }
        self.band = observed.band.or(self.band);
        self.channel_inconsistent |= observed.channel_inconsistent;
        self.frequency_mhz = observed.frequency_mhz.or(self.frequency_mhz);
        self.signal_dbm = observed.signal_dbm.or(self.signal_dbm);
        if self.has_advertisement {
            self.security = self.security.merged(observed.security);
        } else {
            // Upgrade a data-only placeholder with the first real management advertisement
            self.security = observed.security;
            self.has_advertisement = true;
        }
        self.psk_sae_sequence = self.psk_sae_sequence.or(observed.psk_sae_sequence);
        if security_conflict {
            self.security = self.security.mark_inconsistent();
        }
        if self.security_fingerprint.is_none() {
            self.security_fingerprint = observed.security_fingerprint;
        }
        if self.advertisement_first_sequence.is_none() {
            self.advertisement_first_sequence = Some(observed.sequence);
        }
        self.advertisement_last_sequence = Some(observed.sequence);
        self.last_sequence = observed.sequence;
        self.frames = self.frames.saturating_add(1);
        security_conflict
    }

    /// Update radio metadata and frame counts from an infrastructure data frame without altering
    /// security or SSID state learned from management advertisements
    pub(crate) fn update_from_data(
        &mut self,
        channel: Option<u16>,
        band: Option<FrequencyBand>,
        frequency_mhz: Option<u16>,
        signal_dbm: Option<i8>,
        sequence: u64,
    ) {
        if let Some(observed_channel) = channel {
            if !self.observed_channels.contains(&observed_channel) {
                self.observed_channels.push(observed_channel);
                self.observed_channels.sort_unstable();
            }
            if self.observed_channels.len() > 1 {
                self.channel_changed = true;
            }
            self.channel = Some(observed_channel);
        }
        if let (Some(previous_band), Some(next_band)) = (self.band, band)
            && previous_band != next_band
        {
            self.channel_changed = true;
        }
        self.band = band.or(self.band);
        self.frequency_mhz = frequency_mhz.or(self.frequency_mhz);
        self.signal_dbm = signal_dbm.or(self.signal_dbm);
        self.last_sequence = sequence;
        self.frames = self.frames.saturating_add(1);
    }

    pub(crate) fn from_data_observation(
        bssid: MacAddress,
        channel: Option<u16>,
        band: Option<FrequencyBand>,
        frequency_mhz: Option<u16>,
        signal_dbm: Option<i8>,
        sequence: u64,
    ) -> Self {
        Self {
            bssid,
            ssid: None,
            ssid_conflict: None,
            channel,
            observed_channels: channel.into_iter().collect(),
            band,
            channel_changed: false,
            channel_inconsistent: false,
            frequency_mhz,
            signal_dbm,
            security: SecurityEvidence::unknown(),
            psk_sae_sequence: None,
            security_fingerprint: None,
            has_advertisement: false,
            advertisement_first_sequence: None,
            advertisement_last_sequence: None,
            first_sequence: sequence,
            last_sequence: sequence,
            frames: 1,
        }
    }

    pub(crate) fn security_conflicts_with(&self, observed: &AccessPointObservation<'_>) -> bool {
        self.security_fingerprint
            .as_ref()
            .zip(observed.security_fingerprint.as_ref())
            .is_some_and(|(current, next)| current != next)
    }

    pub(crate) fn from_observation(observation: AccessPointObservation<'_>) -> Self {
        Self {
            bssid: observation.bssid,
            ssid: observation.ssid.map(<[u8]>::to_vec),
            ssid_conflict: None,
            channel: observation.channel,
            observed_channels: observation.channel.into_iter().collect(),
            band: observation.band,
            channel_changed: false,
            channel_inconsistent: observation.channel_inconsistent,
            frequency_mhz: observation.frequency_mhz,
            signal_dbm: observation.signal_dbm,
            security: observation.security,
            psk_sae_sequence: observation.psk_sae_sequence,
            security_fingerprint: observation.security_fingerprint,
            has_advertisement: true,
            advertisement_first_sequence: Some(observation.sequence),
            advertisement_last_sequence: Some(observation.sequence),
            first_sequence: observation.sequence,
            last_sequence: observation.sequence,
            frames: 1,
        }
    }
}

pub struct AccessPointObservation<'a> {
    pub bssid: MacAddress,
    pub ssid: Option<&'a [u8]>,
    pub channel: Option<u16>,
    pub band: Option<FrequencyBand>,
    pub channel_inconsistent: bool,
    pub frequency_mhz: Option<u16>,
    pub signal_dbm: Option<i8>,
    pub security: SecurityEvidence,
    pub(crate) psk_sae_sequence: Option<u64>,
    pub(crate) security_fingerprint: Option<SecurityFingerprint>,
    pub sequence: u64,
}
