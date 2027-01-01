use super::RadioMetadata;
use crate::{
    DiagnosticKind, ObservationContext, ObservationStatus, SecurityEvidence,
    model::{AccessPointObservation, fingerprint::MAX_SECURITY_PROFILES},
    security::summarize,
    survey::{
        Survey,
        inventory::StoreAccessPointOutcome,
        parsing::{
            FrequencyBand, advertised_channel, band_channel_from_frequency, combine_status, ssid,
        },
    },
};
use wifi_codecs::{
    BeaconView, ElementIter, ElementKind, ManagementError, SecurityProfile, parse_beacon_view,
    parse_security,
};
use wifi_core::{MacAddress, WifiFrame};

impl Survey {
    pub(super) fn observe_access_point(
        &mut self,
        frame: &WifiFrame<'_>,
        radio: RadioMetadata,
        context: ObservationContext,
    ) -> ObservationStatus {
        let Some(bssid) = frame.address3() else {
            return self.diagnostic(
                context,
                DiagnosticKind::Management,
                "management frame has no BSSID".into(),
                ObservationStatus::Malformed,
            );
        };
        if !bssid.is_usable_unicast() {
            return self.diagnostic(
                context,
                DiagnosticKind::Management,
                "management advertisement has no usable unicast BSSID".into(),
                ObservationStatus::NonCanonical,
            );
        }
        let beacon = match self.decode_advertisement(frame, bssid, radio, context) {
            Ok(beacon) => beacon,
            Err(status) => return status,
        };
        self.observe_beacon(bssid, beacon, radio, context)
    }

    fn decode_advertisement<'a>(
        &mut self,
        frame: &WifiFrame<'a>,
        bssid: MacAddress,
        radio: RadioMetadata,
        context: ObservationContext,
    ) -> Result<BeaconView<'a>, ObservationStatus> {
        match parse_beacon_view(frame) {
            Ok(beacon) => Ok(beacon),
            Err(ManagementError::ProtectedBody) => {
                if self.store_partial_access_point(bssid, radio, context.sequence()) {
                    Err(ObservationStatus::Protected)
                } else {
                    Err(ObservationStatus::ResourceLimited)
                }
            }
            Err(error) => {
                if !self.store_partial_access_point(bssid, radio, context.sequence()) {
                    return Err(ObservationStatus::ResourceLimited);
                }
                Err(self.diagnostic(
                    context,
                    DiagnosticKind::Management,
                    error.to_string(),
                    ObservationStatus::Malformed,
                ))
            }
        }
    }

    fn observe_beacon(
        &mut self,
        bssid: MacAddress,
        beacon: BeaconView<'_>,
        radio: RadioMetadata,
        context: ObservationContext,
    ) -> ObservationStatus {
        let (profiles, malformed_security) =
            match self.security_profiles(beacon.elements(), context) {
                Ok(result) => result,
                Err(status) => return status,
            };
        let advertisement_complete = !malformed_security && !context.capture_truncated();
        let wps = beacon
            .elements()
            .flatten()
            .any(|element| element.kind() == ElementKind::Wps);
        let summary = summarize(
            beacon.capability() & 0x0010 != 0,
            wps,
            &profiles,
            advertisement_complete,
        );
        let mut status = if malformed_security {
            ObservationStatus::Malformed
        } else {
            ObservationStatus::Observed
        };
        let ssid = match self.advertisement_ssid(beacon.elements(), context, &mut status) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let (channel, band, channel_inconsistent) =
            match self.advertisement_channel(beacon.elements(), radio, context, &mut status) {
                Ok(value) => value,
                Err(status) => return status,
            };
        self.commit_access_point(
            AccessPointObservation {
                bssid,
                ssid,
                channel,
                band,
                channel_inconsistent,
                frequency_mhz: radio.frequency_mhz,
                signal_dbm: radio.signal_dbm,
                security: summary.evidence,
                psk_sae_sequence: summary.psk_sae_advertised.then_some(context.sequence()),
                security_fingerprint: advertisement_complete.then_some(summary.fingerprint),
                sequence: context.sequence(),
            },
            status,
            context,
        )
    }

    fn advertisement_ssid<'a>(
        &mut self,
        elements: ElementIter<'a>,
        context: ObservationContext,
        status: &mut ObservationStatus,
    ) -> Result<Option<&'a [u8]>, ObservationStatus> {
        match ssid(elements) {
            Ok(value) => Ok(value),
            Err(message) => {
                let diagnostic = self.diagnostic(
                    context,
                    DiagnosticKind::Management,
                    message.into(),
                    ObservationStatus::NonCanonical,
                );
                if diagnostic == ObservationStatus::ResourceLimited {
                    return Err(diagnostic);
                }
                *status = combine_status(*status, diagnostic);
                Ok(None)
            }
        }
    }

    fn advertisement_channel(
        &mut self,
        elements: ElementIter<'_>,
        radio: RadioMetadata,
        context: ObservationContext,
        status: &mut ObservationStatus,
    ) -> Result<(Option<u16>, Option<FrequencyBand>, bool), ObservationStatus> {
        let captured = radio.frequency_mhz.and_then(band_channel_from_frequency);
        let captured_band = captured.map(|(band, _)| band);
        let captured_channel = captured.map(|(_, ch)| ch);
        match advertised_channel(elements) {
            Ok(advertised) => {
                let Some(adv) = advertised else {
                    return Ok((captured_channel, captured_band, false));
                };
                // DS Parameter Set (IE 3) channels 1..=14 are 2.4 GHz and conflict with 6 GHz captures
                let ds_6ghz_conflict =
                    adv.from_ds && adv.channel <= 14 && captured_band == Some(FrequencyBand::Ghz6);
                let channel_mismatch =
                    captured_channel.is_some_and(|cap| adv.channel != cap) || ds_6ghz_conflict;
                if let Some(cap) = captured_channel
                    && channel_mismatch
                {
                    let source = if adv.from_ds { "DS" } else { "HT Operation" };
                    let message = if ds_6ghz_conflict && adv.channel == cap {
                        format!(
                            "{source} advertised channel {} conflicts with 6 GHz radiotap channel {cap}",
                            adv.channel
                        )
                    } else {
                        format!(
                            "{source} advertised channel {} differs from radiotap channel {cap}",
                            adv.channel
                        )
                    };
                    let diagnostic = self.diagnostic(
                        context,
                        DiagnosticKind::Management,
                        message,
                        ObservationStatus::NonCanonical,
                    );
                    if diagnostic == ObservationStatus::ResourceLimited {
                        return Err(diagnostic);
                    }
                    *status = combine_status(*status, diagnostic);
                }
                Ok((Some(adv.channel), captured_band, channel_mismatch))
            }
            Err(message) => {
                let diagnostic = self.diagnostic(
                    context,
                    DiagnosticKind::Management,
                    message.into(),
                    ObservationStatus::NonCanonical,
                );
                if diagnostic == ObservationStatus::ResourceLimited {
                    return Err(diagnostic);
                }
                *status = combine_status(*status, diagnostic);
                Ok((captured_channel, captured_band, false))
            }
        }
    }

    fn commit_access_point(
        &mut self,
        observation: AccessPointObservation<'_>,
        mut status: ObservationStatus,
        context: ObservationContext,
    ) -> ObservationStatus {
        match self.store_access_point(observation) {
            StoreAccessPointOutcome::ResourceLimited => ObservationStatus::ResourceLimited,
            StoreAccessPointOutcome::Stored { security_conflict } => {
                if security_conflict {
                    let diagnostic = self.diagnostic(
                        context,
                        DiagnosticKind::Security,
                        "BSSID advertised inconsistent security profiles".into(),
                        ObservationStatus::NonCanonical,
                    );
                    status = combine_status(status, diagnostic);
                }
                status
            }
        }
    }

    pub(super) fn store_data_bssid(
        &mut self,
        bssid: MacAddress,
        radio: RadioMetadata,
        sequence: u64,
    ) -> bool {
        let captured = radio.frequency_mhz.and_then(band_channel_from_frequency);
        self.store_data_access_point(
            bssid,
            captured.map(|(_, ch)| ch),
            captured.map(|(band, _)| band),
            radio.frequency_mhz,
            radio.signal_dbm,
            sequence,
        )
    }

    pub(super) fn store_partial_access_point(
        &mut self,
        bssid: MacAddress,
        radio: RadioMetadata,
        sequence: u64,
    ) -> bool {
        let captured = radio.frequency_mhz.and_then(band_channel_from_frequency);
        matches!(
            self.store_access_point(AccessPointObservation {
                bssid,
                ssid: None,
                channel: captured.map(|(_, ch)| ch),
                band: captured.map(|(band, _)| band),
                channel_inconsistent: false,
                frequency_mhz: radio.frequency_mhz,
                signal_dbm: radio.signal_dbm,
                security: SecurityEvidence::unknown(),
                psk_sae_sequence: None,
                security_fingerprint: None,
                sequence,
            }),
            StoreAccessPointOutcome::Stored { .. }
        )
    }

    fn security_profiles(
        &mut self,
        elements: ElementIter<'_>,
        context: ObservationContext,
    ) -> Result<(Vec<SecurityProfile>, bool), ObservationStatus> {
        let mut profiles = Vec::new();
        let mut malformed = false;
        for element in elements
            .flatten()
            .filter(|element| matches!(element.kind(), ElementKind::Rsn | ElementKind::Wpa))
        {
            if profiles.len() == MAX_SECURITY_PROFILES {
                let status = self.diagnostic(
                    context,
                    DiagnosticKind::Security,
                    "security advertisement has too many security profiles".into(),
                    ObservationStatus::Malformed,
                );
                if status == ObservationStatus::ResourceLimited {
                    return Err(status);
                }
                malformed = true;
                break;
            }
            match parse_security(&element) {
                Ok(profile) => profiles.push(profile),
                Err(error) => {
                    malformed = true;
                    let status = self.diagnostic(
                        context,
                        DiagnosticKind::Security,
                        error.to_string(),
                        ObservationStatus::Malformed,
                    );
                    if status == ObservationStatus::ResourceLimited {
                        return Err(status);
                    }
                }
            }
        }
        Ok((profiles, malformed))
    }
}
