//! Capture selection, frame classification, and observation state transitions

use super::{
    Survey,
    inventory::StoreAccessPointOutcome,
    parsing::{
        FrequencyBand, advertised_channel, band_channel_from_frequency, combine_status, ssid,
    },
};
use crate::{
    DiagnosticKind, ObservationContext, ObservationStatus, SecurityEvidence, WirelessInput,
    model::{AccessPointObservation, fingerprint::MAX_SECURITY_PROFILES},
    security::summarize,
};
use wifi_codecs::{
    BeaconView, ElementIter, ElementKind, ManagementBody, ManagementError, SecurityProfile,
    parse_beacon_view, parse_management, parse_security,
};
use wifi_core::{FrameKind, MacAddress, ManagementSubtype, WifiFrame};

impl Survey {
    /// Observe one explicitly typed wireless capture record
    pub fn observe(
        &mut self,
        input: WirelessInput<'_>,
        context: ObservationContext,
    ) -> ObservationStatus {
        if let Err(status) = self.validate_context(context) {
            return status;
        }
        let input_quality = self.capture_quality(context);
        if input_quality == ObservationStatus::ResourceLimited {
            return input_quality;
        }
        let selected = match self.select_input(input, context, input_quality) {
            Ok(Some(selected)) => selected,
            Ok(None) => return input_quality,
            Err(status) => return combine_status(input_quality, status),
        };
        let decoded = if selected.datapad {
            wifi_core::decode_with_datapad(selected.bytes)
        } else {
            wifi_core::decode(selected.bytes)
        };
        let frame = match decoded {
            Ok(frame) => frame,
            Err(wifi_core::DecodeError::UnsupportedVersion(_)) => {
                let status = self.diagnostic(
                    context,
                    DiagnosticKind::WifiMac,
                    "unsupported 802.11 protocol version".into(),
                    ObservationStatus::Unsupported,
                );
                return combine_status(selected.quality, status);
            }
            Err(error) => {
                let status = self.diagnostic(
                    context,
                    DiagnosticKind::WifiMac,
                    error.to_string(),
                    ObservationStatus::Malformed,
                );
                return combine_status(selected.quality, status);
            }
        };
        combine_status(
            selected.quality,
            self.observe_frame(&frame, selected.radio, context),
        )
    }

    fn validate_context(&mut self, context: ObservationContext) -> Result<(), ObservationStatus> {
        let order_regressed = match (
            self.last_sequence,
            self.last_monotonic_ns,
            context.monotonic_ns(),
        ) {
            // Timed capture sources use their local monotonic clock as the primary order
            (Some(previous_sequence), Some(previous_time), Some(current_time)) => {
                (current_time, context.sequence()) < (previous_time, previous_sequence)
            }
            // Untimed sources use the stable source sequence instead
            (Some(previous_sequence), _, _) => context.sequence() < previous_sequence,
            (None, _, _) => false,
        };
        // Untimed observations cannot erase the last known clock watermark
        let time_regressed = context
            .monotonic_ns()
            .zip(self.monotonic_watermark_ns)
            .is_some_and(|(current, previous)| current < previous);
        if order_regressed || time_regressed {
            return Err(self.diagnostic(
                context,
                DiagnosticKind::Capture,
                "observation order regressed".into(),
                ObservationStatus::NonCanonical,
            ));
        }

        // Commit ordering only after every context invariant has passed
        self.last_sequence = Some(context.sequence());
        self.last_monotonic_ns = context.monotonic_ns();
        if let Some(time) = context.monotonic_ns() {
            self.monotonic_watermark_ns = Some(time);
        }
        Ok(())
    }

    fn capture_quality(&mut self, context: ObservationContext) -> ObservationStatus {
        if !context.capture_truncated() {
            return ObservationStatus::Observed;
        }
        self.diagnostic(
            context,
            DiagnosticKind::Capture,
            "capture retained fewer bytes than the original wireless frame".into(),
            ObservationStatus::Incomplete,
        )
    }

    fn select_input<'a>(
        &mut self,
        input: WirelessInput<'a>,
        context: ObservationContext,
        quality: ObservationStatus,
    ) -> Result<Option<SelectedWireless<'a>>, ObservationStatus> {
        match input {
            WirelessInput::Ieee80211(bytes) => Ok(Some(SelectedWireless {
                bytes,
                radio: RadioMetadata::default(),
                datapad: false,
                quality,
            })),
            WirelessInput::Radiotap(bytes) => {
                let frame = wifi_radiotap::decode(bytes).map_err(|error| {
                    self.diagnostic(
                        context,
                        DiagnosticKind::Radiotap,
                        error.to_string(),
                        ObservationStatus::Malformed,
                    )
                })?;
                self.select_radiotap(&frame, context, quality)
            }
        }
    }

    fn select_radiotap<'a>(
        &mut self,
        frame: &wifi_radiotap::RadiotapFrame<'a>,
        context: ObservationContext,
        mut quality: ObservationStatus,
    ) -> Result<Option<SelectedWireless<'a>>, ObservationStatus> {
        if frame.fields().zero_length_psdu().is_some() {
            if frame.wifi_bytes().is_empty() {
                return Ok(None);
            }
            return Err(self.diagnostic(
                context,
                DiagnosticKind::Radiotap,
                "radiotap declares a zero-length PSDU but payload bytes follow".into(),
                ObservationStatus::NonCanonical,
            ));
        }
        if !frame.metadata_complete() {
            let field = frame
                .first_unsupported_field()
                .map_or_else(|| "unknown".into(), |value| value.to_string());
            let status = self.diagnostic(
                context,
                DiagnosticKind::Radiotap,
                format!("radiotap metadata is incomplete at field {field}"),
                ObservationStatus::NonCanonical,
            );
            quality = combine_status(quality, status);
            if quality == ObservationStatus::ResourceLimited {
                return Err(quality);
            }
        }
        let flags = frame.fields().flags();
        if flags.is_some_and(wifi_radiotap::RadiotapFlags::bad_fcs) {
            return Err(self.diagnostic(
                context,
                DiagnosticKind::Radiotap,
                "radiotap reports a bad frame check sequence".into(),
                ObservationStatus::Malformed,
            ));
        }
        // A truncated capture may end before the FCS even when the original
        // PSDU carried one, so the retained suffix cannot be removed safely
        let bytes = if flags.is_some_and(wifi_radiotap::RadiotapFlags::has_fcs)
            && !context.capture_truncated()
        {
            frame
                .wifi_bytes()
                .split_last_chunk::<4>()
                .map(|(body, _)| body)
        } else {
            Some(frame.wifi_bytes())
        }
        .ok_or_else(|| {
            self.diagnostic(
                context,
                DiagnosticKind::Radiotap,
                "radiotap marks an FCS that is not present".into(),
                ObservationStatus::Malformed,
            )
        })?;
        Ok(Some(SelectedWireless {
            bytes,
            radio: RadioMetadata {
                frequency_mhz: frame
                    .fields()
                    .channel()
                    .map(wifi_radiotap::Channel::frequency_mhz),
                signal_dbm: frame.fields().signal_dbm(),
            },
            datapad: flags.is_some_and(wifi_radiotap::RadiotapFlags::has_datapad),
            quality,
        }))
    }

    fn observe_frame(
        &mut self,
        frame: &WifiFrame<'_>,
        radio: RadioMetadata,
        context: ObservationContext,
    ) -> ObservationStatus {
        // A single management fragment cannot establish complete body evidence
        if matches!(frame.kind(), FrameKind::Management(_)) && frame.is_fragmented() {
            if matches!(
                frame.kind(),
                FrameKind::Management(ManagementSubtype::Beacon | ManagementSubtype::ProbeResponse)
            ) && let Some(bssid) = frame.address3().filter(|value| value.is_usable_unicast())
                && !self.store_partial_access_point(bssid, radio, context.sequence())
            {
                return ObservationStatus::ResourceLimited;
            }
            return self.diagnostic(
                context,
                DiagnosticKind::Management,
                "fragmented management frame was not reassembled".into(),
                ObservationStatus::Incomplete,
            );
        }
        match frame.kind() {
            FrameKind::Management(ManagementSubtype::Beacon | ManagementSubtype::ProbeResponse) => {
                self.observe_access_point(frame, radio, context)
            }
            FrameKind::Management(_) => self.observe_management_station(frame, context),
            FrameKind::Data(_) => self.observe_data_station(frame, context),
            FrameKind::Control(_) | FrameKind::Extension(_) => ObservationStatus::Observed,
        }
    }

    fn observe_access_point(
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

    fn store_partial_access_point(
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

    fn observe_management_station(
        &mut self,
        frame: &WifiFrame<'_>,
        context: ObservationContext,
    ) -> ObservationStatus {
        let Some((address, observed_bssid)) = management_station(frame) else {
            return ObservationStatus::Unsupported;
        };
        let bssid = if matches!(
            frame.kind(),
            FrameKind::Management(
                ManagementSubtype::AssociationResponse | ManagementSubtype::ReassociationResponse
            )
        ) {
            // A rejected response cannot replace an existing association
            if frame.control().protected() {
                None
            } else {
                match parse_management(frame) {
                    Ok(decoded) => match decoded.body() {
                        ManagementBody::AssociationResponse(body)
                        | ManagementBody::ReassociationResponse(body)
                            if body.status == 0 =>
                        {
                            observed_bssid.filter(|bssid| frame.transmitter() == Some(*bssid))
                        }
                        _ => None,
                    },
                    Err(error) => {
                        return self.diagnostic(
                            context,
                            DiagnosticKind::Management,
                            error.to_string(),
                            ObservationStatus::Malformed,
                        );
                    }
                }
            }
        } else {
            // Management exchanges identify a station but do not prove association
            None
        };
        if self.store_station(address, bssid, context.sequence()) {
            if frame.control().protected() {
                ObservationStatus::Protected
            } else {
                ObservationStatus::Observed
            }
        } else {
            ObservationStatus::ResourceLimited
        }
    }

    fn observe_data_station(
        &mut self,
        frame: &WifiFrame<'_>,
        context: ObservationContext,
    ) -> ObservationStatus {
        let pair = match (frame.control().to_ds(), frame.control().from_ds()) {
            (true, false) => frame.transmitter().zip(frame.receiver().map(Some)),
            (false, true) => frame.receiver().zip(frame.transmitter().map(Some)),
            (false, false) => frame
                .transmitter()
                .map(|station| (station, frame.address3())),
            (true, true) => None,
        };
        let Some((station, associated)) = pair else {
            return ObservationStatus::Unsupported;
        };
        if self.store_station(station, associated, context.sequence()) {
            ObservationStatus::Observed
        } else {
            ObservationStatus::ResourceLimited
        }
    }
}

/// Select the non-AP participant from an infrastructure management frame
fn management_station(frame: &WifiFrame<'_>) -> Option<(MacAddress, Option<MacAddress>)> {
    let FrameKind::Management(subtype) = frame.kind() else {
        return None;
    };
    match subtype {
        // Probe requests are sent by stations and normally use a wildcard BSSID
        ManagementSubtype::ProbeRequest => frame.transmitter().map(|address| (address, None)),
        // Requests carry the station in Address 2 and the target BSSID in Address 3
        ManagementSubtype::AssociationRequest | ManagementSubtype::ReassociationRequest => frame
            .transmitter()
            .map(|address| (address, frame.address3())),
        // Responses carry the station in Address 1 and the BSSID in Address 3
        ManagementSubtype::AssociationResponse | ManagementSubtype::ReassociationResponse => {
            frame.receiver().map(|address| (address, frame.address3()))
        }
        // Either peer can originate these frames; the BSSID identifies the AP side
        ManagementSubtype::Authentication
        | ManagementSubtype::Disassociation
        | ManagementSubtype::Deauthentication
        | ManagementSubtype::Action => infrastructure_management_station(frame),
        // Beacons and probe responses take the AP path; unknown subtypes are not
        // assigned a station identity without a known address role
        ManagementSubtype::Beacon
        | ManagementSubtype::ProbeResponse
        | ManagementSubtype::Other(_) => None,
    }
}

fn infrastructure_management_station(
    frame: &WifiFrame<'_>,
) -> Option<(MacAddress, Option<MacAddress>)> {
    let bssid = frame.address3()?;
    let receiver = frame.receiver()?;
    let transmitter = frame.transmitter()?;
    // Self-addressed AP management frames do not identify a client station
    if receiver == bssid && transmitter == bssid {
        return None;
    }
    if transmitter == bssid {
        Some((receiver, Some(bssid)))
    } else if receiver == bssid {
        Some((transmitter, Some(bssid)))
    } else {
        None
    }
}

#[derive(Clone, Copy, Default)]
struct RadioMetadata {
    frequency_mhz: Option<u16>,
    signal_dbm: Option<i8>,
}

struct SelectedWireless<'a> {
    bytes: &'a [u8],
    radio: RadioMetadata,
    datapad: bool,
    quality: ObservationStatus,
}
