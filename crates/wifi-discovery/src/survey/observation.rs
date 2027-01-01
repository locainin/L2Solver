//! Capture selection, frame classification, and observation state transitions

mod access_point;

use super::{Survey, parsing::combine_status};
use crate::{DiagnosticKind, ObservationContext, ObservationStatus, WirelessInput};
use wifi_codecs::{ManagementBody, parse_management};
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
            FrameKind::Data(_) => self.observe_data_station(frame, radio, context),
            FrameKind::Control(_) | FrameKind::Extension(_) => ObservationStatus::Observed,
        }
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
        radio: RadioMetadata,
        context: ObservationContext,
    ) -> ObservationStatus {
        let (station, associated, infrastructure_bssid, ap_radio) =
            match (frame.control().to_ds(), frame.control().from_ds()) {
                (true, false) => {
                    let Some((station, bssid)) = frame.transmitter().zip(frame.receiver()) else {
                        return ObservationStatus::Unsupported;
                    };
                    // Uplink ToDS frames carry the station's transmit RSSI, not the AP's signal
                    let ap_radio = RadioMetadata {
                        frequency_mhz: radio.frequency_mhz,
                        signal_dbm: None,
                    };
                    (station, Some(bssid), Some(bssid), ap_radio)
                }
                (false, true) => {
                    let Some((station, bssid)) = frame.receiver().zip(frame.transmitter()) else {
                        return ObservationStatus::Unsupported;
                    };
                    (station, Some(bssid), Some(bssid), radio)
                }
                (false, false) => {
                    let Some(station) = frame.transmitter() else {
                        return ObservationStatus::Unsupported;
                    };
                    (station, frame.address3(), None, radio)
                }
                (true, true) => return ObservationStatus::Unsupported,
            };
        // Infrastructure data frames still identify an active BSSID and radio channel even when
        // concurrent monitor drivers (such as iwlwifi) do not deliver management beacons
        let status = if let Some(bssid) =
            infrastructure_bssid.filter(|value| value.is_usable_unicast())
            && !self.store_data_bssid(bssid, ap_radio, context.sequence())
        {
            ObservationStatus::ResourceLimited
        } else {
            ObservationStatus::Observed
        };
        if self.store_station(station, associated, context.sequence()) {
            status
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
pub(super) struct RadioMetadata {
    pub(super) frequency_mhz: Option<u16>,
    pub(super) signal_dbm: Option<i8>,
}

struct SelectedWireless<'a> {
    bytes: &'a [u8],
    radio: RadioMetadata,
    datapad: bool,
    quality: ObservationStatus,
}
