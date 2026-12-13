//! Reduce one frame to fixed labels and measurements before reading the next

use super::Bin;
use l2_capture::{CapturedFrame, FcsStatus, LinkType};
use wifi_codecs::{
    ElementKind, InformationElement, ManagementBody, PmfMode, parse_management, parse_security,
};
use wifi_core::{FrameKind, ManagementSubtype, WifiFrame};
use wifi_radiotap::RadiotapFlags;

impl Bin {
    pub(super) fn observe(&mut self, frame: &CapturedFrame) {
        self.frames += 1;
        if frame.is_truncated() {
            self.count("truncated");
            return;
        }
        let result = match frame.metadata().link_type() {
            LinkType::Ieee80211 => self.mac(frame.bytes(), frame.metadata().fcs(), false),
            LinkType::Ieee80211Radiotap => self.radio(frame),
            _ => Err("unsupported_link"),
        };
        self.count(result.err().unwrap_or("decoded"));
    }

    fn radio(&mut self, frame: &CapturedFrame) -> Result<(), &'static str> {
        let radio = wifi_radiotap::decode(frame.bytes()).map_err(|_| "malformed")?;
        if !radio.metadata_complete() {
            self.count("partial_radio");
        }
        let flags = radio.fields().flags();
        if flags.is_some_and(RadiotapFlags::bad_fcs) {
            return Err("bad_fcs");
        }
        if let Some(signal) = radio.fields().signal_dbm() {
            self.signal.add(signal);
        }
        self.mac(
            radio.wifi_bytes(),
            frame.metadata().fcs(),
            flags.is_some_and(RadiotapFlags::has_fcs),
        )
    }

    fn mac(&mut self, bytes: &[u8], fcs: FcsStatus, radio_fcs: bool) -> Result<(), &'static str> {
        // A trailer declared by both envelopes occurs only once
        let trailer = match fcs {
            FcsStatus::Present { length } => usize::from(length.get()),
            _ if radio_fcs => 4,
            _ => 0,
        };
        let end = bytes.len().checked_sub(trailer).ok_or("malformed")?;
        let frame =
            wifi_core::decode(bytes.get(..end).ok_or("malformed")?).map_err(|_| "malformed")?;
        let FrameKind::Management(kind) = frame.kind() else {
            return Ok(());
        };
        self.count(label(kind));
        // Only advertisements need body decoding
        if !matches!(
            kind,
            ManagementSubtype::Beacon | ManagementSubtype::ProbeResponse
        ) {
            return Ok(());
        }
        self.decode_advertisement(&frame)
    }

    fn decode_advertisement(&mut self, frame: &WifiFrame<'_>) -> Result<(), &'static str> {
        if frame.control().protected() || frame.is_fragmented() {
            return Err("unavailable_body");
        }
        let management = parse_management(frame).map_err(|_| "malformed")?;
        if let ManagementBody::Beacon(body) | ManagementBody::ProbeResponse(body) =
            management.body()
        {
            self.advertisement(body.elements());
        }
        Ok(())
    }

    fn advertisement(&mut self, elements: &[InformationElement<'_>]) {
        // Repeated elements must not multiply one advertisement's contribution
        for (kind, label) in [
            (ElementKind::HtCapabilities, "ht"),
            (ElementKind::VhtCapabilities, "vht"),
            (ElementKind::HeCapabilities, "he"),
            (ElementKind::EhtCapabilities, "eht"),
        ] {
            if elements.iter().any(|element| element.kind() == kind) {
                self.count(label);
            }
        }
        if let Some(load) = self.unique(elements, ElementKind::BssLoad) {
            if let [_, _, utilization, _, _] = load.bytes() {
                self.utilization.add(*utilization);
            } else {
                self.count("invalid_elements");
            }
        }
        if let Some(rsn) = self.unique(elements, ElementKind::Rsn) {
            self.record_pmf(rsn);
        }
    }

    fn record_pmf(&mut self, rsn: &InformationElement<'_>) {
        self.count("rsn");
        self.count(match parse_security(rsn).map(|profile| profile.pmf()) {
            Ok(PmfMode::Required) => "pmf_required",
            Ok(PmfMode::Capable) => "pmf_capable",
            Ok(PmfMode::Disabled) => "pmf_disabled",
            Err(_) => "invalid_elements",
        });
    }

    fn unique<'a, 'b>(
        &mut self,
        elements: &'a [InformationElement<'b>],
        kind: ElementKind,
    ) -> Option<&'a InformationElement<'b>> {
        let mut matching = elements.iter().filter(|element| element.kind() == kind);
        let first = matching.next()?;
        if matching.next().is_some() {
            self.count("invalid_elements");
            return None;
        }
        Some(first)
    }
}

const fn label(kind: ManagementSubtype) -> &'static str {
    match kind {
        ManagementSubtype::AssociationRequest => "association_request",
        ManagementSubtype::AssociationResponse => "association_response",
        ManagementSubtype::ReassociationRequest => "reassociation_request",
        ManagementSubtype::ReassociationResponse => "reassociation_response",
        ManagementSubtype::ProbeRequest => "probe_request",
        ManagementSubtype::ProbeResponse => "probe_response",
        ManagementSubtype::Beacon => "beacon",
        ManagementSubtype::Authentication => "authentication",
        ManagementSubtype::Disassociation => "disassociation",
        ManagementSubtype::Deauthentication => "deauthentication",
        ManagementSubtype::Action => "action",
        ManagementSubtype::Other(_) => "other_management",
    }
}
