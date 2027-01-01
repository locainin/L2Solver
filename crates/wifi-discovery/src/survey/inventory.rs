//! Bounded access-point, station, and diagnostic storage

use crate::model::AccessPointObservation;
use crate::{
    AccessPoint, Diagnostic, DiagnosticKind, ObservationContext, ObservationStatus, Station,
};
use wifi_core::MacAddress;

use super::Survey;

pub(super) enum StoreAccessPointOutcome {
    Stored { security_conflict: bool },
    ResourceLimited,
}

impl Survey {
    pub(super) fn store_access_point(
        &mut self,
        observation: AccessPointObservation<'_>,
    ) -> StoreAccessPointOutcome {
        let bssid = observation.bssid;
        if let Some(existing) = self.access_points.get_mut(&bssid) {
            let security_conflict = existing.update(observation);
            return StoreAccessPointOutcome::Stored { security_conflict };
        }
        if self.access_points.len() == self.limits.access_points {
            self.inventory_incomplete = true;
            return StoreAccessPointOutcome::ResourceLimited;
        }
        self.access_points
            .insert(bssid, AccessPoint::from_observation(observation));
        StoreAccessPointOutcome::Stored {
            security_conflict: false,
        }
    }

    /// Record or update an access point inferred solely from infrastructure data-frame radio metadata
    pub(super) fn store_data_access_point(
        &mut self,
        bssid: MacAddress,
        channel: Option<u16>,
        band: Option<crate::FrequencyBand>,
        frequency_mhz: Option<u16>,
        signal_dbm: Option<i8>,
        sequence: u64,
    ) -> bool {
        if let Some(existing) = self.access_points.get_mut(&bssid) {
            existing.update_from_data(channel, band, frequency_mhz, signal_dbm, sequence);
            return true;
        }
        if self.access_points.len() == self.limits.access_points {
            self.inventory_incomplete = true;
            return false;
        }
        self.access_points.insert(
            bssid,
            AccessPoint::from_data_observation(
                bssid,
                channel,
                band,
                frequency_mhz,
                signal_dbm,
                sequence,
            ),
        );
        true
    }

    pub(super) fn store_station(
        &mut self,
        address: MacAddress,
        bssid: Option<MacAddress>,
        sequence: u64,
    ) -> bool {
        // Group and unspecified receivers do not identify a station
        if !address.is_usable_unicast() {
            return true;
        }
        // Group and unspecified BSSIDs cannot identify an associated access point
        let bssid = bssid.filter(|address| address.is_usable_unicast());
        if let Some(existing) = self.stations.get_mut(&address) {
            existing.observe(bssid, sequence);
            return true;
        }
        if self.stations.len() == self.limits.stations {
            self.inventory_incomplete = true;
            return false;
        }
        self.stations
            .insert(address, Station::new(address, bssid, sequence));
        true
    }

    pub(super) fn diagnostic(
        &mut self,
        context: ObservationContext,
        kind: DiagnosticKind,
        message: String,
        normal_status: ObservationStatus,
    ) -> ObservationStatus {
        if self.diagnostics.len() == self.limits.diagnostics {
            self.inventory_incomplete = true;
            return ObservationStatus::ResourceLimited;
        }
        self.diagnostics
            .push(Diagnostic::new(context.sequence(), kind, message));
        normal_status
    }

    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub fn access_points(
        &self,
    ) -> impl DoubleEndedIterator<Item = &AccessPoint> + ExactSizeIterator {
        self.access_points.values()
    }

    #[must_use = "iterators are lazy and do nothing unless consumed"]
    pub fn stations(&self) -> impl DoubleEndedIterator<Item = &Station> + ExactSizeIterator {
        self.stations.values()
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    #[must_use]
    pub const fn inventory_incomplete(&self) -> bool {
        self.inventory_incomplete
    }
}
