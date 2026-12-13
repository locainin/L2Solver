//! Passive wireless survey state and initialization

use std::collections::BTreeMap;

use crate::model::RadioSchedule;
use crate::{AccessPoint, Diagnostic, Station, SurveyError, SurveyLimits};
use wifi_core::MacAddress;

/// Bounded passive wireless inventory
#[derive(Clone)]
pub struct Survey {
    pub(super) limits: SurveyLimits,
    pub(super) access_points: BTreeMap<MacAddress, AccessPoint>,
    pub(super) stations: BTreeMap<MacAddress, Station>,
    pub(super) diagnostics: Vec<Diagnostic>,
    // Radio IDs stay ascending so schedule lookups can use binary search
    pub(super) schedules: Vec<RadioSchedule>,
    pub(super) inventory_incomplete: bool,
    pub(super) last_sequence: Option<u64>,
    pub(super) last_monotonic_ns: Option<u64>,
    pub(super) monotonic_watermark_ns: Option<u64>,
}

impl Survey {
    /// Create an empty survey with checked resource limits
    ///
    /// # Errors
    ///
    /// Returns [`SurveyError`] when deserialized limits exceed a compiled ceiling
    pub fn new(limits: SurveyLimits) -> Result<Self, SurveyError> {
        // Revalidate deserialized values at the normalized boundary
        let limits = SurveyLimits::new(
            limits.access_points,
            limits.stations,
            limits.diagnostics,
            limits.channels,
        )?;
        Ok(Self {
            limits,
            access_points: BTreeMap::new(),
            stations: BTreeMap::new(),
            diagnostics: Vec::new(),
            schedules: Vec::new(),
            inventory_incomplete: false,
            last_sequence: None,
            last_monotonic_ns: None,
            monotonic_watermark_ns: None,
        })
    }
}
