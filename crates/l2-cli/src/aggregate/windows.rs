//! Pairwise time bounds from operator-declared clock domains
use super::{Sensor, bounded_json, input, valid_source_label};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, error::Error, path::Path};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Window {
    label: String,
    pub(super) clock: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sensor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    precision_ms: Option<std::num::NonZeroU64>,
    pub(super) start_ms: i64,
    pub(super) end_ms: i64,
    uncertainty_ms: u64,
    #[serde(default, deserialize_with = "claim", skip_serializing)]
    expected_sha256: Option<String>,
}

// Explicit null must not silently disable verification
fn claim<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Window {
    pub(super) fn id(&self) -> &str {
        self.sensor_id.as_deref().unwrap_or(&self.label)
    }

    pub(super) fn verify(&self, digest: &str) -> Result<Option<bool>, &'static str> {
        match &self.expected_sha256 {
            None => Ok(None),
            Some(value) if value.eq_ignore_ascii_case(digest) => Ok(Some(true)),
            Some(_) => Err("sensor report SHA-256 mismatch"),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Input {
    Legacy(Vec<Window>),
    Versioned {
        schema_version: u32,
        windows: Vec<Window>,
        #[serde(default)]
        account_duplicates: bool,
    },
}

#[derive(Default)]
pub(super) struct Metadata {
    pub windows: BTreeMap<String, Window>,
    pub account_duplicates: Option<bool>,
}

pub(super) fn read(path: Option<&Path>) -> Result<Metadata, Box<dyn Error>> {
    let Some(path) = path else {
        return Ok(Metadata::default());
    };
    let data: Input = bounded_json::read(input::regular_no_follow(path)?, 65536)
        .map_err(|_| "invalid or oversized time window metadata")?;
    let (values, account_duplicates) = match data {
        Input::Legacy(values) => (values, None),
        Input::Versioned {
            schema_version: 1,
            windows,
            account_duplicates,
        } => (windows, Some(account_duplicates)),
        Input::Versioned { .. } => return Err("unsupported time window schema".into()),
    };
    let mut windows = BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    for value in values {
        if ![value.id(), &value.clock, &value.label]
            .into_iter()
            .all(valid_source_label)
            || value.start_ms >= value.end_ms
        {
            return Err("invalid sensor, clock, label or time interval".into());
        }
        if account_duplicates.is_none() && !ids.insert(value.id().to_owned()) {
            return Err("duplicate sensor identifier".into());
        }
        if windows.insert(value.label.clone(), value).is_some() {
            return Err("duplicate time window label".into());
        }
    }
    Ok(Metadata {
        windows,
        account_duplicates,
    })
}

#[derive(Serialize)]
pub(super) struct Pair<'a> {
    pub left: &'a str,
    pub right: &'a str,
    pub identical_report: bool,
    pub relation: &'static str,
    pub min_overlap_ms: Option<i128>,
    pub max_overlap_ms: Option<i128>,
    pub min_gap_ms: Option<i128>,
    pub max_gap_ms: Option<i128>,
    pub analysis_agrees: bool,
    pub acquisition_agrees: bool,
    pub frame_difference: u64,
    pub finding_difference: u64,
    pub exposure_difference: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_differences: Option<BTreeMap<super::Protocol, u64>>,
}

// Missing inventories cannot establish a zero count
fn protocol_differences(
    left: &Sensor<'_>,
    right: &Sensor<'_>,
) -> Option<BTreeMap<super::Protocol, u64>> {
    let a = left.protocol_frames.as_ref()?;
    let b = right.protocol_frames.as_ref()?;
    let mut differences = BTreeMap::new();
    for key in a.keys().chain(b.keys()) {
        let delta = a
            .get(key)
            .copied()
            .unwrap_or_default()
            .abs_diff(b.get(key).copied().unwrap_or_default());
        if delta > 0 {
            differences.insert(*key, delta);
        }
    }
    Some(differences)
}

fn pair<'a>(left: &Sensor<'a>, right: &Sensor<'a>) -> Pair<'a> {
    let mut pair = Pair {
        left: left.label,
        right: right.label,
        identical_report: left.sha256 == right.sha256,
        relation: "unknown",
        min_overlap_ms: None,
        max_overlap_ms: None,
        min_gap_ms: None,
        max_gap_ms: None,
        analysis_agrees: left.analysis_complete == right.analysis_complete,
        acquisition_agrees: left.acquisition_quality.authority
            == right.acquisition_quality.authority,
        finding_difference: left.counts.findings.abs_diff(right.counts.findings),
        exposure_difference: left.counts.exposures.abs_diff(right.counts.exposures),
        protocol_differences: protocol_differences(left, right),
        frame_difference: left.counts.frames.abs_diff(right.counts.frames),
    };
    if let (Some(a), Some(b)) = (&left.declared_window, &right.declared_window)
        && a.clock == b.clock
    {
        // Relative clock error is bounded by the sum of the two offset uncertainties.
        // Translation preserves duration, so overlap cannot exceed the shorter interval
        let error = i128::from(a.uncertainty_ms) + i128::from(b.uncertainty_ms);
        let length = |w: &Window| i128::from(w.end_ms) - i128::from(w.start_ms);
        let shortest = length(a).min(length(b));
        let margin = (i128::from(a.end_ms) - i128::from(b.start_ms))
            .min(i128::from(b.end_ms) - i128::from(a.start_ms));
        let min = (margin - error).clamp(0, shortest);
        let max = (margin + error).clamp(0, shortest);
        pair.min_gap_ms = Some((-margin - error).max(0));
        pair.max_gap_ms = Some((-margin + error).max(0));
        pair.min_overlap_ms = Some(min);
        pair.max_overlap_ms = Some(max);
        pair.relation = if max == 0 {
            "disjoint"
        } else if min > 0 {
            "overlap"
        } else {
            "uncertain"
        };
    }
    pair
}

pub(super) fn pairs<'a>(sensors: &[Sensor<'a>]) -> Vec<Pair<'a>> {
    let mut remaining = sensors;
    let mut result = Vec::new();
    while let Some((left, rest)) = remaining.split_first() {
        result.extend(rest.iter().map(|right| pair(left, right)));
        remaining = rest;
    }
    result
}
