//! Pairwise time bounds from operator-declared clock domains
use super::{Sensor, bounded_json, input, valid_source_label};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, error::Error, path::Path};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Window {
    label: String,
    clock: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sensor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    precision_ms: Option<std::num::NonZeroU64>,
    start_ms: i64,
    end_ms: i64,
    uncertainty_ms: u64,
}

pub(super) fn read(path: Option<&Path>) -> Result<BTreeMap<String, Window>, Box<dyn Error>> {
    let mut result = BTreeMap::new();
    if let Some(path) = path {
        let values: Vec<Window> = bounded_json::read(input::regular_no_follow(path)?, 65536)?;
        let mut ids = std::collections::BTreeSet::new();
        for value in values {
            let id = value.sensor_id.as_ref().unwrap_or(&value.label);
            if !valid_source_label(id) || !ids.insert(id.clone()) {
                return Err("duplicate or invalid sensor identifier".into());
            }
            if !valid_source_label(&value.clock)
                || !valid_source_label(&value.label)
                || value.start_ms >= value.end_ms
            {
                return Err("invalid clock, label or time interval".into());
            }
            if result.insert(value.label.clone(), value).is_some() {
                return Err("duplicate time window label".into());
            }
        }
    }
    Ok(result)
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
