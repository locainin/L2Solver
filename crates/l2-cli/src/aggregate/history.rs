//! Version 1 groups report labels by operator sensor ID and nominal clock interval
use super::{Counts, Sensor, windows::Window};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub(super) struct History<'a> {
    pub health: BTreeMap<&'a str, Health<'a>>,
    pub timeline: Vec<Interval<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_accounting: Option<Accounting>,
}

#[derive(Serialize)]
pub(super) struct Health<'a> {
    pub labels: Vec<&'a str>,
    pub complete_reports: usize,
    pub trend: &'static str,
}

#[derive(Serialize)]
pub(super) struct Interval<'a> {
    pub clock: &'a str,
    pub start_ms: i64,
    pub end_ms: i64,
    pub labels: Vec<&'a str>,
    pub totals: Counts,
}

#[derive(Default, Serialize)]
pub(super) struct Accounting {
    pub duplicate_reports: usize,
    pub unique_totals: Counts,
}

type Sample<'a> = (&'a Window, &'a Sensor<'a>);

fn health<'a>(samples: &[Sample<'a>]) -> Result<Health<'a>, &'static str> {
    // Adjacent comparisons suffice because the samples are sorted by start time
    for (&(a, left), &(b, right)) in samples.iter().zip(samples.iter().skip(1)) {
        let overlaps = a.end_ms > b.start_ms;
        if overlaps || a.clock != b.clock || left.kind != right.kind {
            return Err("conflicting sensor clock, kind or history intervals");
        }
    }
    let trend = match samples {
        [.., (_, previous), (_, latest)] => {
            match (previous.analysis_complete, latest.analysis_complete) {
                (true, false) => "regressed",
                (false, true) => "recovered",
                _ => "stable",
            }
        }
        _ => "insufficient_history",
    };
    Ok(Health {
        labels: samples.iter().map(|(_, s)| s.label).collect(),
        complete_reports: samples.iter().filter(|(_, s)| s.analysis_complete).count(),
        trend,
    })
}

pub(super) fn summarize<'a>(
    sensors: &'a [Sensor<'a>],
    account: bool,
) -> Result<History<'a>, &'static str> {
    let mut samples = Vec::new();
    for sensor in sensors {
        samples.push((
            sensor.declared_window.as_ref().ok_or("missing window")?,
            sensor,
        ));
    }
    samples.sort_unstable_by_key(|(w, s)| (&w.clock, w.start_ms, w.end_ms, s.label));
    let mut by_sensor: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut timeline = Vec::new();
    let mut duplicate_accounting = account.then(Accounting::default);
    let mut seen = BTreeSet::new();
    // Never prorate report totals across a partial overlap
    for group in samples.chunk_by(|(a, _), (b, _)| {
        a.clock == b.clock && a.start_ms == b.start_ms && a.end_ms == b.end_ms
    }) {
        let Some((window, _)) = group.first() else {
            continue;
        };
        let mut interval = Interval {
            clock: &window.clock,
            start_ms: window.start_ms,
            end_ms: window.end_ms,
            labels: Vec::new(),
            totals: Counts::default(),
        };
        for &(w, s) in group {
            by_sensor.entry(w.id()).or_default().push((w, s));
            interval.labels.push(s.label);
            interval.totals.add(&s.counts)?;
            if let Some(counts) = &mut duplicate_accounting {
                if seen.insert(&s.sha256) {
                    counts.unique_totals.add(&s.counts)?;
                } else {
                    counts.duplicate_reports += 1;
                }
            }
        }
        timeline.push(interval);
    }
    let health = by_sensor
        .into_iter()
        .map(|(id, series)| Ok((id, health(&series)?)))
        .collect::<Result<_, &'static str>>()?;
    Ok(History {
        health,
        timeline,
        duplicate_accounting,
    })
}
