//! Only an explicit selection in a dated series constitutes baseline approval

use super::{
    Entry, Revision, changes, regressions,
    snapshot::{Document, Frame, Metadata, saved::Saved},
};
use crate::{bounded_json, input};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{error::Error, path::Path};

#[derive(Deserialize)]
struct Header {
    schema: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Series {
    #[serde(rename = "schema")]
    _schema: String,
    approved_as_of: Option<u64>,
    snapshots: Vec<Document>,
}

#[derive(Default)]
pub(super) struct History {
    pub frames: Vec<Frame>,
    approved: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct Point<'a> {
    pub metadata: &'a Metadata,
    pub complete: usize,
    pub incomplete: usize,
    pub conflicts: usize,
    pub policy_changes: Vec<RuleChange<'a>>,
    pub changed: Option<usize>,
    pub regressed: Option<usize>,
}

#[derive(Serialize)]
pub(super) struct RuleChange<'a> {
    pub scope: &'a str,
    pub control: &'a str,
    pub before: &'a [String],
    pub after: &'a [String],
}

fn rule_change<'a>(revision: &Revision<'a>) -> Option<RuleChange<'a>> {
    let before = revision
        .before
        .map_or(&[] as &[String], |row| row.required.as_slice());
    let after = revision
        .after
        .map_or(&[] as &[String], |row| row.required.as_slice());
    (before != after).then_some(RuleChange {
        scope: revision.scope,
        control: revision.control,
        before,
        after,
    })
}

fn baseline_losses(before: &Entry, after: Option<&Entry>) -> Vec<&'static str> {
    let mut reasons = regressions(before, after);
    if before
        .required
        .iter()
        .any(|stage| after.is_none_or(|row| !row.required.contains(stage)))
    {
        reasons.push("requirement_removed");
    }
    // Approval pins either explicit state. Unknown and conflicting values are never targets
    if let Some(row) = after {
        for (old, new, reason) in [
            (before.declared, row.declared, "declared_changed"),
            (before.observed, row.observed, "observed_changed"),
            (before.verified, row.verified, "verified_changed"),
        ] {
            if matches!(
                (old, new),
                ("enabled", "disabled") | ("disabled", "enabled")
            ) {
                reasons.push(reason);
            }
        }
    }
    reasons
}

#[derive(Serialize)]
pub(super) struct Baseline<'a> {
    pub metadata: &'a Metadata,
    pub regressions: Vec<Loss<'a>>,
}

#[derive(Serialize)]
pub(super) struct Loss<'a> {
    pub scope: &'a str,
    pub control: &'a str,
    pub reasons: Vec<&'static str>,
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Box<dyn Error>> {
    // Parser messages can include rejected input values
    serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "invalid control evidence at line {}, column {}",
            e.line(),
            e.column()
        )
        .into()
    })
}

const LIMIT: u64 = 1_048_576;

pub(super) fn read(path: &Path) -> Result<Frame, Box<dyn Error>> {
    Ok(parse::<Document>(&bounded_json::read_bytes(input::regular(path)?, LIMIT)?)?.resolve()?)
}

const fn check_order(before: u64, now: u64) -> Result<(), &'static str> {
    if before >= now {
        return Err("history requires increasing snapshot times");
    }
    Ok(())
}

impl History {
    pub fn read(path: &Path, current: &Frame) -> Result<Self, Box<dyn Error>> {
        // Pretty-printed reports can expand beyond the raw evidence ceiling
        let bytes = bounded_json::read_bytes(input::regular(path)?, 16 * LIMIT)?;
        Self::decode(&bytes, current)
    }

    fn decode(bytes: &[u8], current: &Frame) -> Result<Self, Box<dyn Error>> {
        let frame = match parse::<Header>(bytes)?.schema.as_str() {
            "control-report-v1" | "control-report-v2" => parse::<Saved>(bytes)?.resolve()?,
            _ if u64::try_from(bytes.len())? > LIMIT => {
                return Err("JSON input exceeds its byte limit".into());
            }
            "control-history-v1" => {
                return Self::series(parse(bytes)?, current).map_err(Into::into);
            }
            _ => parse::<Document>(bytes)?.resolve()?,
        };
        // Legacy evidence may lack a date on either side of a single comparison
        if let (Some(before), Some(now)) = (frame.0.as_of, current.0.as_of) {
            check_order(before, now)?;
        }
        Ok(Self {
            frames: vec![frame],
            approved: None,
        })
    }

    fn series(series: Series, current: &Frame) -> Result<Self, &'static str> {
        if !(1..=64).contains(&series.snapshots.len()) {
            return Err("invalid control history length");
        }
        let frames = series
            .snapshots
            .into_iter()
            .map(Document::resolve)
            .collect::<Result<Vec<_>, _>>()?;
        let mut last = None;
        for (meta, _) in frames.iter().chain([current]) {
            let now = meta
                .as_of
                .ok_or("history requires increasing snapshot times")?;
            if let Some(before) = last {
                check_order(before, now)?;
            }
            last = Some(now);
        }
        if series.approved_as_of.is_some()
            && !frames.iter().any(|(m, _)| m.as_of == series.approved_as_of)
        {
            return Err("approved baseline absent from history");
        }
        Ok(Self {
            frames,
            approved: series.approved_as_of,
        })
    }

    pub fn baseline<'a>(&'a self, current: &Frame) -> Option<Baseline<'a>> {
        let time = self.approved?;
        let (metadata, rows) = self
            .frames
            .iter()
            .find(|(meta, _)| meta.as_of == Some(time))?;
        let regressions = rows
            .iter()
            .filter_map(|(key, before)| {
                let reasons = baseline_losses(before, current.1.get(key));
                (!reasons.is_empty()).then_some(Loss {
                    scope: &before.scope,
                    control: &before.control,
                    reasons,
                })
            })
            .collect();
        Some(Baseline {
            metadata,
            regressions,
        })
    }

    pub fn trend<'a>(&'a self, current: &'a Frame) -> (Vec<Point<'a>>, Option<Vec<Revision<'a>>>) {
        let mut prior = None;
        let mut delta = None;
        let points = self
            .frames
            .iter()
            .chain([current])
            .map(|(metadata, rows)| {
                delta = prior.replace(rows).map(|old| changes(rows, old));
                let (mut complete, mut incomplete, mut conflicts) = (0_usize, 0_usize, 0_usize);
                for row in rows.values() {
                    complete += usize::from(row.disposition == "complete");
                    incomplete += usize::from(row.disposition == "incomplete");
                    conflicts += usize::from(row.status == "conflict");
                }
                Point {
                    metadata,
                    complete,
                    incomplete,
                    conflicts,
                    policy_changes: delta.iter().flatten().filter_map(rule_change).collect(),
                    changed: delta.as_ref().map(Vec::len),
                    regressed: delta
                        .as_ref()
                        .map(|d| d.iter().filter(|r| !r.regressions.is_empty()).count()),
                }
            })
            .collect();
        (points, delta)
    }
}
