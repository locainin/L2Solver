//! Rebuild the current frame of a saved report without trusting its conclusions

use super::{Claim, Entry, Fields, Frame, Metadata, Record, Snapshot, identifier};
use crate::controls::policy::validate_stages;
use serde::{Deserialize, de::IgnoredAny};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::controls) struct Saved {
    schema: String,
    current: Metadata,
    controls: Vec<Entry<String>>,
    // Prior comparisons carry no authority over this report's current evidence
    #[serde(rename = "notice")]
    _notice: IgnoredAny,
    #[serde(rename = "previous")]
    _previous: IgnoredAny,
    #[serde(rename = "history")]
    _history: IgnoredAny,
    #[serde(rename = "trend")]
    _trend: Option<IgnoredAny>,
    #[serde(rename = "baseline")]
    _baseline: Option<IgnoredAny>,
}

impl Saved {
    pub(in crate::controls) fn resolve(self) -> Result<Frame, &'static str> {
        let meta = self.current;
        if !meta.matches_report(&self.schema)
            || self.controls.len() > 4096
            || self.controls.iter().map(|r| r.claims.len()).sum::<usize>() > 4096
            || self
                .controls
                .iter()
                .filter(|r| r.exception.is_some())
                .count()
                > 1024
        {
            return Err("invalid saved control report");
        }
        let mut rows = Snapshot::new();
        for row in self.controls {
            let key = (row.scope.clone(), row.control.clone());
            if rows.insert(key, row.restore(&meta)?).is_some() {
                return Err("duplicate saved control");
            }
        }
        Ok((meta, rows))
    }
}

impl Entry<String> {
    fn restore(self, meta: &Metadata) -> Result<Entry, &'static str> {
        self.validate_rule(meta)?;
        // Compare all derived fields, including expiration, against a fresh reconciliation
        let expected = serde_json::to_value(&self).map_err(|_| "invalid saved row")?;
        let key = (self.scope, self.control);
        let claims = self
            .claims
            .into_iter()
            .map(|claim| claim.restore(&key, meta))
            .collect::<Result<Vec<_>, _>>()?;
        if claims.windows(2).any(|pair| matches!(pair,[a,b] if a>=b)) {
            return Err("unsorted or duplicate saved claims");
        }
        let mut exception = self.exception;
        if let Some(decision) = &mut exception {
            decision.expired = Some(decision.expires()) <= meta.as_of;
        }
        let row = Entry::reconcile(&key, claims, self.required, exception);
        if serde_json::to_value(&row).map_err(|_| "invalid saved row")? != expected {
            return Err("inconsistent saved control report");
        }
        Ok(row)
    }
}

impl Claim<String> {
    fn restore(self, key: &super::Key, meta: &Metadata) -> Result<Claim, &'static str> {
        let fields = Fields {
            scope: key.0.clone(),
            control: key.1.clone(),
            state: self.state,
            source: self.source,
            sha256: self.sha256,
        };
        let record = match (self.role.as_str(), self.event) {
            ("observed", Some(event)) if fields.source == "log" && Some(event.at) <= meta.as_of => {
                Record::Event { fields, event }
            }
            _ if meta.schema == "control-events-v1" => return Err("invalid saved event"),
            ("observed", None) => Record::Observed(fields),
            ("declared", None) => Record::Declared(fields),
            ("verified", None) => Record::Verified(fields),
            _ => return Err("invalid saved claim"),
        };
        Ok(record.validate()?.1)
    }
}

impl Metadata {
    fn matches_report(&self, schema: &str) -> bool {
        let mut ids = BTreeSet::new();
        match (schema, self.schema.as_str(), self.as_of) {
            ("control-report-v1", "control-evidence-v1", None)
            | ("control-report-v2", "control-events-v1", Some(_)) => self.lineage.is_empty(),
            ("control-report-v2", "control-evidence-v2", Some(_)) => {
                (1..=16).contains(&self.lineage.len())
                    && self
                        .lineage
                        .iter()
                        .all(|v| identifier(&v.id) && ids.insert(&v.id))
            }
            _ => false,
        }
    }
}
impl Entry<String> {
    fn validate_rule(&self, meta: &Metadata) -> Result<(), &'static str> {
        if !identifier(&self.scope) || !identifier(&self.control) {
            return Err("invalid saved control");
        }
        if self.required.is_empty() {
            if self.exception.is_some() || self.claims.is_empty() {
                return Err("unscoped saved control");
            }
        } else {
            if meta.lineage.is_empty() || !self.required.is_sorted() {
                return Err("invalid saved requirements");
            }
            validate_stages(&self.required)?;
        }
        Ok(())
    }
}
