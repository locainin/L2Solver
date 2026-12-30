//! Prioritize unresolved investigation work without counting unobserved children

use super::{Result, catalog};
use crate::output::write_json_line;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write, path::Path};

pub(super) fn include(stage: &str, status: &str) -> bool {
    matches!(
        status,
        "blocked" | "failed" | "pending" | "inconclusive" | "excluded"
    ) || (stage == "http_body" && status == "negative")
}

// These are observation counts. A single transfer can have several blocked
// observations, and a blocked upstream parse cannot establish a child count
#[derive(Default, Serialize)]
pub(in crate::investigation) struct Limitations {
    total: u64,
    pub(in crate::investigation) blocked_branches: u64,
    depth_limited_branches: u64,
    blocked_upstream: u64,
    blocked_transfer_observations: u64,
    unsupported_transport_packets: u64,
    by_status: BTreeMap<String, u64>,
    by_stage: BTreeMap<String, BTreeMap<String, u64>>,
}

fn add(slot: &mut u64, amount: u64) -> Result<()> {
    *slot = slot
        .checked_add(amount)
        .ok_or("limitation count overflow")?;
    Ok(())
}

impl Limitations {
    fn tally(&mut self, stage: &str, status: &str, count: u64) -> Result<()> {
        if !include(stage, status) || count == 0 {
            return Ok(());
        }
        if stage.len() > 64 || (self.by_stage.len() >= 128 && !self.by_stage.contains_key(stage)) {
            return Err("too many or oversized limitation stages".into());
        }
        add(&mut self.total, count)?;
        add(self.by_status.entry(status.to_owned()).or_default(), count)?;
        add(
            self.by_stage
                .entry(stage.to_owned())
                .or_default()
                .entry(status.to_owned())
                .or_default(),
            count,
        )?;
        if status == "blocked" {
            if stage == "branch" {
                add(&mut self.blocked_branches, count)?;
            } else {
                add(&mut self.blocked_upstream, count)?;
                if matches!(
                    stage,
                    "reconstruction"
                        | "session"
                        | "http"
                        | "http_range"
                        | "mail"
                        | "message_partial"
                        | "message"
                        | "transfer"
                ) {
                    add(&mut self.blocked_transfer_observations, count)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::investigation) fn observe_report(&mut self, report: &Value) -> Result<()> {
        let stages = report
            .get("stages")
            .and_then(Value::as_object)
            .ok_or("missing collection stages")?;
        for (stage, counts) in stages {
            for (status, count) in counts.as_object().ok_or("missing stage counts")? {
                self.tally(stage, status, count.as_u64().ok_or("invalid stage count")?)?;
            }
        }
        let packets = report
            .pointer("/source/unsupported_transport_packets")
            .and_then(Value::as_u64)
            .ok_or("missing transport exclusion count")?;
        if packets > 0 {
            self.tally("transport", "excluded", 1)?;
            add(&mut self.unsupported_transport_packets, packets)?;
        }
        Ok(())
    }

    pub(in crate::investigation) fn observe_branch(&mut self, branch: &Value) -> Result<()> {
        let status = catalog::text(branch, "status").ok_or("missing branch status")?;
        self.tally("branch", status, 1)?;
        if status == "blocked" && catalog::text(branch, "reason") == Some("depth_limit") {
            add(&mut self.depth_limited_branches, 1)?;
        }
        Ok(())
    }
}

pub(in crate::investigation) fn unresolved(
    path: &Path,
    filter: Option<&str>,
    summary: bool,
    out: &mut impl Write,
) -> Result<bool> {
    let db = catalog::for_receipts(path, true)?;
    let mut out = catalog::writer(out);
    // Skip sorting when counting. For detailed listings only sort IDs, preserving
    // discovery order among ties and keeping large receipts out of the sort
    let mut statement = db.prepare(if summary {
        "SELECT id FROM records WHERE unresolved=1 AND (?1 IS NULL OR status=?1)"
    } else {
        "SELECT id FROM records WHERE unresolved=1 AND (?1 IS NULL OR status=?1)
         ORDER BY CASE
            WHEN stage='branch' AND status IN ('failed','blocked') THEN 0
            WHEN status IN ('failed','blocked') THEN 1
            WHEN status IN ('pending','inconclusive') THEN 2
            WHEN status='excluded' THEN 3
            ELSE 4 END, id"
    })?;
    let mut details =
        db.prepare("SELECT capture,stage,status,reason,metadata,name FROM records WHERE id=?1")?;
    let mut rows = statement.query([filter])?;
    let mut totals = Limitations::default();
    while let Some(entry) = rows.next()? {
        let mut found = details.query([entry.get::<_, i64>(0)?])?;
        let row = found.next()?.ok_or("missing unresolved receipt")?;
        let stage = row.get_ref(1)?.as_str()?;
        let status = row.get_ref(2)?.as_str()?;
        let mut receipt: Value = serde_json::from_slice(row.get_ref(4)?.as_bytes()?)?;
        if summary {
            if stage == "branch" {
                totals.observe_branch(&receipt)?;
            } else {
                totals.tally(stage, status, 1)?;
                if stage == "transport" && status == "excluded" {
                    add(
                        &mut totals.unsupported_transport_packets,
                        receipt
                            .get("count")
                            .and_then(Value::as_u64)
                            .ok_or("missing excluded packet count")?,
                    )?;
                }
            }
            continue;
        }
        let mut item = json!({"capture_sha256":row.get_ref(0)?.as_str()?,"stage":stage,"status":status,
            "reason":row.get_ref(3)?.as_str_or_null()?,"member_name":row.get_ref(5)?.as_str_or_null()?});
        let key = if stage == "branch" {
            // Preserve the branch field for consumers of the original directory reports
            receipt
                .as_object_mut()
                .ok_or("invalid branch")?
                .remove("stage");
            "branch"
        } else {
            "receipt"
        };
        item.as_object_mut()
            .ok_or("invalid unresolved item")?
            .insert(key.into(), receipt);
        write_json_line(&item, &mut out)?;
    }
    if summary {
        write_json_line(&totals, &mut out)?;
    }
    Ok(true)
}
