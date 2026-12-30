//! Only terminal receipts may enter a published collection ledger

use super::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Stages(BTreeMap<String, BTreeMap<String, u64>>);

impl Stages {
    pub fn observe(&mut self, row: &Value) -> Result<()> {
        let stage = row
            .get("stage")
            .and_then(Value::as_str)
            .ok_or("missing stage")?;
        let status = row
            .get("status")
            .and_then(Value::as_str)
            .ok_or("missing operation status")?;
        // Bound cardinality before retaining keys from an untrusted log
        let allowed = match status {
            "completed" => matches!(
                stage,
                "flow"
                    | "http"
                    | "http_chunks"
                    | "mail"
                    | "assembly"
                    | "decode"
                    | "transfer"
                    | "tar_member"
                    | "resource"
                    | "download"
                    | "zip"
                    | "zip_member"
                    | "database"
                    | "wal"
            ),
            "negative" => matches!(
                stage,
                "flow" | "database" | "identify" | "message" | "http_body"
            ),
            "inconclusive" => stage == "flow",
            "blocked" => {
                matches!(
                    stage,
                    "reconstruction"
                        | "session"
                        | "http"
                        | "http_range"
                        | "mail"
                        | "message_partial"
                        | "message"
                        | "transfer"
                        | "tar"
                        | "decode"
                        | "database"
                        | "wal"
                        | "zip"
                        | "zip_member"
                ) && row.get("detail").is_some_and(Value::is_object)
            }
            _ => false,
        };
        if !allowed {
            return Err("unexpected collection stage or nonterminal disposition".into());
        }
        let count = self
            .0
            .entry(stage.to_owned())
            .or_default()
            .entry(status.to_owned())
            .or_default();
        *count = count
            .checked_add(1)
            .ok_or("collection stage count overflow")?;
        Ok(())
    }

    pub fn count(&self, status: &str) -> u64 {
        // Each operation consumes at least one byte of the bounded receipt log
        self.0.values().filter_map(|stage| stage.get(status)).sum()
    }

    pub fn complete(&self, unsupported_packets: u64) -> bool {
        unsupported_packets == 0 && self.count("blocked") == 0 && self.count("inconclusive") == 0
    }
}
