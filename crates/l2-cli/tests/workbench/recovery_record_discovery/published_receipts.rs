use super::{Case, TestResult, Value};
use crate::workbench::recovery_executor::test_support::published_case;
use serde::Deserialize;
use serde_json::value::RawValue;

// The publication boundary restores logical blob identities and packed JSON.
// Ignore all edges here, even for fixtures exceeding the legacy JSON ceiling
#[derive(Deserialize)]
pub(super) struct Receipts {
    nodes: Vec<Reference>,
    blobs: Vec<Payload>,
}

#[derive(Deserialize)]
struct Reference {
    id: u64,
    blob: Option<String>,
}

#[derive(Deserialize)]
struct Payload {
    id: String,
    inline_payload: Option<Box<RawValue>>,
}

impl Receipts {
    pub(super) fn read(case: &Case) -> TestResult<Self> {
        published_case(case)
    }

    pub(super) fn receipt(&self, node: u64) -> TestResult<Value> {
        let id = self
            .nodes
            .iter()
            .find(|n| n.id == node)
            .and_then(|n| n.blob.as_deref())
            .ok_or("published receipt node has no blob")?;
        let raw = self
            .blobs
            .iter()
            .find(|b| b.id == id)
            .and_then(|b| b.inline_payload.as_deref())
            .ok_or("published receipt payload is missing")?;
        Ok(serde_json::from_str(raw.get())?)
    }
}
