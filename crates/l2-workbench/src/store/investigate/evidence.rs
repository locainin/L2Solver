use crate::{
    evidence::{FLOW_SELECTION_KIND, FLOW_SELECTION_PREDICATE},
    investigation::BuildResult,
    reconstruction::{RecordRetentionLimit, RecordRetentionStatus},
    store::{Result, Source, Store, invalid},
};
use serde::Serialize;

const FLOW_SELECTION_RECEIPT_SCHEMA_VERSION: u64 = 2;

pub(super) struct FlowEvidence<'a> {
    pub(super) requested_flows: &'a [i64],
    pub(super) selected_flows: &'a [i64],
    pub(super) flow_counts: &'a [FlowContribution],
    pub(super) source_id: &'a str,
    pub(super) total: u64,
    pub(super) retained: u64,
    pub(super) omitted: u64,
    pub(super) retention_limits: &'a [RecordRetentionLimit],
}

#[derive(Serialize)]
pub(super) struct FlowContribution {
    pub(super) flow_id: i64,
    pub(super) packet_records: u64,
}

#[derive(Serialize)]
struct FlowSelectionReceipt<'a> {
    requested_flow_ids: &'a [i64],
    flow_contributions: &'a [FlowContribution],
}

pub(super) fn initial_store_case(source: &Source, store: &Store) -> Result<BuildResult> {
    let mut case = if let Some(budget) = store.memory_budget() {
        crate::evidence::Case::with_memory_budget(budget)?
    } else {
        crate::evidence::Case::new()
    };
    // Native collection and selection receipts are the first nodes in this Case
    if store.paged_cases_enabled() {
        case.enable_paged_relationships();
    }
    let mut result = BuildResult {
        case,
        complete: true,
    };
    let hash = source
        .source_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("invalid indexed source hash"))?;
    let source_id = result
        .case
        .add_source(&source.label, "capture", source.bytes, hash, None)?;
    crate::capture_collection::apply_to_case(&mut result, &source_id, source.collection_summary)?;
    Ok(result)
}

pub(super) fn omitted_records(total: u64, retained: u64) -> Result<u64> {
    total
        .checked_sub(retained)
        .ok_or_else(|| invalid("retained flow records exceeded selected record count"))
}

pub(super) fn check_record_count(actual: u64, selected: u64) -> Result<()> {
    if actual != selected {
        return Err(invalid(
            "selected flow counts disagree with the source-local cohort packet count",
        ));
    }
    Ok(())
}

pub(super) fn add_flow_evidence(
    result: &mut BuildResult,
    evidence: &FlowEvidence<'_>,
) -> Result<()> {
    let receipt = serde_json::to_vec(&FlowSelectionReceipt {
        requested_flow_ids: evidence.requested_flows,
        flow_contributions: evidence.flow_counts,
    })?;
    result.case.add_bytes_node(
        FLOW_SELECTION_KIND,
        &receipt,
        Vec::new(),
        serde_json::Value::Object(flow_selection_details(evidence)),
    )?;
    Ok(())
}

fn flow_selection_details(
    evidence: &FlowEvidence<'_>,
) -> serde_json::Map<String, serde_json::Value> {
    let retention_status = if evidence.omitted == 0 {
        RecordRetentionStatus::Complete
    } else {
        RecordRetentionStatus::ResourceTruncatedPrefix
    };
    let mut details: serde_json::Map<String, serde_json::Value> = [
        ("representation", serde_json::json!("json_blob")),
        (
            "receipt_schema_version",
            serde_json::json!(FLOW_SELECTION_RECEIPT_SCHEMA_VERSION),
        ),
        (
            "flow_count",
            serde_json::json!(evidence.selected_flows.len()),
        ),
        (
            "requested_flow_count",
            serde_json::json!(evidence.requested_flows.len()),
        ),
        (
            "duplicate_flow_selections_removed",
            serde_json::json!(evidence.requested_flows.len() - evidence.selected_flows.len()),
        ),
        ("selected_records", serde_json::json!(evidence.total)),
        (
            "retained_input_records",
            serde_json::json!(evidence.retained),
        ),
        ("omitted_records", serde_json::json!(evidence.omitted)),
        ("retention_status", serde_json::json!(retention_status)),
        (
            "retention_limits",
            serde_json::json!(evidence.retention_limits),
        ),
        ("source_id", serde_json::json!(evidence.source_id)),
        ("predicate", serde_json::json!(FLOW_SELECTION_PREDICATE)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    if let [flow_id] = evidence.requested_flows {
        details.insert("flow_id".to_owned(), serde_json::json!(flow_id));
    }
    details
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_records_rejects_underflow() -> Result<()> {
        assert_eq!(omitted_records(10, 4)?, 6);
        assert_eq!(omitted_records(10, 10)?, 0);
        assert!(omitted_records(3, 4).is_err());
        Ok(())
    }
}
