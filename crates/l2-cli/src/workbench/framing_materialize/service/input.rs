use super::{FramingSelectionBasis, Selection};
use l2_workbench::{
    carrier::discovery::mapped_node_with_supporting_mappings,
    evidence::{ByteMapping, Case, CheckedByteMappingCursor, EvidenceError, clip_byte_mappings},
    protocol::{ByteRange, FramingKind},
};
use std::{collections::HashSet, error::Error, ops::Range};

const MAX_CACHED_REPORTS: usize = 256;

// An immutable physical blob digest witnesses both its packed header and bytes.
// This bounded cache never enters a checkpoint or replaces a CLI rule check
#[derive(Default)]
pub(in crate::workbench) struct SelectionCache {
    verified: HashSet<String>,
}

impl SelectionCache {
    pub(in crate::workbench) fn mark_verified(&mut self, blob_id: &str) {
        if self.verified.contains(blob_id) {
            return;
        }
        if self.verified.len() >= MAX_CACHED_REPORTS {
            self.verified.clear();
        }
        self.verified.insert(blob_id.to_owned());
    }

    pub(super) fn validate(
        &mut self,
        case: &Case,
        basis: FramingSelectionBasis,
    ) -> Result<Option<String>, Box<dyn Error>> {
        let Some(id) = basis.report_node() else {
            return Ok(None);
        };
        let blob_id = report_blob(case, id)?;
        if !self.verified.contains(blob_id) {
            retained_discovery_report(case, id)?;
            if self.verified.len() >= MAX_CACHED_REPORTS {
                self.verified.clear();
            }
            self.verified.insert(blob_id.to_owned());
        }
        Ok(Some(blob_id.to_owned()))
    }
}

fn report_blob(case: &Case, id: u64) -> Result<&str, Box<dyn Error>> {
    let report = case
        .node(id)
        .ok_or("selected framing discovery report is missing")?;
    if report.kind != "recovery_framing_discovery_report" {
        return Err("selected node is not a framing discovery report".into());
    }
    report
        .blob
        .as_deref()
        .ok_or_else(|| "selected framing discovery report has no retained bytes".into())
}

// Skip per-run boundary and holdout arrays during selection. They can be
// several MiB even for a rule with only a handful of hypotheses
#[derive(serde::Deserialize)]
struct DiscoveryReport {
    version: u64,
    case_scope: String,
    source_id: String,
    #[serde(rename = "cohort")]
    _cohort: serde_json::Map<String, serde_json::Value>,
    bootstrap: Option<Bootstrap>,
}

#[derive(serde::Deserialize)]
struct Bootstrap {
    hypotheses: Option<Vec<serde_json::Value>>,
}

/// Check caller-specified discovery provenance when the retained report includes candidates
pub(in crate::workbench) fn validate_cli_discovered_rule(
    case: &Case,
    report_node: u64,
    rule: &FramingKind,
) -> Result<(), Box<dyn Error>> {
    report_blob(case, report_node)?;
    let report = retained_discovery_report(case, report_node)?;
    let selected_rule = serde_json::to_value(rule)?;
    let hypotheses = report
        .bootstrap
        .and_then(|bootstrap| bootstrap.hypotheses)
        .ok_or("selected framing discovery report has no retained hypotheses")?;
    if !hypotheses.contains(&selected_rule) {
        return Err("selected framing rule is not listed in the discovery report".into());
    }
    Ok(())
}

fn retained_discovery_report(case: &Case, id: u64) -> Result<DiscoveryReport, Box<dyn Error>> {
    let report: DiscoveryReport = case.read_export_receipt(id)?;
    if report.version != 1 || report.case_scope != "current_case" || report.source_id.is_empty() {
        return Err("selected framing discovery report has an unsupported schema".into());
    }
    Ok(report)
}

pub(in crate::workbench) fn clip_mappings(
    mappings: &[ByteMapping],
    cursor: &mut Option<CheckedByteMappingCursor<'_>>,
    range: Range<usize>,
) -> Result<Vec<ByteMapping>, EvidenceError> {
    let Some(mapping_cursor) = cursor.as_mut() else {
        return clip_byte_mappings(mappings, range);
    };
    if let Some(clipped) = mapping_cursor.clip_range(range.clone())? {
        return Ok(clipped);
    }
    *cursor = None;
    clip_byte_mappings(mappings, range)
}

pub(super) fn select_input(case: &Case, node_id: u64) -> Result<Selection, Box<dyn Error>> {
    let node = case
        .node(node_id)
        .ok_or("selected framing node is missing")?;
    if node.kind == "decoding_output" {
        return select_contextual_output(case, node);
    }
    if node.kind != "tcp_byte_run" {
        return Err(
            "selected node must be a retained TCP run or contextual transform output".into(),
        );
    }
    let mapped = mapped_node_with_supporting_mappings(case, node_id)?;
    if mapped.bytes.is_empty() {
        return Err("selected framing input is empty".into());
    }
    let input_blob = mapped
        .node
        .blob
        .clone()
        .ok_or("selected framing input has no retained blob")?;
    let mut input_bytes = Vec::new();
    input_bytes.try_reserve_exact(mapped.bytes.len())?;
    input_bytes.extend_from_slice(mapped.bytes);
    let mut mappings = Vec::new();
    mappings.try_reserve_exact(mapped.mappings.len())?;
    mappings.extend(mapped.mappings.into_iter().map(ByteMapping::from));
    Ok(Selection {
        content_screen: None,
        input_kind: mapped.node.kind.clone(),
        input_blob,
        input_bytes,
        mappings,
    })
}

fn select_contextual_output(
    case: &Case,
    node: &l2_workbench::evidence::Node,
) -> Result<Selection, Box<dyn Error>> {
    let (blob_id, bytes) = contextual_bytes(case, node)?;
    let mut input_bytes = Vec::new();
    input_bytes.try_reserve_exact(bytes.len())?;
    input_bytes.extend_from_slice(bytes);
    Ok(Selection {
        content_screen: None,
        input_kind: node.kind.clone(),
        input_blob: blob_id.to_owned(),
        input_bytes,
        mappings: Vec::new(),
    })
}

// Contextual streams retain their decoder lineage and logical offsets. A
// successful decode does not establish a bytewise mapping to packet data
pub(in crate::workbench) fn contextual_bytes<'a>(
    case: &'a Case,
    node: &'a l2_workbench::evidence::Node,
) -> Result<(&'a str, &'a [u8]), Box<dyn Error>> {
    let source_input_node = node
        .details
        .get("source_input_node")
        .and_then(serde_json::Value::as_u64)
        .filter(|node_id| *node_id != 0)
        .ok_or("contextual transform output has no source input")?;
    let receipt_node_id = node
        .details
        .get("shared_transform_receipt")
        .and_then(serde_json::Value::as_u64)
        .filter(|node_id| *node_id != 0)
        .ok_or("contextual transform output has no decoder receipt")?;
    if node.kind != "decoding_output" || !node.ranges.is_empty() {
        return Err("contextual transform output has invalid source provenance".into());
    }
    let receipt_node = case
        .node(receipt_node_id)
        .filter(|receipt| receipt.kind == "decoding_receipt")
        .ok_or("contextual transform output has an invalid decoder receipt")?;
    let (blob_id, bytes) =
        validate_contextual_decoder_receipt(case, receipt_node, source_input_node, node)?;
    if bytes.is_empty() {
        return Err("selected framing input is empty".into());
    }
    Ok((blob_id, bytes))
}

fn validate_contextual_decoder_receipt<'a>(
    case: &'a Case,
    receipt_node: &'a l2_workbench::evidence::Node,
    source_input_node_id: u64,
    output_node: &'a l2_workbench::evidence::Node,
) -> Result<(&'a str, &'a [u8]), Box<dyn Error>> {
    let source_input = case
        .node(source_input_node_id)
        .ok_or("contextual transform source input is missing")?;
    if receipt_node.details.get("operation_completed") != Some(&serde_json::Value::Bool(true))
        || receipt_node.details.get("constraints_satisfied") != Some(&serde_json::Value::Bool(true))
    {
        return Err("contextual transform output does not have a completed decoder receipt".into());
    }

    let receipt_blob_id = receipt_node
        .blob
        .as_deref()
        .ok_or("decoder receipt has no retained bytes")?;
    let receipt_blob = case
        .blob(receipt_blob_id)
        .ok_or("decoder receipt bytes are missing")?;
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_blob.bytes)?;
    let source_blob_id = source_input
        .blob
        .as_deref()
        .ok_or("contextual transform source input has no retained blob")?;
    let source_blob = case
        .blob(source_blob_id)
        .ok_or("contextual transform source input bytes are missing")?;
    let output_blob_id = output_node
        .blob
        .as_deref()
        .ok_or("contextual transform output has no retained blob")?;
    let output_blob = case
        .blob(output_blob_id)
        .ok_or("contextual transform output bytes are missing")?;

    // Blob IDs already carry the digest checked by Case, so reuse them for receipt matching
    let input_length = receipt
        .get("input_length")
        .and_then(serde_json::Value::as_u64)
        .and_then(|length| usize::try_from(length).ok());
    let input_sha256 = receipt
        .get("input_sha256")
        .and_then(serde_json::Value::as_str);
    let output_length = receipt
        .get("output_length")
        .and_then(serde_json::Value::as_u64)
        .and_then(|length| usize::try_from(length).ok());
    let output_sha256 = receipt
        .get("output_sha256")
        .and_then(serde_json::Value::as_str);
    if input_length != Some(source_blob.bytes.len())
        || input_sha256 != source_blob_id.strip_prefix("sha256:")
        || output_length != Some(output_blob.bytes.len())
        || output_sha256 != output_blob_id.strip_prefix("sha256:")
    {
        return Err("decoder receipt does not match the contextual output bytes".into());
    }
    Ok((output_blob_id, output_blob.bytes.as_slice()))
}

pub(super) fn byte_range(bytes: &[u8], range: ByteRange) -> Result<&[u8], Box<dyn Error>> {
    bytes
        .get(range.start..range.end)
        .ok_or_else(|| "selected rule returned an out-of-range byte interval".into())
}
