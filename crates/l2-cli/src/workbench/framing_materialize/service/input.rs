use super::{FramingSelectionBasis, Selection};
use l2_workbench::{
    carrier::discovery::{DiscoveryMapping, mapped_node_with_supporting_mappings},
    evidence::{ByteMapping, Case, CheckedByteMappingCursor, EvidenceError, clip_byte_mappings},
    protocol::{ByteRange, FramingKind},
};
use std::{error::Error, ops::Range};

pub(super) fn validate_selection_basis(
    case: &Case,
    basis: FramingSelectionBasis,
) -> Result<Option<String>, Box<dyn Error>> {
    let Some(report_node) = basis.report_node() else {
        return Ok(None);
    };
    let (blob_id, _) = retained_discovery_report(case, report_node)?;
    Ok(Some(blob_id))
}

/// Check caller-specified discovery provenance when the retained report includes candidates
pub(in crate::workbench) fn validate_cli_discovered_rule(
    case: &Case,
    report_node: u64,
    rule: &FramingKind,
) -> Result<(), Box<dyn Error>> {
    let (_, report) = retained_discovery_report(case, report_node)?;
    let selected_rule = serde_json::to_value(rule)?;
    let hypotheses = report
        .pointer("/bootstrap/hypotheses")
        .and_then(serde_json::Value::as_array)
        .ok_or("selected framing discovery report has no retained hypotheses")?;
    if !hypotheses
        .iter()
        .any(|hypothesis| hypothesis == &selected_rule)
    {
        return Err("selected framing rule is not listed in the discovery report".into());
    }
    Ok(())
}

fn retained_discovery_report(
    case: &Case,
    report_node_id: u64,
) -> Result<(String, serde_json::Value), Box<dyn Error>> {
    let report_node = case
        .node(report_node_id)
        .ok_or("selected framing discovery report is missing")?;
    if report_node.kind != "recovery_framing_discovery_report" {
        return Err("selected node is not a framing discovery report".into());
    }
    let blob_id = report_node
        .blob
        .as_deref()
        .ok_or("selected framing discovery report has no retained bytes")?;
    let report_blob = case
        .blob(blob_id)
        .ok_or("selected framing discovery report has no retained bytes")?;
    let report: serde_json::Value = serde_json::from_slice(&report_blob.bytes)?;
    let has_source_identity = report
        .get("source_id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|source_id| !source_id.is_empty());
    if report.get("version").and_then(serde_json::Value::as_u64) != Some(1)
        || report.get("case_scope").and_then(serde_json::Value::as_str) != Some("current_case")
        || !has_source_identity
        || !report
            .get("cohort")
            .is_some_and(serde_json::Value::is_object)
    {
        return Err("selected framing discovery report has an unsupported schema".into());
    }
    Ok((blob_id.to_owned(), report))
}

pub(super) fn clip_mappings(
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
    mappings.extend(mapped.mappings.into_iter().map(to_mapping));
    Ok(Selection {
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
    if !node.ranges.is_empty() {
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
    let mut input_bytes = Vec::new();
    input_bytes.try_reserve_exact(bytes.len())?;
    input_bytes.extend_from_slice(bytes);
    Ok(Selection {
        input_kind: node.kind.clone(),
        input_blob: blob_id.to_owned(),
        input_bytes,
        mappings: Vec::new(),
    })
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

fn to_mapping(mapping: DiscoveryMapping) -> ByteMapping {
    ByteMapping {
        offset: mapping.offset,
        range: mapping.range,
    }
}

pub(super) fn byte_range(bytes: &[u8], range: ByteRange) -> Result<&[u8], Box<dyn Error>> {
    bytes
        .get(range.start..range.end)
        .ok_or_else(|| "selected rule returned an out-of-range byte interval".into())
}
