use super::model::{
    EdgeIndex, FrameDescriptor, MaterializationEvidence, Omission, ResolvedConversation,
};
use crate::workbench::{
    framing_materialize::{FRAME_SCHEMA_VERSION, FramingSelectionBasis, frame_stream_range},
    recovery_executor::{
        case_input::{self, ParentObservation, SourceError, json_usize},
        tcp_ancestry::TcpAncestry,
    },
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus, Node},
    protocol::FramingKind,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

struct MaterializedInput {
    stream_offset: usize,
}

struct ReceiptSummary {
    status: Value,
    input_length: u64,
    frame_count: usize,
    frame_count_u64: u64,
}

pub(super) fn inspect_frame<'a>(
    case: &'a Case,
    frame: &'a Node,
    sources: &HashSet<&'a str>,
    edges: &EdgeIndex,
    digest_cache: &mut HashMap<&'a str, String>,
) -> Result<FrameDescriptor<'a>, Omission> {
    let source_id = exact_source(frame).map_err(|reason| (None, reason))?;
    let reject = |reason| (Some(source_id.clone()), reason);
    if !sources.contains(source_id.as_str()) {
        return Err(reject("missing_source"));
    }
    let logical_source_id = frame
        .details
        .get("logical_source_id")
        .and_then(Value::as_str)
        .unwrap_or(&source_id)
        .to_owned();
    if !sources.contains(logical_source_id.as_str()) {
        return Err(reject("missing_source"));
    }
    let frame_blob_id = frame
        .blob
        .as_deref()
        .ok_or_else(|| reject("missing_blob"))?;
    let frame_blob = case
        .blob(frame_blob_id)
        .ok_or_else(|| reject("missing_blob"))?;
    let frame_digest = digest_cache
        .entry(frame_blob_id)
        .or_insert_with(|| l2_workbench::sha256(&frame_blob.bytes));
    if frame_blob.bytes.is_empty()
        || frame.details.get("sha256").and_then(Value::as_str) != Some(frame_digest.as_str())
    {
        return Err(reject("invalid_frame"));
    }
    let input_node_id = frame
        .details
        .get("input_node")
        .and_then(Value::as_u64)
        .ok_or_else(|| reject("invalid_frame"))?;
    let frame_index =
        json_usize(&frame.details, "frame_index").ok_or_else(|| reject("invalid_frame"))?;
    let stream_range = frame_stream_range(&frame.details).ok_or_else(|| reject("invalid_frame"))?;
    let (schema_version, framing_rule, normalized_rule, selection_basis) =
        framing_identity(case, frame, &source_id, edges)?;

    Ok(FrameDescriptor {
        source_id,
        logical_source_id,
        blob_id: frame_blob_id,
        bytes: &frame_blob.bytes,
        input_node_id,
        frame_index,
        stream_range,
        schema_version,
        framing_rule,
        normalized_rule,
        selection_basis,
    })
}

fn framing_identity(
    case: &Case,
    frame: &Node,
    source_id: &str,
    edges: &EdgeIndex,
) -> Result<(u32, FramingKind, String, FramingSelectionBasis), Omission> {
    let reject = |reason| (Some(source_id.to_owned()), reason);
    let schema_version = match frame.details.get("framing_schema_version") {
        None => 1,
        Some(value) if value.as_u64() == Some(u64::from(FRAME_SCHEMA_VERSION)) => {
            FRAME_SCHEMA_VERSION
        }
        Some(_) => return Err(reject("invalid_frame")),
    };
    let framing_details = if schema_version == FRAME_SCHEMA_VERSION {
        if frame.details.get("framing_rule").is_some()
            || frame.details.get("selection_basis").is_some()
        {
            return Err(reject("invalid_frame"));
        }
        // The single observed materialization edge is the compact receipt reference
        let (_, receipt) = materialization_receipt_node(case, frame.id, source_id, edges)?;
        &receipt.details
    } else {
        &frame.details
    };
    let framing_rule: FramingKind = serde_json::from_value(
        framing_details
            .get("framing_rule")
            .cloned()
            .ok_or_else(|| reject("invalid_frame"))?,
    )
    .map_err(|_| reject("invalid_frame"))?;
    if framing_details.get("framing_rule") != Some(&json!(framing_rule)) {
        return Err(reject("invalid_frame"));
    }
    let normalized_rule =
        serde_json::to_string(&framing_rule).map_err(|_| reject("invalid_frame"))?;
    let selection_basis =
        parse_selection_basis(framing_details.get("selection_basis")).map_err(reject)?;
    Ok((
        schema_version,
        framing_rule,
        normalized_rule,
        selection_basis,
    ))
}

pub(super) fn validate_materialization<'a>(
    case: &'a Case,
    frame: &Node,
    descriptor: &FrameDescriptor<'_>,
    edges: &EdgeIndex,
    digest_cache: &mut HashMap<&'a str, String>,
    receipt_cache: &mut HashMap<&'a str, Result<Value, &'static str>>,
) -> Result<MaterializationEvidence, Omission> {
    let (receipt_node_id, receipt_node, receipt) =
        materialization_receipt(case, frame.id, descriptor, edges, receipt_cache)?;
    let input = validate_materialized_input(case, descriptor, receipt_node, receipt, digest_cache)?;
    let matching_input_edges = edges
        .framing_input_link_counts
        .get(&(descriptor.input_node_id, receipt_node_id))
        .copied()
        .unwrap_or_default();
    if matching_input_edges != 1 {
        return Err((
            Some(descriptor.source_id.clone()),
            if matching_input_edges == 0 {
                "missing_framing_input_link"
            } else {
                "ambiguous_framing_input_link"
            },
        ));
    }
    Ok(MaterializationEvidence {
        receipt_node_id,
        stream_offset: input.stream_offset,
    })
}

fn materialization_receipt<'case, 'cache>(
    case: &'case Case,
    frame_id: u64,
    descriptor: &FrameDescriptor<'_>,
    edges: &EdgeIndex,
    receipt_cache: &'cache mut HashMap<&'case str, Result<Value, &'static str>>,
) -> Result<(u64, &'case Node, &'cache Value), Omission> {
    let reject = |reason| (Some(descriptor.source_id.clone()), reason);
    let (receipt_node_id, receipt_node) =
        materialization_receipt_node(case, frame_id, &descriptor.source_id, edges)?;
    let receipt_blob_id = receipt_node
        .blob
        .as_deref()
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let receipt_blob = case
        .blob(receipt_blob_id)
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    if !receipt_cache.contains_key(receipt_blob_id) {
        let value = serde_json::from_slice(&receipt_blob.bytes)
            .map_err(|_| "invalid_materialization_receipt");
        receipt_cache.insert(receipt_blob_id, value);
    }
    let receipt = receipt_cache
        .get(receipt_blob_id)
        .ok_or_else(|| reject("invalid_materialization_receipt"))?
        .as_ref()
        .map_err(|reason| reject(*reason))?;
    let receipt_basis = parse_selection_basis(receipt.get("selection_basis")).map_err(reject)?;
    let receipt_details_basis =
        parse_selection_basis(receipt_node.details.get("selection_basis")).map_err(reject)?;
    if receipt_basis != descriptor.selection_basis
        || receipt_details_basis != descriptor.selection_basis
    {
        return Err(reject("invalid_framing_selection_evidence"));
    }
    validate_selection_provenance(case, descriptor.selection_basis, receipt_node_id, edges)
        .map_err(reject)?;
    Ok((receipt_node_id, receipt_node, receipt))
}

fn materialization_receipt_node<'case>(
    case: &'case Case,
    frame_id: u64,
    source_id: &str,
    edges: &EdgeIndex,
) -> Result<(u64, &'case Node), Omission> {
    let reject = |reason| (Some(source_id.to_owned()), reason);
    let receipt_node_id = match edges.receipt_parents_by_frame.get(&frame_id).copied() {
        None => return Err(reject("missing_materialization_receipt")),
        Some(ParentObservation::Ambiguous) => {
            return Err(reject("ambiguous_materialization_receipt"));
        }
        Some(ParentObservation::Unique(id, EvidenceStatus::Observed)) => id,
        Some(ParentObservation::Unique(..)) => {
            return Err(reject("invalid_materialization_receipt"));
        }
    };
    let receipt_node = case
        .node(receipt_node_id)
        .filter(|node| node.kind == "custom_protocol_framing_receipt")
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    Ok((receipt_node_id, receipt_node))
}

fn validate_selection_provenance(
    case: &Case,
    basis: FramingSelectionBasis,
    receipt_node_id: u64,
    edges: &EdgeIndex,
) -> Result<(), &'static str> {
    let parents = edges
        .selection_report_parents_by_receipt
        .get(&receipt_node_id)
        .copied();
    match basis {
        FramingSelectionBasis::CallerSupplied {} if parents.is_none() => Ok(()),
        FramingSelectionBasis::CallerSupplied {} => Err("invalid_framing_selection_evidence"),
        FramingSelectionBasis::Discovered { report_node }
        | FramingSelectionBasis::CallerAndDiscovered { report_node } => match parents {
            None => Err("missing_framing_selection_evidence"),
            Some(ParentObservation::Unique(parent_node, EvidenceStatus::Observed))
                if parent_node == report_node =>
            {
                case.node(report_node)
                    .is_some_and(|node| node.kind == "recovery_framing_discovery_report")
                    .then_some(())
                    .ok_or("invalid_framing_selection_evidence")
            }
            Some(ParentObservation::Unique(..)) => Err("invalid_framing_selection_evidence"),
            Some(ParentObservation::Ambiguous) => Err("ambiguous_framing_selection_evidence"),
        },
    }
}

fn validate_materialized_input<'a>(
    case: &'a Case,
    descriptor: &FrameDescriptor<'_>,
    receipt_node: &Node,
    receipt: &Value,
    digest_cache: &mut HashMap<&'a str, String>,
) -> Result<MaterializedInput, Omission> {
    let reject = |reason| (Some(descriptor.source_id.clone()), reason);
    let input = case
        .node(descriptor.input_node_id)
        .filter(|node| node.kind == "tcp_byte_run")
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let input_blob_id = input
        .blob
        .as_deref()
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let input_blob = case
        .blob(input_blob_id)
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let input_digest = digest_cache
        .entry(input_blob_id)
        .or_insert_with(|| l2_workbench::sha256(&input_blob.bytes));
    let input_length = input_blob.bytes.len();
    let stream_offset = json_usize(&input.details, "offset")
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let receipt_summary = receipt_summary(descriptor, receipt, input_length)?;
    let schema_version = json!(descriptor.schema_version);
    let framing_rule = json!(descriptor.framing_rule);
    if input.details.get("length").and_then(Value::as_u64) != Some(receipt_summary.input_length)
        || input.details.get("generation_ambiguous") != Some(&Value::Bool(false))
        || descriptor.stream_range.start >= descriptor.stream_range.end
        || descriptor
            .stream_range
            .end
            .checked_sub(descriptor.stream_range.start)
            != Some(descriptor.bytes.len())
        || input_blob
            .bytes
            .get(descriptor.stream_range.start..descriptor.stream_range.end)
            != Some(descriptor.bytes)
        || receipt_node.details.get("receipt_schema_version") != Some(&schema_version)
        || receipt_node.details.get("representation") != Some(&json!("json_blob"))
        || receipt.get("schema_version") != Some(&schema_version)
        || receipt.get("input_node").and_then(Value::as_u64) != Some(descriptor.input_node_id)
        || receipt.get("input_kind") != Some(&json!("tcp_byte_run"))
        || receipt.get("input_blob") != Some(&json!(input_blob_id))
        || receipt.get("input_length").and_then(Value::as_u64) != Some(receipt_summary.input_length)
        || receipt.get("input_sha256").and_then(Value::as_str) != Some(input_digest.as_str())
        || receipt.get("framing_rule") != Some(&framing_rule)
        || receipt_node.details.get("input_node") != Some(&json!(descriptor.input_node_id))
        || receipt_node.details.get("input_length") != Some(&json!(input_length))
        || receipt_node
            .details
            .get("input_sha256")
            .and_then(Value::as_str)
            != Some(input_digest.as_str())
        || receipt_node.details.get("framing_rule") != Some(&framing_rule)
        || receipt_node.details.get("status") != Some(&receipt_summary.status)
        || receipt.get("frame_count").and_then(Value::as_u64)
            != Some(receipt_summary.frame_count_u64)
        || receipt_node
            .details
            .get("frame_count")
            .and_then(Value::as_u64)
            != Some(receipt_summary.frame_count_u64)
        || descriptor.frame_index >= receipt_summary.frame_count
    {
        return Err(reject("invalid_materialization_receipt"));
    }
    if !source_matches(input, &descriptor.source_id) {
        return Err(reject("invalid_materialization_receipt"));
    }
    // A short tail is separate evidence. Only an indexed, authenticated
    // stride authorizes record discovery on the complete prefix
    let indexed_prefix = receipt_node
        .details
        .get("individually_materialized")
        .is_some()
        && receipt.get("trailing") == receipt_node.details.get("trailing")
        && indexed_prefix_matches(
            descriptor,
            receipt_node,
            receipt_summary.frame_count,
            input_length,
        );
    if receipt_summary.status != json!("complete") && !indexed_prefix {
        return Err(reject("incomplete_framing"));
    }
    Ok(MaterializedInput { stream_offset })
}

fn indexed_prefix_matches(
    descriptor: &FrameDescriptor<'_>,
    receipt: &Node,
    count: usize,
    length: usize,
) -> bool {
    let Some(width) = json_usize(&receipt.details, "frame_width") else {
        return false;
    };
    let matches = descriptor.bytes.len() == width
        && crate::workbench::framing_materialize::indexed_width(
            descriptor.bytes,
            &descriptor.framing_rule,
        ) == Some(width);
    matches
        && crate::workbench::records::service::RecordRun::matches_layout(
            &receipt.details,
            width,
            count,
            length,
        )
}

fn receipt_summary(
    descriptor: &FrameDescriptor<'_>,
    receipt: &Value,
    input_length: usize,
) -> Result<ReceiptSummary, Omission> {
    let reject = |reason| (Some(descriptor.source_id.clone()), reason);
    let status = match receipt.get("status").and_then(Value::as_str) {
        Some(status @ ("complete" | "incomplete_tail" | "invalid_candidate")) => {
            Value::String(status.to_owned())
        }
        _ => return Err(reject("invalid_materialization_receipt")),
    };
    let input_length =
        u64::try_from(input_length).map_err(|_| reject("invalid_materialization_receipt"))?;
    let frame_count_u64 = receipt
        .get("frame_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| reject("invalid_materialization_receipt"))?;
    let frame_count =
        usize::try_from(frame_count_u64).map_err(|_| reject("invalid_materialization_receipt"))?;
    Ok(ReceiptSummary {
        status,
        input_length,
        frame_count,
        frame_count_u64,
    })
}

fn source_matches(node: &Node, expected: &str) -> bool {
    case_input::exact_source(node) == Ok(expected)
}

pub(super) fn resolve_conversation(
    case: &Case,
    ancestry: TcpAncestry,
) -> Option<ResolvedConversation> {
    let direction = case.node(ancestry.direction_node_id)?;
    let episode = case.node(ancestry.episode_node_id)?;
    let resolved = case_input::resolve_tcp_episode(episode, direction)?;
    let [first, second] = resolved.endpoints else {
        return None;
    };
    if !valid_endpoint(first)
        || !valid_endpoint(second)
        || first == second
        || resolved.scope.is_null()
    {
        return None;
    }
    // Episode node identity keeps repeated first-packet labels in separate conversations
    Some(ResolvedConversation {
        session_node_id: ancestry.episode_node_id,
        direction_node_id: ancestry.direction_node_id,
        episode_node_id: ancestry.episode_node_id,
        session_id: resolved.first_packet,
        scope: resolved.scope.clone(),
        endpoints: Value::Array(resolved.endpoints.to_vec()),
        direction: resolved.direction,
    })
}

pub(super) fn valid_endpoint(value: &Value) -> bool {
    let Some(address) = value.get("address") else {
        return false;
    };
    let valid_address = address.as_str().map_or_else(
        || serde_json::from_value::<l2_discovery::NetworkAddress>(address.clone()).is_ok(),
        |address| !address.is_empty(),
    );
    let Some(port) = value.get("port").and_then(Value::as_u64) else {
        return false;
    };
    valid_address && u16::try_from(port).is_ok()
}

fn exact_source(node: &Node) -> Result<String, &'static str> {
    case_input::exact_source(node)
        .map(str::to_owned)
        .map_err(|error| match error {
            SourceError::Missing => "missing_source",
            SourceError::Mixed => "mixed_source",
        })
}

fn parse_selection_basis(value: Option<&Value>) -> Result<FramingSelectionBasis, &'static str> {
    let value = value.ok_or("missing_framing_selection_evidence")?;
    let basis: FramingSelectionBasis =
        serde_json::from_value(value.clone()).map_err(|_| "invalid_framing_selection_evidence")?;
    let canonical =
        serde_json::to_value(basis).map_err(|_| "invalid_framing_selection_evidence")?;
    if canonical != *value || basis.report_node() == Some(0) {
        return Err("invalid_framing_selection_evidence");
    }
    Ok(basis)
}
