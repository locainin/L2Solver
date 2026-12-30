use super::http::{NativeHttpEvidenceIndex, index_native_http_message_ranges};
use super::plan::{FramingCohortKey, FramingDiscoveryPlan, FramingInput};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage,
    case_input::{self, SourceError, json_usize},
    tcp_ancestry::{TcpAncestry, TcpAncestryError, TcpAncestryIndex},
};
use l2_workbench::{
    evidence::{Blob, Case, EvidenceStatus, Node},
    protocol::{MessageContext, ProtocolLimits},
};
use serde_json::Value;
use std::collections::HashMap;

pub(in crate::workbench::recovery_executor) fn collect_plan(
    case: &Case,
    limits: ProtocolLimits,
) -> Result<FramingDiscoveryPlan, RecoveryExecutionError> {
    let node_by_id = case
        .nodes()
        .iter()
        .map(|node| (node.id, node))
        .collect::<HashMap<_, _>>();
    let blobs = case
        .blobs()
        .iter()
        .map(|blob| (blob.id.as_str(), blob))
        .collect::<HashMap<_, _>>();
    let mut ancestry = TcpAncestryIndex::default();
    let (graph_work, native_http_evidence) = case_graph_work(case, &node_by_id, &mut ancestry)?;
    let mut plan = FramingDiscoveryPlan {
        graph_work,
        case_identity: Some(case.identity()),
        node_high_water_mark: case.nodes().len(),
        edge_high_water_mark: case.edge_count(),
        blob_high_water_mark: case.blobs().len(),
        ..FramingDiscoveryPlan::default()
    };
    for node in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "tcp_byte_run")
    {
        match collect_tcp_run(node, &node_by_id, &blobs, &ancestry, limits) {
            Ok((key, input)) => plan.cohorts.entry(key).or_default().push(input),
            Err((source_id, reason)) => {
                plan.record_omission(source_id.as_deref(), reason, node.id)?;
            }
        }
    }
    sort_and_cap_cohorts(&mut plan, limits)?;
    index_native_http_message_ranges(&blobs, &native_http_evidence, &node_by_id, &mut plan)?;
    Ok(plan)
}

type RunMetadataError = (Option<String>, &'static str);

fn run_metadata(
    node: &Node,
    blobs: &HashMap<&str, &Blob>,
    limits: ProtocolLimits,
) -> Result<(String, String, usize, usize), RunMetadataError> {
    let source_id = exact_source(node).map_err(|reason| (None, reason))?;
    let reject = |reason| (Some(source_id.clone()), reason);
    let blob_id = node.blob.as_deref().ok_or_else(|| reject("missing_blob"))?;
    let blob = blobs.get(blob_id).ok_or_else(|| reject("missing_blob"))?;
    let stream_offset = json_usize(&node.details, "offset").ok_or_else(|| reject("invalid_run"))?;
    let byte_length = json_usize(&node.details, "length").ok_or_else(|| reject("invalid_run"))?;
    if byte_length != blob.bytes.len() {
        return Err(reject("invalid_run"));
    }
    if blob.bytes.is_empty() {
        return Err(reject("empty_run"));
    }
    if blob.bytes.len() > limits.max_run_bytes {
        return Err(reject("run_too_large"));
    }
    if node.details.get("generation_ambiguous") != Some(&Value::Bool(false)) {
        return Err(reject("generation_ambiguous"));
    }
    Ok((source_id, blob_id.to_owned(), stream_offset, byte_length))
}

fn collect_tcp_run(
    node: &Node,
    nodes: &HashMap<u64, &Node>,
    blobs: &HashMap<&str, &Blob>,
    ancestry: &TcpAncestryIndex,
    limits: ProtocolLimits,
) -> Result<(FramingCohortKey, FramingInput), RunMetadataError> {
    let (source_id, blob_id, stream_offset, byte_length) = run_metadata(node, blobs, limits)?;
    let resolved = resolve_context(node, nodes, ancestry, &source_id)
        .map_err(|reason| (Some(source_id.clone()), reason))?;
    let key = FramingCohortKey {
        source_id: source_id.clone(),
        scope: resolved.message.scope.clone(),
        endpoint_pair: resolved.endpoint_pair,
        direction: resolved.message.direction,
    };
    let input = FramingInput {
        node_id: node.id,
        blob_id,
        source_id,
        context: resolved.message,
        direction_node_id: resolved.ancestry.direction_node_id,
        direction_contains_status: resolved.ancestry.direction_contains_status,
        episode_node_id: resolved.ancestry.episode_node_id,
        episode_contains_status: resolved.ancestry.episode_contains_status,
        session_order: resolved.first_packet,
        stream_offset,
        byte_length,
        start_known: node.details.get("start_known") == Some(&Value::Bool(true)),
        end_observed: node.details.get("end_observed") == Some(&Value::Bool(true)),
    };
    Ok((key, input))
}

fn sort_and_cap_cohorts(
    plan: &mut FramingDiscoveryPlan,
    limits: ProtocolLimits,
) -> Result<(), RecoveryExecutionError> {
    let mut capped_omissions = Vec::new();
    for inputs in plan.cohorts.values_mut() {
        inputs.sort_by(|left, right| {
            left.context
                .scope
                .cmp(&right.context.scope)
                .then_with(|| left.session_order.cmp(&right.session_order))
                .then_with(|| left.context.session.cmp(&right.context.session))
                .then_with(|| left.context.direction.cmp(&right.context.direction))
                .then_with(|| left.stream_offset.cmp(&right.stream_offset))
                .then_with(|| left.node_id.cmp(&right.node_id))
        });
        let mut retained = 0_usize;
        let mut total_bytes = 0_usize;
        let mut kept = Vec::new();
        kept.try_reserve_exact(inputs.len()).map_err(framing_op)?;
        for input in inputs.drain(..) {
            let next_count = retained.checked_add(1);
            let next_total = total_bytes.checked_add(input.byte_length);
            let reason = if retained >= limits.max_samples || next_count.is_none() {
                Some("too_many_samples")
            } else if next_total.is_none_or(|total| total > limits.max_total_bytes) {
                Some("total_bytes")
            } else {
                None
            };
            if let Some(reason) = reason {
                capped_omissions.push((reason, input.source_id, input.node_id));
                continue;
            }
            retained = next_count.ok_or_else(graph_work_overflow)?;
            total_bytes = next_total.ok_or_else(graph_work_overflow)?;
            kept.push(input);
        }
        *inputs = kept;
    }
    for (reason, source_id, node_id) in capped_omissions {
        plan.record_omission(Some(&source_id), reason, node_id)?;
    }
    Ok(())
}

fn exact_source(node: &Node) -> Result<String, &'static str> {
    case_input::exact_source(node)
        .map(str::to_owned)
        .map_err(|error| match error {
            SourceError::Missing => "missing_source",
            SourceError::Mixed => "mixed_source",
        })
}

pub(super) fn framing_op(source: impl std::error::Error + 'static) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::FramingDiscovery,
        source: Box::new(source),
    }
}

fn case_graph_work(
    case: &Case,
    nodes: &HashMap<u64, &Node>,
    ancestry: &mut TcpAncestryIndex,
) -> Result<(usize, NativeHttpEvidenceIndex), RecoveryExecutionError> {
    let node_work = case.nodes().iter().try_fold(0_usize, |total, node| {
        let details_len = case_input::serialized_json_len(
            &node.details,
            RecoveryStage::FramingDiscovery,
            "framing discovery node details could not be counted",
        )?;
        let range_work = node.ranges.iter().try_fold(0_usize, |subtotal, range| {
            subtotal
                .checked_add(range.source.len())
                .and_then(|value| value.checked_add(4 * std::mem::size_of::<u64>()))
                .ok_or_else(graph_work_overflow)
        })?;
        // Details are serialized once for accounting and selected sub-values are serialized
        // again while resolving a TCP conversation
        details_len
            .checked_mul(2)
            .and_then(|details_work| total.checked_add(details_work))
            .and_then(|value| value.checked_add(node.kind.len()))
            .and_then(|value| value.checked_add(range_work))
            .and_then(|value| value.checked_add(std::mem::size_of::<u64>()))
            .ok_or_else(graph_work_overflow)
    })?;
    let mut native_http_evidence = NativeHttpEvidenceIndex::default();
    let mut edge_work = 0_usize;
    // Share the ordered pass between TCP ancestry, HTTP candidates and work accounting
    for page in case.edge_pages(0, None) {
        for edge in page.map_err(framing_op)?.iter() {
            ancestry
                .index_edge_in_case(edge, case)
                .map_err(framing_op)?;
            edge_work = edge_work
                .checked_add(edge.relation.len())
                .and_then(|value| value.checked_add(edge.reason.len()))
                .and_then(|value| value.checked_add(3 * std::mem::size_of::<u64>()))
                .ok_or_else(graph_work_overflow)?;
            let Some((target_kind, target)) = (match (edge.relation.as_str(), edge.status) {
                ("tested_by", EvidenceStatus::Observed) => Some((
                    "application_checks",
                    &mut native_http_evidence.application_checks_by_run,
                )),
                ("parsed_as", EvidenceStatus::Hypothesis) => Some((
                    "http_message_candidate",
                    &mut native_http_evidence.message_candidates_by_run,
                )),
                _ => None,
            }) else {
                continue;
            };
            if nodes
                .get(&edge.from)
                .is_none_or(|parent| parent.kind != "tcp_byte_run")
                || nodes
                    .get(&edge.to)
                    .is_none_or(|child| child.kind != target_kind)
            {
                continue;
            }
            let targets = target.entry(edge.from).or_default();
            targets.try_reserve(1).map_err(framing_op)?;
            targets.push(edge.to);
        }
    }
    let blob_work = case.blobs().iter().try_fold(0_usize, |total, blob| {
        total
            .checked_add(blob.id.len())
            .and_then(|value| value.checked_add(std::mem::size_of::<usize>()))
            .ok_or_else(graph_work_overflow)
    })?;
    let work = node_work
        .checked_add(edge_work)
        .and_then(|value| value.checked_add(blob_work))
        .ok_or_else(graph_work_overflow)?;
    Ok((work, native_http_evidence))
}

pub(super) fn graph_work_overflow() -> RecoveryExecutionError {
    case_input::invalid_policy(
        "framing discovery Case graph work exceeds this platform's address space",
    )
}

struct ResolvedFramingContext {
    message: MessageContext,
    endpoint_pair: String,
    first_packet: u64,
    ancestry: TcpAncestry,
}

fn resolve_context(
    run: &Node,
    nodes: &HashMap<u64, &Node>,
    ancestry_index: &TcpAncestryIndex,
    source_id: &str,
) -> Result<ResolvedFramingContext, &'static str> {
    let ancestry = ancestry_index
        .resolve_run(run.id)
        .map_err(|error| match error {
            TcpAncestryError::Missing => "missing_context",
            TcpAncestryError::Ambiguous => "ambiguous_context",
            TcpAncestryError::Invalid => "invalid_context",
        })?;
    let direction = nodes
        .get(&ancestry.direction_node_id)
        .ok_or("invalid_context")?;
    let episode = nodes
        .get(&ancestry.episode_node_id)
        .ok_or("invalid_context")?;
    // TCP byte runs each contain one observed, contiguous span
    // Gaps elsewhere in the direction do not invalidate that input
    let resolved = case_input::resolve_tcp_episode(episode, direction).ok_or("invalid_context")?;
    if resolved.first_packet == 0 {
        return Err("invalid_context");
    }
    let scope = serde_json::to_string(resolved.scope).map_err(|_| "invalid_context")?;
    let endpoint_pair = serde_json::to_string(resolved.endpoints).map_err(|_| "invalid_context")?;
    if scope == "null" || scope.is_empty() || endpoint_pair == "null" {
        return Err("invalid_context");
    }
    Ok(ResolvedFramingContext {
        message: MessageContext {
            source: source_id.to_owned(),
            scope,
            // Node identity separates distinct episodes that reuse a packet label
            session: ancestry.episode_node_id,
            direction: resolved.direction,
        },
        endpoint_pair,
        first_packet: resolved.first_packet,
        ancestry,
    })
}
