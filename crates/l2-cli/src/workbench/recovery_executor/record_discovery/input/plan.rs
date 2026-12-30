use super::cap::cap_cohorts;
use super::model::{
    EdgeIndex, FrameDescriptor, Omission, RecordCohortKey, RecordCohortOrigin, RecordDiscoveryPlan,
    RecordFrameInput, ResolvedConversation, ResolvedFrame, invalid_work, operational,
};
use super::validate::{inspect_frame, resolve_conversation, validate_materialization};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage,
    case_input::{
        self, json_usize, map_with_capacity, observe_parent, set_with_capacity, vec_with_exact,
    },
    peer_cohort,
    tcp_ancestry::TcpAncestryError,
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus, Node},
    protocol::RecordSchemaProposalLimits,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[cfg(test)]
pub(in crate::workbench::recovery_executor) fn collect_plan(
    case: &Case,
    limits: RecordSchemaProposalLimits,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    apply_input_limits(collect_input_plan(case)?, limits)
}

pub(in crate::workbench::recovery_executor) fn collect_input_plan(
    case: &Case,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    collect_input_plan_excluding(case, |_| false)
}

pub(in crate::workbench::recovery_executor) fn collect_input_plan_excluding(
    case: &Case,
    is_registered_derived_frame: impl FnMut(u64) -> bool,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    let mut sources = set_with_capacity(
        case.sources().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery source index allocation failed",
    )?;
    sources.extend(case.sources().iter().map(|source| source.id.as_str()));
    let (frames, excluded) = native_frames(case, is_registered_derived_frame)?;
    let filter = (excluded || frames.is_empty()).then_some(frames.as_slice());
    let (edges, edge_scan_work) = index_edges(case, filter)?;
    let graph_work = case_input::add_work(
        graph_scan_work(case)?,
        edge_scan_work,
        "record discovery edge scan work overflowed",
    )?;
    let mut plan = RecordDiscoveryPlan {
        graph_work,
        ..RecordDiscoveryPlan::default()
    };
    let mut receipt_indexes = map_with_capacity::<(u64, usize), u64>(
        frames.len(),
        RecoveryStage::RecordDiscovery,
        "record discovery frame index allocation failed",
    )?;
    let mut duplicate_frames = set_with_capacity(
        frames.len(),
        RecoveryStage::RecordDiscovery,
        "record discovery duplicate index allocation failed",
    )?;
    // Each observation can reference at most one frame digest, one input
    // digest and one materialization receipt
    let mut digest_cache = map_with_capacity::<&str, String>(
        case.blobs().len().min(frames.len().saturating_mul(2)),
        RecoveryStage::RecordDiscovery,
        "record discovery digest cache allocation failed",
    )?;
    let mut receipt_cache = map_with_capacity::<&str, Result<Value, &'static str>>(
        case.blobs().len().min(frames.len()),
        RecoveryStage::RecordDiscovery,
        "record discovery receipt cache allocation failed",
    )?;

    for id in frames {
        let frame = case
            .node(id)
            .ok_or(l2_workbench::recovery::RecoveryError::InvariantFailure)?;
        match collect_frame(
            case,
            frame,
            &sources,
            &edges,
            &mut digest_cache,
            &mut receipt_cache,
        ) {
            Ok(resolved) => {
                let index_key = (resolved.input.receipt_node_id, resolved.input.frame_index);
                if let Some(previous) = receipt_indexes.insert(index_key, frame.id) {
                    duplicate_frames.insert(previous);
                    duplicate_frames.insert(frame.id);
                }
                plan.cohorts
                    .entry(resolved.key)
                    .or_default()
                    .push(resolved.input);
            }
            Err((source_id, reason)) => {
                plan.record_omission(source_id.as_deref(), frame.id, reason)?;
            }
        }
    }

    remove_duplicate_frames(&mut plan, &duplicate_frames)?;
    sort_cohorts(&mut plan);
    Ok(plan)
}

fn native_frames(
    case: &Case,
    mut is_registered_derived_frame: impl FnMut(u64) -> bool,
) -> Result<(Vec<u64>, bool), RecoveryExecutionError> {
    // The derived queue already owns its observations. Register eligible IDs
    // once, in Case order, before sizing indexes for the native pass
    let mut frames = Vec::new();
    let mut excluded = false;
    for frame in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
    {
        if is_registered_derived_frame(frame.id) {
            excluded = true;
        } else {
            frames
                .try_reserve(1)
                .map_err(|error| operational("native record index allocation failed", error))?;
            frames.push(frame.id);
        }
    }
    Ok((frames, excluded))
}

pub(in crate::workbench::recovery_executor) fn apply_input_limits(
    mut plan: RecordDiscoveryPlan,
    limits: RecordSchemaProposalLimits,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    if limits.discovery.max_messages == 0 || limits.discovery.record_limits.max_input_bytes == 0 {
        return Err(RecoveryExecutionError::InvalidPolicy(
            "record discovery message and input limits must be positive".to_owned(),
        ));
    }
    cap_cohorts(&mut plan, limits)?;
    Ok(plan)
}

pub(super) fn index_edges(
    case: &Case,
    frames: Option<&[u64]>,
) -> Result<(EdgeIndex, usize), RecoveryExecutionError> {
    let mut index = EdgeIndex::default();
    let mut scan_work = 0_usize;
    for page in case.edge_pages(0, None) {
        let page = page.map_err(|e| operational("record discovery edge read failed", e))?;
        for edge in page.iter() {
            index
                .tcp_ancestry
                .index_edge_in_case(edge, case)
                .map_err(|error| {
                    operational("record discovery TCP ancestry allocation failed", error)
                })?;
            scan_work = scan_work
                .checked_add(edge.relation.len())
                .and_then(|total| total.checked_add(edge.reason.len()))
                .and_then(|total| total.checked_add(17))
                .ok_or_else(|| invalid_work("record discovery edge scan work overflowed"))?;
            if frames.is_some_and(<[u64]>::is_empty) {
                continue;
            }
            if edge.relation == "materialized"
                && frames.is_none_or(|ids| ids.binary_search(&edge.to).is_ok())
            {
                observe_parent(&mut index.receipt_parents_by_frame, edge).map_err(|error| {
                    operational("record discovery receipt index allocation failed", error)
                })?;
            }
            if edge.relation == "framing_rule_selected_from" {
                observe_parent(&mut index.selection_report_parents_by_receipt, edge).map_err(
                    |error| {
                        operational("record discovery selection index allocation failed", error)
                    },
                )?;
            }
            if edge.relation == "framing_tested_by" && edge.status == EvidenceStatus::Observed {
                let key = (edge.from, edge.to);
                // Hypothesized links do not consume an observed input slot
                if !index.framing_input_link_counts.contains_key(&key) {
                    index
                        .framing_input_link_counts
                        .try_reserve(1)
                        .map_err(|error| {
                            operational(
                                "record discovery input-link index allocation failed",
                                error,
                            )
                        })?;
                }
                let count = index.framing_input_link_counts.entry(key).or_default();
                *count = count
                    .checked_add(1)
                    .ok_or_else(|| invalid_work("record discovery input-link count overflowed"))?;
            }
        }
    }
    Ok((index, scan_work))
}

fn graph_scan_work(case: &Case) -> Result<usize, RecoveryExecutionError> {
    // Keep scan decisions and downstream work receipts independent of storage
    let mut work = case.analysis_blob_bytes();
    for node in case.nodes() {
        let details_bytes = case_input::serialized_json_len(
            &node.details,
            RecoveryStage::RecordDiscovery,
            "record discovery node details could not be counted",
        )?;
        let details_work = details_bytes
            .checked_mul(2)
            .ok_or_else(|| invalid_work("record discovery node details work overflowed"))?;
        let range_work = node
            .ranges
            .len()
            .checked_mul(64)
            .ok_or_else(|| invalid_work("record discovery range work overflowed"))?;
        work = work
            .checked_add(node.kind.len())
            .and_then(|total| total.checked_add(node.blob.as_deref().map_or(0, str::len)))
            .and_then(|total| total.checked_add(details_work))
            .and_then(|total| total.checked_add(range_work))
            .ok_or_else(|| invalid_work("record discovery node scan work overflowed"))?;
        for range in &node.ranges {
            work =
                work.checked_add(range.source.len().checked_mul(2).ok_or_else(|| {
                    invalid_work("record discovery source-range work overflowed")
                })?)
                .ok_or_else(|| {
                    invalid_work("record discovery source-range scan work overflowed")
                })?;
        }
    }
    for blob in case.blobs() {
        work = work
            .checked_add(blob.id.len())
            .ok_or_else(|| invalid_work("record discovery blob index work overflowed"))?;
    }
    for source in case.sources() {
        work = work
            .checked_add(source.id.len())
            .ok_or_else(|| invalid_work("record discovery source index work overflowed"))?;
    }
    Ok(work)
}

fn collect_frame<'a>(
    case: &'a Case,
    frame: &'a Node,
    sources: &HashSet<&'a str>,
    edges: &EdgeIndex,
    digest_cache: &mut HashMap<&'a str, String>,
    receipt_cache: &mut HashMap<&'a str, Result<Value, &'static str>>,
) -> Result<ResolvedFrame, Omission> {
    let descriptor = inspect_frame(case, frame, sources, edges, digest_cache)?;
    let materialization =
        validate_materialization(case, frame, &descriptor, edges, digest_cache, receipt_cache)?;
    let conversation = resolve_frame_conversation(case, &descriptor, edges)?;
    let (scope_json, mut endpoints_json) =
        serialize_conversation_key(&conversation, &descriptor.source_id)?;
    let input_node = case.node(descriptor.input_node_id).ok_or_else(|| {
        (
            Some(descriptor.logical_source_id.clone()),
            "missing_conversation_context",
        )
    })?;
    let relational_hypothesis = relational_hypothesis(input_node, &descriptor.logical_source_id)?;
    let mut direction = conversation.direction;
    if relational_hypothesis.is_some() {
        let invalid_context = || {
            (
                Some(descriptor.logical_source_id.clone()),
                "invalid_conversation_context",
            )
        };
        let episode = case
            .node(conversation.episode_node_id)
            .ok_or_else(invalid_context)?;
        let peer = peer_cohort::for_episode(episode, direction).map_err(|_| invalid_context())?;
        // Derived frames must use the same frozen peer grouping as their transform cohort
        endpoints_json = peer.endpoints_json;
        direction = peer.direction;
    }
    let key = RecordCohortKey {
        source_id: descriptor.logical_source_id,
        scope_json,
        endpoints_json,
        direction,
        origin: match relational_hypothesis {
            Some((report_node, candidate_index)) => RecordCohortOrigin::Relational {
                report_node,
                candidate_index,
            },
            None => RecordCohortOrigin::TcpMaterialized,
        },
        framing_rule_json: descriptor.normalized_rule,
    };
    Ok(ResolvedFrame {
        key,
        input: RecordFrameInput {
            node_id: frame.id,
            blob_id: descriptor.blob_id.to_owned(),
            receipt_node_id: materialization.receipt_node_id,
            session_node_id: conversation.session_node_id,
            direction_node_id: conversation.direction_node_id,
            episode_node_id: conversation.episode_node_id,
            session_id: conversation.session_id,
            frame_index: descriptor.frame_index,
            stream_range: descriptor.stream_range,
            stream_offset: materialization.stream_offset,
            byte_length: descriptor.bytes.len(),
        },
    })
}

fn resolve_frame_conversation(
    case: &Case,
    descriptor: &FrameDescriptor<'_>,
    edges: &EdgeIndex,
) -> Result<ResolvedConversation, Omission> {
    let ancestry = edges
        .tcp_ancestry
        .resolve_run(descriptor.input_node_id)
        .map_err(|error| {
            let reason = match error {
                TcpAncestryError::Missing => "missing_conversation_context",
                TcpAncestryError::Ambiguous => "ambiguous_conversation_context",
                TcpAncestryError::Invalid => "invalid_conversation_context",
            };
            (Some(descriptor.source_id.clone()), reason)
        })?;
    resolve_conversation(case, ancestry).ok_or_else(|| {
        (
            Some(descriptor.source_id.clone()),
            "invalid_conversation_context",
        )
    })
}

fn serialize_conversation_key(
    conversation: &ResolvedConversation,
    source_id: &str,
) -> Result<(String, String), Omission> {
    let invalid_context = || (Some(source_id.to_owned()), "invalid_conversation_context");
    let scope_json = serde_json::to_string(&conversation.scope).map_err(|_| invalid_context())?;
    let endpoints_json =
        serde_json::to_string(&conversation.endpoints).map_err(|_| invalid_context())?;
    Ok((scope_json, endpoints_json))
}

fn relational_hypothesis(
    input_node: &Node,
    source_id: &str,
) -> Result<Option<(u64, usize)>, Omission> {
    if input_node.details.get("relational_decoded_frame") != Some(&Value::Bool(true)) {
        return Ok(None);
    }
    let invalid_context = || (Some(source_id.to_owned()), "invalid_conversation_context");
    let report_node_id = input_node
        .details
        .get("relational_report_node_id")
        .and_then(Value::as_u64)
        .ok_or_else(invalid_context)?;
    let candidate_index = json_usize(&input_node.details, "relational_candidate_index")
        .ok_or_else(invalid_context)?;
    Ok(Some((report_node_id, candidate_index)))
}

fn remove_duplicate_frames(
    plan: &mut RecordDiscoveryPlan,
    duplicate_ids: &HashSet<u64>,
) -> Result<(), RecoveryExecutionError> {
    if duplicate_ids.is_empty() {
        return Ok(());
    }
    let mut omitted = vec_with_exact(
        duplicate_ids.len(),
        RecoveryStage::RecordDiscovery,
        "record discovery duplicate omission allocation failed",
    )?;
    for (key, inputs) in &mut plan.cohorts {
        let mut retained = vec_with_exact(
            inputs.len(),
            RecoveryStage::RecordDiscovery,
            "record discovery retained input allocation failed",
        )?;
        for input in inputs.drain(..) {
            if duplicate_ids.contains(&input.node_id) {
                omitted.push((key.source_id.clone(), input.node_id));
            } else {
                retained.push(input);
            }
        }
        *inputs = retained;
    }
    for (source_id, node_id) in omitted {
        plan.record_omission(Some(&source_id), node_id, "duplicate_receipt_frame_index")?;
    }
    Ok(())
}

fn sort_cohorts(plan: &mut RecordDiscoveryPlan) {
    for (key, inputs) in &mut plan.cohorts {
        RecordFrameInput::sort_cohort(inputs, &key.origin);
    }
    plan.cohorts.retain(|_, inputs| !inputs.is_empty());
}
