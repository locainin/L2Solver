use super::super::case_input::{
    self, SourceError, json_usize, map_with_capacity, push_map_vec, set_with_capacity,
    vec_with_exact,
};
use super::super::tcp_ancestry::{TcpAncestry, TcpAncestryError, TcpAncestryIndex};
use super::super::{RecoveryExecutionError, RecoveryStage};
use crate::workbench::framing_materialize::{
    FRAME_SCHEMA_VERSION, FramingSelectionBasis, frame_stream_range,
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus, Node},
    protocol::{ByteRange, Direction, FramingKind, RecordSchemaProposalLimits},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/record_discovery/input.rs"]
mod allocation_tests;

mod cap;
use cap::cap_cohorts;
pub(super) use cap::learning_sample;

const MAX_OMISSION_EXAMPLES: usize = 32;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct RecordDiscoveryInputOmissions {
    pub(super) total: usize,
    pub(super) reason_counts: BTreeMap<std::borrow::Cow<'static, str>, usize>,
    pub(super) examples: Vec<Value>,
}

impl RecordDiscoveryInputOmissions {
    pub(super) fn eligibility_only(&self) -> Self {
        self.select(false)
    }

    pub(super) fn learning_only(&self) -> Self {
        self.select(true)
    }

    fn select(&self, learning: bool) -> Self {
        // Sampling does not change whether a frame has valid source evidence
        let reason_counts = self
            .reason_counts
            .iter()
            .filter(|(reason, _)| is_learning_omission(reason) == learning)
            .map(|(reason, count)| (reason.clone(), *count))
            .collect::<BTreeMap<_, _>>();
        let total = reason_counts.values().sum();
        let examples = self
            .examples
            .iter()
            .filter(|example| {
                example
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|reason| is_learning_omission(reason) == learning)
            })
            .cloned()
            .collect();
        Self {
            total,
            reason_counts,
            examples,
        }
    }

    fn record(
        &mut self,
        node_id: u64,
        reason: &'static str,
        source_id: Option<&str>,
    ) -> Result<(), RecoveryExecutionError> {
        self.record_many(reason, 1, source_id, &[node_id])
    }

    fn record_many(
        &mut self,
        reason: &'static str,
        count: usize,
        source_id: Option<&str>,
        example_node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.total = self
            .total
            .checked_add(count)
            .ok_or_else(|| invalid_work("record discovery omission count overflowed"))?;
        let reason_count = self.reason_counts.entry(reason.into()).or_default();
        *reason_count = reason_count
            .checked_add(count)
            .ok_or_else(|| invalid_work("record discovery omission reason count overflowed"))?;
        let remaining = MAX_OMISSION_EXAMPLES.saturating_sub(self.examples.len());
        let examples_to_add = example_node_ids.len().min(remaining);
        self.examples
            .try_reserve(examples_to_add)
            .map_err(|error| operational("record discovery omission allocation failed", error))?;
        for node_id in example_node_ids.iter().take(examples_to_add) {
            self.examples.push(json!({
                "frame_node_id": node_id,
                "reason": reason,
                "source_id": source_id,
            }));
        }
        Ok(())
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordFrameInput {
    pub(in crate::workbench::recovery_executor) node_id: u64,
    pub(in crate::workbench::recovery_executor) blob_id: String,
    pub(in crate::workbench::recovery_executor) receipt_node_id: u64,
    pub(in crate::workbench::recovery_executor) session_node_id: u64,
    pub(in crate::workbench::recovery_executor) direction_node_id: u64,
    pub(in crate::workbench::recovery_executor) episode_node_id: u64,
    pub(in crate::workbench::recovery_executor) session_id: u64,
    pub(in crate::workbench::recovery_executor) frame_index: usize,
    pub(in crate::workbench::recovery_executor) stream_range: ByteRange,
    pub(in crate::workbench::recovery_executor) stream_offset: usize,
    pub(in crate::workbench::recovery_executor) byte_length: usize,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) enum RecordCohortOrigin {
    TcpMaterialized,
    Relational {
        report_node: u64,
        candidate_index: usize,
    },
    Transformed {
        ancestry_id: String,
    },
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordCohortKey {
    pub(in crate::workbench::recovery_executor) source_id: String,
    pub(in crate::workbench::recovery_executor) scope_json: String,
    pub(in crate::workbench::recovery_executor) endpoints_json: String,
    pub(in crate::workbench::recovery_executor) direction: Direction,
    pub(in crate::workbench::recovery_executor) origin: RecordCohortOrigin,
    pub(in crate::workbench::recovery_executor) framing_rule_json: String,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordDiscoveryPlan {
    /// Full validated frame cohorts used to apply learned schemas after bounded learning
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) application_cohorts: BTreeMap<RecordCohortKey, Vec<RecordFrameInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) cohorts: BTreeMap<RecordCohortKey, Vec<RecordFrameInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) cohort_omitted_frames: BTreeMap<RecordCohortKey, usize>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) omissions: BTreeMap<Option<String>, RecordDiscoveryInputOmissions>,
    pub(super) graph_work: usize,
}

#[cfg(test)]
pub(in crate::workbench::recovery_executor) fn collect_plan(
    case: &Case,
    limits: RecordSchemaProposalLimits,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    apply_input_limits(collect_input_plan(case)?, limits)
}

fn is_learning_omission(reason: &str) -> bool {
    matches!(
        reason,
        "learning_prefix_message_count_limit"
            | "learning_prefix_aggregate_byte_limit"
            | "learning_prefix_message_and_byte_limits"
    )
}

type Omission = (Option<String>, &'static str);

struct ResolvedFrame {
    key: RecordCohortKey,
    input: RecordFrameInput,
}

struct FrameDescriptor<'a> {
    source_id: String,
    logical_source_id: String,
    blob_id: &'a str,
    bytes: &'a [u8],
    input_node_id: u64,
    frame_index: usize,
    stream_range: ByteRange,
    schema_version: u32,
    framing_rule: FramingKind,
    normalized_rule: String,
    selection_basis: FramingSelectionBasis,
}

struct MaterializationEvidence {
    receipt_node_id: u64,
    stream_offset: usize,
}

struct ResolvedConversation {
    session_node_id: u64,
    direction_node_id: u64,
    episode_node_id: u64,
    session_id: u64,
    scope: Value,
    endpoints: Value,
    direction: Direction,
}

#[derive(Default)]
struct EdgeIndex {
    tcp_ancestry: TcpAncestryIndex,
    receipt_parents_by_frame: HashMap<u64, Vec<(u64, EvidenceStatus)>>,
    selection_report_parents_by_receipt: HashMap<u64, Vec<(u64, EvidenceStatus)>>,
    framing_input_link_counts: HashMap<(u64, u64), usize>,
}

pub(in crate::workbench::recovery_executor) fn collect_input_plan(
    case: &Case,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    collect_input_plan_excluding(case, |_| false)
}

pub(in crate::workbench::recovery_executor) fn collect_input_plan_excluding(
    case: &Case,
    mut is_registered_derived_frame: impl FnMut(u64) -> bool,
) -> Result<RecordDiscoveryPlan, RecoveryExecutionError> {
    let mut sources = set_with_capacity(
        case.sources().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery source index allocation failed",
    )?;
    sources.extend(case.sources().iter().map(|source| source.id.as_str()));
    let (edges, edge_scan_work) = index_edges(case)?;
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
        case.nodes().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery frame index allocation failed",
    )?;
    let mut duplicate_frames = set_with_capacity(
        case.nodes().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery duplicate index allocation failed",
    )?;
    let mut digest_cache = map_with_capacity::<&str, String>(
        case.blobs().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery digest cache allocation failed",
    )?;
    let mut receipt_cache = map_with_capacity::<&str, Result<Value, &'static str>>(
        case.blobs().len(),
        RecoveryStage::RecordDiscovery,
        "record discovery receipt cache allocation failed",
    )?;

    for frame in case.nodes().iter().filter(|node| {
        node.kind == "custom_protocol_frame" && !is_registered_derived_frame(node.id)
    }) {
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

impl RecordDiscoveryPlan {
    fn record_omission(
        &mut self,
        source_id: Option<&str>,
        node_id: u64,
        reason: &'static str,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .entry(source_id.map(str::to_owned))
            .or_default()
            .record(node_id, reason, source_id)
    }

    fn record_omissions(
        &mut self,
        source_id: &str,
        reason: &'static str,
        count: usize,
        example_node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .entry(Some(source_id.to_owned()))
            .or_default()
            .record_many(reason, count, Some(source_id), example_node_ids)
    }
}

fn index_edges(case: &Case) -> Result<(EdgeIndex, usize), RecoveryExecutionError> {
    let mut index = EdgeIndex::default();
    let mut scan_work = 0_usize;
    for edge in case.edges() {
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
        if edge.relation == "materialized" {
            push_map_vec(
                &mut index.receipt_parents_by_frame,
                edge.to,
                (edge.from, edge.status),
                RecoveryStage::RecordDiscovery,
                "record discovery receipt index allocation failed",
                "record discovery receipt edge allocation failed",
            )?;
        }
        if edge.relation == "framing_rule_selected_from" {
            push_map_vec(
                &mut index.selection_report_parents_by_receipt,
                edge.to,
                (edge.from, edge.status),
                RecoveryStage::RecordDiscovery,
                "record discovery selection index allocation failed",
                "record discovery selection edge allocation failed",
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
                        operational("record discovery input-link index allocation failed", error)
                    })?;
            }
            let count = index.framing_input_link_counts.entry(key).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| invalid_work("record discovery input-link count overflowed"))?;
        }
    }
    Ok((index, scan_work))
}

fn graph_scan_work(case: &Case) -> Result<usize, RecoveryExecutionError> {
    let mut work = 0_usize;
    for node in case.nodes() {
        let details_bytes = serde_json::to_vec(&node.details)
            .map_err(|error| {
                operational("record discovery node details could not be counted", error)
            })?
            .len();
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
            .and_then(|total| total.checked_add(blob.bytes.len()))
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
        let peer = super::super::peer_cohort::for_episode(episode, direction)
            .map_err(|_| invalid_context())?;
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

fn inspect_frame<'a>(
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

fn validate_materialization<'a>(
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
    let receipts = edges
        .receipt_parents_by_frame
        .get(&frame_id)
        .map_or(&[][..], Vec::as_slice);
    let [receipt_edge] = receipts else {
        return Err(reject(if receipts.is_empty() {
            "missing_materialization_receipt"
        } else {
            "ambiguous_materialization_receipt"
        }));
    };
    if receipt_edge.1 != EvidenceStatus::Observed {
        return Err(reject("invalid_materialization_receipt"));
    }
    let receipt_node_id = receipt_edge.0;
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
        .map_or(&[][..], Vec::as_slice);
    match basis {
        FramingSelectionBasis::CallerSupplied {} if parents.is_empty() => Ok(()),
        FramingSelectionBasis::CallerSupplied {} => Err("invalid_framing_selection_evidence"),
        FramingSelectionBasis::Discovered { report_node }
        | FramingSelectionBasis::CallerAndDiscovered { report_node } => match parents {
            [] => Err("missing_framing_selection_evidence"),
            [(parent_node, EvidenceStatus::Observed)] if *parent_node == report_node => case
                .node(report_node)
                .is_some_and(|node| node.kind == "recovery_framing_discovery_report")
                .then_some(())
                .ok_or("invalid_framing_selection_evidence"),
            [_] => Err("invalid_framing_selection_evidence"),
            _ => Err("ambiguous_framing_selection_evidence"),
        },
    }
}

struct MaterializedInput {
    stream_offset: usize,
}

struct ReceiptSummary {
    status: Value,
    input_length: u64,
    frame_count: usize,
    frame_count_u64: u64,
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
    if receipt_summary.status != json!("complete") {
        return Err(reject("incomplete_framing"));
    }
    Ok(MaterializedInput { stream_offset })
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

fn resolve_conversation(case: &Case, ancestry: TcpAncestry) -> Option<ResolvedConversation> {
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

fn valid_endpoint(value: &Value) -> bool {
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
    for inputs in plan.cohorts.values_mut() {
        inputs.sort_by_key(|input| {
            (
                input.session_id,
                input.session_node_id,
                input.stream_offset,
                input.stream_range.start,
                input.frame_index,
                input.node_id,
            )
        });
    }
    plan.cohorts.retain(|_, inputs| !inputs.is_empty());
}

fn operational(
    message: &'static str,
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    case_input::operational(RecoveryStage::RecordDiscovery, message, source)
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_record_discovery_input.rs"]
mod tests;

fn invalid_work(message: &'static str) -> RecoveryExecutionError {
    case_input::invalid_policy(message)
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_record_ancestry.rs"]
mod ancestry_tests;
