//! Native evidence-case selection with exact byte mapping receipts

mod cohort;
mod context;

use self::cohort::SelectedPacket;
use self::context::{CachedPacket, PacketEndpoints, case_context, decode_packet_bytes};
use super::{
    engine::discover_with_identity,
    model::{
        DiscoveryError, DiscoveryIdentity, DiscoveryMapping, DiscoveryPlan, DiscoveryReport,
        DiscoverySample, DiscoveryView,
    },
    plan::{validate_mappings, validate_supporting_mappings},
    results::{
        DiscoveryResultStore, ReplayReceipt, StoreOptions, StoreWriter, StoredDiscoverySummary,
        replay_candidate_with_identity,
    },
};
use crate::{
    carrier::Ambiguity,
    evidence::{Blob, Case, Node},
};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Build discovery samples from retained packet, UDP payload, or TCP byte-run nodes
///
/// # Errors
/// Rejects unsupported nodes, missing bytes or context, unresolved ambiguity, and invalid source receipts
pub fn discover_case(
    case: &Case,
    node_ids: &[u64],
    plan: &DiscoveryPlan,
) -> Result<DiscoveryReport, DiscoveryError> {
    discover_case_with_view(case, node_ids, DiscoveryView::Bytes, plan)
}

/// Run discovery over retained bytes or native transport payloads from packet nodes
///
/// # Errors
/// Rejects unsupported nodes, malformed packet envelopes, missing context, or invalid source receipts
pub fn discover_case_with_view(
    case: &Case,
    node_ids: &[u64],
    view: DiscoveryView,
    plan: &DiscoveryPlan,
) -> Result<DiscoveryReport, DiscoveryError> {
    if node_ids.is_empty() {
        return Err(DiscoveryError::InvalidSelection);
    }
    let index = CaseIndex::new(case);
    let CaseSelection {
        nodes,
        identity,
        omitted_empty_sample_ids,
    } = select_nodes(&index, node_ids, view, plan.max_input_bytes)?;
    let samples = collect_samples(nodes, view, &index)?;
    let cohort_identity = build_cohort_identity(&samples, identity)?;
    discover_with_identity(
        &samples,
        plan,
        cohort_identity.as_ref(),
        omitted_empty_sample_ids,
        None,
    )
}

/// Run native case discovery into a paged, disk-backed result store
///
/// # Errors
/// Rejects invalid selections, plans, provenance, exhausted budgets, or storage failures
pub fn discover_case_to_store(
    case: &Case,
    node_ids: &[u64],
    view: DiscoveryView,
    plan: &DiscoveryPlan,
    directory: &Path,
    options: StoreOptions,
) -> Result<StoredDiscoverySummary, Box<dyn std::error::Error>> {
    if node_ids.is_empty() {
        return Err(DiscoveryError::InvalidSelection.into());
    }
    let index = CaseIndex::new(case);
    let CaseSelection {
        nodes,
        identity,
        omitted_empty_sample_ids,
    } = select_nodes(&index, node_ids, view, plan.max_input_bytes)?;
    let samples = collect_samples(nodes, view, &index)?;
    let cohort_identity = build_cohort_identity(&samples, identity)?;
    let mut writer = StoreWriter::create(directory, options)?;
    let report = discover_with_identity(
        &samples,
        plan,
        cohort_identity.as_ref(),
        omitted_empty_sample_ids,
        Some(&mut writer),
    )?;
    writer.finish(&report)
}

/// Replay one candidate against the case's exact selected source mappings and context
///
/// # Errors
/// Rejects changed source bytes, plan identity, case context, or replayed output
pub fn replay_case_candidate(
    case: &Case,
    node_ids: &[u64],
    view: DiscoveryView,
    plan: &DiscoveryPlan,
    store: &DiscoveryResultStore,
    candidate_id: usize,
) -> Result<ReplayReceipt, Box<dyn std::error::Error>> {
    if node_ids.is_empty() {
        return Err(DiscoveryError::InvalidSelection.into());
    }
    let index = CaseIndex::new(case);
    let CaseSelection {
        nodes,
        identity,
        omitted_empty_sample_ids,
    } = select_nodes(&index, node_ids, view, plan.max_input_bytes)?;
    let samples = collect_samples(nodes, view, &index)?;
    let replay_identity = build_cohort_identity(&samples, identity)?;
    replay_candidate_with_identity(
        &samples,
        plan,
        store,
        candidate_id,
        replay_identity.as_ref(),
        Some(&omitted_empty_sample_ids),
    )
}

fn build_cohort_identity(
    samples: &[DiscoverySample<'_>],
    identity: Option<(String, String)>,
) -> Result<Option<DiscoveryIdentity>, DiscoveryError> {
    let Some((direction, local_identity)) = identity else {
        return Ok(None);
    };
    let source_scope = samples
        .first()
        .map(|sample| sample.source_scope.clone())
        .ok_or(DiscoveryError::InvalidSelection)?;
    Ok(Some(DiscoveryIdentity {
        source_scope,
        direction,
        local_identity,
    }))
}

struct CaseIndex<'a> {
    case: &'a Case,
    packet_episodes: HashMap<u64, Vec<u64>>,
    mapped_by: HashMap<u64, Vec<u64>>,
    contains: HashMap<u64, Vec<u64>>,
    includes_connection: HashMap<u64, Vec<u64>>,
    series_packets: HashMap<u64, Vec<u64>>,
}

#[derive(Clone, Copy)]
enum IndexScope {
    Mappings,
    Context,
}

impl<'a> CaseIndex<'a> {
    fn new(case: &'a Case) -> Self {
        Self::build(case, IndexScope::Context)
    }

    fn mappings(case: &'a Case) -> Self {
        Self::build(case, IndexScope::Mappings)
    }

    fn build(case: &'a Case, scope: IndexScope) -> Self {
        let mut packet_episodes: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut mapped_by: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut contains: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut includes_connection: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut series_packets: HashMap<u64, Vec<u64>> = HashMap::new();
        // Build child-oriented indexes once so selected samples and cohorts do not rescan edges
        for edge in case.edges() {
            match edge.relation.as_str() {
                "supports" if matches!(scope, IndexScope::Context) => {
                    if let Some(target) = case.node(edge.to) {
                        match target.kind.as_str() {
                            "tcp_episode" => {
                                let members = packet_episodes.entry(edge.from).or_default();
                                if !members.contains(&edge.to) {
                                    members.push(edge.to);
                                }
                            }
                            "carrier_series" => {
                                series_packets.entry(edge.to).or_default().push(edge.from);
                            }
                            _ => {}
                        }
                    }
                }
                "includes_connection" if matches!(scope, IndexScope::Context) => {
                    includes_connection
                        .entry(edge.from)
                        .or_default()
                        .push(edge.to);
                }
                "mapped_by" => mapped_by.entry(edge.from).or_default().push(edge.to),
                "contains" if matches!(scope, IndexScope::Context) => {
                    contains.entry(edge.to).or_default().push(edge.from);
                }
                _ => {}
            }
        }
        Self {
            case,
            packet_episodes,
            mapped_by,
            contains,
            includes_connection,
            series_packets,
        }
    }
}

struct CaseSelection {
    nodes: Vec<SelectedPacket>,
    identity: Option<(String, String)>,
    omitted_empty_sample_ids: Vec<u64>,
}

fn select_nodes(
    index: &CaseIndex<'_>,
    node_ids: &[u64],
    view: DiscoveryView,
    max_input_bytes: usize,
) -> Result<CaseSelection, DiscoveryError> {
    let case = index.case;
    let selected_cohort = if node_ids.len() == 1 {
        let Some(node_id) = node_ids.first().copied() else {
            return Err(DiscoveryError::InvalidSelection);
        };
        case.node(node_id)
            .filter(|node| node.kind == "carrier_endpoint_cohort")
    } else {
        if node_ids.iter().any(|id| {
            case.node(*id)
                .is_some_and(|node| node.kind == "carrier_endpoint_cohort")
        }) {
            return Err(DiscoveryError::InvalidSelection);
        }
        None
    };
    if let Some(cohort) = selected_cohort {
        let selection = cohort::members(
            case,
            cohort,
            view,
            max_input_bytes,
            &index.includes_connection,
            &index.series_packets,
        )?;
        return Ok(CaseSelection {
            nodes: selection.packets,
            identity: Some((selection.direction, selection.local_identity)),
            omitted_empty_sample_ids: selection.omitted_empty_sample_ids,
        });
    }
    if node_ids.len() > max_input_bytes {
        return Err(DiscoveryError::InputBudgetExceeded {
            observed: node_ids.len(),
            limit: max_input_bytes,
        });
    }
    let mut selected = Vec::new();
    selected
        .try_reserve_exact(node_ids.len())
        .map_err(|_| DiscoveryError::AllocationFailed)?;
    selected.extend(node_ids.iter().map(|id| SelectedPacket {
        node_id: *id,
        session_fallback: None,
        cached_packet: None,
    }));
    Ok(CaseSelection {
        nodes: selected,
        identity: None,
        omitted_empty_sample_ids: Vec::new(),
    })
}

fn collect_samples<'a>(
    selected: Vec<SelectedPacket>,
    view: DiscoveryView,
    index: &CaseIndex<'a>,
) -> Result<Vec<DiscoverySample<'a>>, DiscoveryError> {
    let mut seen = HashSet::new();
    seen.try_reserve(selected.len())
        .map_err(|_| DiscoveryError::AllocationFailed)?;
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(selected.len())
        .map_err(|_| DiscoveryError::AllocationFailed)?;
    for item in selected {
        let node_id = item.node_id;
        if !seen.insert(node_id) {
            return Err(DiscoveryError::InvalidSelection);
        }
        let (mapped, decoded_endpoints) = mapped_node_indexed(
            node_id,
            index,
            view,
            MappingCoverage::Exact,
            item.cached_packet,
        )?;
        let node = mapped.node;
        if !matches!(
            node.kind.as_str(),
            "packet" | "udp_payload" | "tcp_byte_run"
        ) {
            return Err(DiscoveryError::UnsupportedNodeKind { node_id });
        }
        let context = case_context(
            index.case,
            node,
            &index.packet_episodes,
            &index.contains,
            &mapped.mappings,
            item.session_fallback,
            decoded_endpoints,
        )?;
        samples.push(DiscoverySample {
            id: node.id,
            session_id: context.session_id,
            sequence: context.sequence,
            source_scope: context.source_scope,
            direction: context.direction,
            local_identity: context.local_identity,
            bytes: mapped.bytes,
            mappings: mapped.mappings,
            ambiguity: if context.ambiguous {
                Ambiguity::MultipleCandidates
            } else {
                Ambiguity::None
            },
        });
    }
    Ok(samples)
}

/// One retained byte node with its validated, complete source mapping
pub struct MappedNode<'a> {
    /// Selected evidence graph node
    pub node: &'a Node,
    /// Exact selected bytes retained by the case
    pub bytes: &'a [u8],
    /// Exact mapping receipt covering every selected byte
    pub mappings: Vec<DiscoveryMapping>,
}

/// Resolve one case node and validate its complete mapping receipt
///
/// # Errors
/// Rejects missing bytes, mapping receipts, or inconsistent source ranges
pub fn mapped_node(case: &Case, node_id: u64) -> Result<MappedNode<'_>, DiscoveryError> {
    mapped_node_with_view(case, node_id, DiscoveryView::Bytes)
}

/// Resolve one selected view and validate its complete source mapping receipt
///
/// # Errors
/// Rejects missing bytes, malformed packet payloads, or inconsistent source ranges
pub fn mapped_node_with_view(
    case: &Case,
    node_id: u64,
    view: DiscoveryView,
) -> Result<MappedNode<'_>, DiscoveryError> {
    let index = CaseIndex::mappings(case);
    let (mapped, _) = mapped_node_indexed(node_id, &index, view, MappingCoverage::Exact, None)?;
    Ok(mapped)
}

/// Resolve retained bytes with every supporting source range, including overlaps
///
/// This checks the stored mapping structure without re-reading source files
///
/// # Errors
/// Rejects missing bytes, invalid mappings, or incomplete byte coverage
pub fn mapped_node_with_supporting_mappings(
    case: &Case,
    node_id: u64,
) -> Result<MappedNode<'_>, DiscoveryError> {
    let index = CaseIndex::mappings(case);
    let (mapped, _) = mapped_node_indexed(
        node_id,
        &index,
        DiscoveryView::Bytes,
        MappingCoverage::Supporting,
        None,
    )?;
    Ok(mapped)
}

#[derive(Clone, Copy)]
enum MappingCoverage {
    Exact,
    Supporting,
}

fn mapped_node_indexed<'a>(
    node_id: u64,
    index: &CaseIndex<'a>,
    view: DiscoveryView,
    coverage: MappingCoverage,
    cached_packet: Option<CachedPacket>,
) -> Result<(MappedNode<'a>, Option<PacketEndpoints>), DiscoveryError> {
    let node = index
        .case
        .node(node_id)
        .ok_or(DiscoveryError::MissingNode { node_id })?;
    let blob = node
        .blob
        .as_deref()
        .and_then(|blob_id| index.case.blob(blob_id))
        .ok_or(DiscoveryError::MissingBlob { node_id })?;
    let mappings = case_mappings(node, blob, index)?;
    match coverage {
        MappingCoverage::Exact => validate_mappings(node.id, blob.bytes.len(), &mappings)?,
        MappingCoverage::Supporting => {
            validate_supporting_mappings(node.id, blob.bytes.len(), &mappings)?;
        }
    }
    apply_view(node_id, node, &blob.bytes, mappings, view, cached_packet)
}

fn apply_view<'a>(
    node_id: u64,
    node: &'a Node,
    bytes: &'a [u8],
    mappings: Vec<DiscoveryMapping>,
    view: DiscoveryView,
    cached_packet: Option<CachedPacket>,
) -> Result<(MappedNode<'a>, Option<PacketEndpoints>), DiscoveryError> {
    let (bytes, mappings, endpoints) = match view {
        DiscoveryView::Bytes => (bytes, mappings, cached_packet.map(|c| c.endpoints)),
        DiscoveryView::Payload if node.kind == "packet" => {
            let (payload, payload_mappings, endpoints) =
                packet_payload_view(node_id, node, bytes, &mappings, cached_packet)?;
            (payload, payload_mappings, Some(endpoints))
        }
        DiscoveryView::Payload if is_payload_node_kind(&node.kind) => (bytes, mappings, None),
        DiscoveryView::Payload => {
            return Err(DiscoveryError::UnsupportedNodeKind { node_id });
        }
    };
    Ok((
        MappedNode {
            node,
            bytes,
            mappings,
        },
        endpoints,
    ))
}

pub(super) fn is_payload_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "udp_payload" | "tcp_byte_run" | "http_body" | "ftp_data_candidate"
    )
}

fn packet_payload_view<'a>(
    node_id: u64,
    node: &Node,
    bytes: &'a [u8],
    mappings: &[DiscoveryMapping],
    cached_packet: Option<CachedPacket>,
) -> Result<(&'a [u8], Vec<DiscoveryMapping>, PacketEndpoints), DiscoveryError> {
    let decoded = match cached_packet {
        Some(cached) if cached.payload_range.is_some() => cached,
        _ => decode_packet_bytes(node, bytes, DiscoveryView::Payload)?,
    };
    let (payload_start, payload_end) = decoded
        .payload_range
        .ok_or(DiscoveryError::InvalidPacketPayload { node_id })?;
    let payload = bytes
        .get(payload_start..payload_end)
        .filter(|slice| !slice.is_empty())
        .ok_or(DiscoveryError::InvalidPacketPayload { node_id })?;
    let mut payload_mappings = Vec::new();
    for mapping in mappings {
        let length = usize::try_from(mapping.range.length)
            .map_err(|_| DiscoveryError::InvalidCaseMapping { node_id })?;
        let mapping_end = mapping
            .offset
            .checked_add(length)
            .ok_or(DiscoveryError::InvalidCaseMapping { node_id })?;
        let clipped_start = mapping.offset.max(payload_start);
        let clipped_end = mapping_end.min(payload_end);
        if clipped_start >= clipped_end {
            continue;
        }
        let source_delta = u64::try_from(clipped_start - mapping.offset)
            .map_err(|_| DiscoveryError::InvalidCaseMapping { node_id })?;
        payload_mappings.push(DiscoveryMapping {
            offset: clipped_start - payload_start,
            range: crate::evidence::SourceRange {
                source: mapping.range.source.clone(),
                packet: mapping.range.packet,
                offset: mapping
                    .range
                    .offset
                    .checked_add(source_delta)
                    .ok_or(DiscoveryError::InvalidCaseMapping { node_id })?,
                length: u64::try_from(clipped_end - clipped_start)
                    .map_err(|_| DiscoveryError::InvalidCaseMapping { node_id })?,
            },
        });
    }
    validate_mappings(node_id, payload.len(), &payload_mappings)?;
    Ok((payload, payload_mappings, decoded.endpoints))
}
fn case_mappings(
    node: &Node,
    blob: &Blob,
    index: &CaseIndex<'_>,
) -> Result<Vec<DiscoveryMapping>, DiscoveryError> {
    let mappings = if let Some(receipt_id) = unique_mapping_receipt(node.id, index)? {
        let receipt_node = index
            .case
            .node(receipt_id)
            .ok_or(DiscoveryError::InvalidCaseMapping { node_id: node.id })?;
        if receipt_node.kind != "byte_mapping_receipt" {
            return Err(DiscoveryError::InvalidCaseMapping { node_id: node.id });
        }
        let receipt_blob_id = receipt_node
            .blob
            .as_deref()
            .ok_or(DiscoveryError::InvalidCaseMapping { node_id: node.id })?;
        let receipt_blob = index
            .case
            .blob(receipt_blob_id)
            .ok_or(DiscoveryError::InvalidCaseMapping { node_id: node.id })?;
        serde_json::from_slice::<Vec<DiscoveryMapping>>(&receipt_blob.bytes)
            .map_err(|_| DiscoveryError::InvalidCaseMapping { node_id: node.id })?
    } else if node.ranges.len() == 1
        && usize::try_from(node.ranges.first().map_or(0, |range| range.length)).ok()
            == Some(blob.bytes.len())
    {
        vec![DiscoveryMapping {
            offset: 0,
            range: node
                .ranges
                .first()
                .cloned()
                .ok_or(DiscoveryError::InvalidCaseMapping { node_id: node.id })?,
        }]
    } else {
        return Err(DiscoveryError::InvalidCaseMapping { node_id: node.id });
    };
    if mappings
        .iter()
        .map(|mapping| &mapping.range)
        .ne(node.ranges.iter())
    {
        return Err(DiscoveryError::InvalidCaseMapping { node_id: node.id });
    }
    Ok(mappings)
}

fn unique_mapping_receipt(
    node_id: u64,
    index: &CaseIndex<'_>,
) -> Result<Option<u64>, DiscoveryError> {
    let mut receipt_id = None;
    for candidate_id in index.mapped_by.get(&node_id).into_iter().flatten() {
        if receipt_id.is_some_and(|receipt_id| receipt_id != *candidate_id) {
            return Err(DiscoveryError::InvalidCaseMapping { node_id });
        }
        receipt_id = Some(*candidate_id);
    }
    Ok(receipt_id)
}

#[cfg(test)]
#[path = "../../../tests/carrier/discovery/case_unit.rs"]
mod tests;
