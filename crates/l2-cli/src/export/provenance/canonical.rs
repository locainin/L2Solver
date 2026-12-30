//! Build admitted artifact provenance records and canonical cross-Case origins

use super::super::artifact_collection::ArtifactProvenance;
use super::{
    ArtifactSelection, ArtifactSourceContext, is_node_reference, is_node_reference_list,
    is_optional_node_reference, json_type, missing_node_reference_error, node_reference_error,
};
use crate::workbench::artifact_export::ArtifactGraph;
use l2_workbench::{
    evidence::{Node, SourceRange},
    job::{MemoryBudget, MemoryClass, MemoryLease},
};
use std::{error::Error, ops::Deref};

#[derive(Clone, Copy)]
pub(in crate::export) struct ArtifactPublication<'a> {
    pub(in crate::export) case: &'a dyn ArtifactGraph,
    pub(in crate::export) memory: Option<&'a MemoryBudget>,
}

pub(in crate::export) struct AdmittedArtifactProvenance {
    origin: ArtifactProvenance,
    // Owned Node copies drop before their shared charge
    _memory: Option<MemoryLease>,
}

impl Deref for AdmittedArtifactProvenance {
    type Target = ArtifactProvenance;

    fn deref(&self) -> &Self::Target {
        &self.origin
    }
}

pub(in crate::export) fn artifact_provenance<'a>(
    category: &str,
    context: &ArtifactSourceContext,
    node: Option<&Node>,
    description: Option<String>,
    selection: Option<ArtifactSelection>,
    signature_candidates: impl Iterator<Item = &'a Node>,
    publication: ArtifactPublication<'_>,
) -> Result<AdmittedArtifactProvenance, Box<dyn Error>> {
    let case = publication.case;
    let mut memory = publication
        .memory
        .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
        .transpose()?;
    let graph_retained = context.case_id.is_some();
    let (selection, selected_ranges) = selection_parts(selection, graph_retained);
    let selected_node_id = node.map(|node| node.id);
    let validation_node_id = selection
        .as_ref()
        .and_then(|selection| selection.get("validation_evidence_node"))
        .and_then(serde_json::Value::as_u64);
    let extension_node_id = selection
        .as_ref()
        .and_then(|selection| selection.get("extension_evidence_node"))
        .and_then(serde_json::Value::as_u64);
    validate_provenance_nodes(
        case,
        [selected_node_id, validation_node_id, extension_node_id],
    )?;
    let mut source_projection =
        artifact_source_projection(context, node, selected_node_id, selected_ranges);
    // Copy evidence only when the sidecar retains the corresponding Case
    let (node, retained_candidates) =
        retained_node_copies(node, signature_candidates, graph_retained, &mut memory)?;
    let selection = graph_retained.then_some(selection).flatten();
    // Keep exact source ranges when their Case graph is omitted from the sidecar
    let source_ranges = if graph_retained {
        Vec::new()
    } else {
        std::mem::take(&mut source_projection.source_ranges)
    };
    let canonical_source_ranges = (!source_ranges.is_empty()).then_some(source_ranges.as_slice());
    let selected_node_id = graph_retained.then_some(selected_node_id).flatten();
    let validation_node_id = graph_retained.then_some(validation_node_id).flatten();
    let extension_node_id = graph_retained.then_some(extension_node_id).flatten();
    let stable_node = node
        .as_ref()
        .map(|node| canonical_node(node, case))
        .transpose()?;
    let stable_selection = selection
        .as_ref()
        .map(|selection| canonical_selection(selection, case))
        .transpose()?;
    let stable_candidates = canonical_nodes(&retained_candidates, case)?;
    let canonical_origin = canonical_origin(
        category,
        context,
        &source_projection,
        canonical_source_ranges,
        description.as_deref(),
        (stable_node, stable_selection, stable_candidates),
    );
    let origin = ArtifactProvenance {
        category: category.to_owned(),
        case_id: context.case_id.clone(),
        selected_node_id,
        validation_node_id,
        extension_node_id,
        flow: context.flow.clone(),
        supporting_flows: context.supporting_flows.clone(),
        cohort_scope: context.cohort_scope.clone(),
        node,
        description,
        selection,
        signature_candidates: retained_candidates,
        source_ranges,
        canonical_origin,
    };
    Ok(AdmittedArtifactProvenance {
        origin,
        _memory: memory,
    })
}

fn validate_provenance_nodes(
    case: &dyn ArtifactGraph,
    nodes: [Option<u64>; 3],
) -> Result<(), Box<dyn Error>> {
    for node_id in nodes.into_iter().flatten() {
        if case.resolve(node_id)?.is_none() {
            return Err("artifact provenance references a missing Case node".into());
        }
    }
    Ok(())
}

fn retained_node_copies<'a>(
    node: Option<&Node>,
    signatures: impl Iterator<Item = &'a Node>,
    graph_retained: bool,
    memory: &mut Option<MemoryLease>,
) -> Result<(Option<Node>, Vec<Node>), Box<dyn Error>> {
    if !graph_retained {
        return Ok((None, Vec::new()));
    }
    let node = node.map(|node| copy_node(node, memory)).transpose()?;
    let mut candidates = Vec::new();
    for candidate in signatures {
        crate::retained_memory::grow_vec_optional(&mut candidates, memory, 1)?;
        candidates.push(copy_node(candidate, memory)?);
    }
    Ok((node, candidates))
}

pub(super) fn canonical_origin(
    category: &str,
    context: &ArtifactSourceContext,
    projection: &ArtifactSourceProjection<'_>,
    source_ranges: Option<&[SourceRange]>,
    description: Option<&str>,
    stable: (
        Option<serde_json::Value>,
        Option<serde_json::Value>,
        Vec<serde_json::Value>,
    ),
) -> serde_json::Value {
    let (node, selection, candidates) = stable;
    // Flow and cohort Cases can describe the same packet-backed object with different local IDs
    serde_json::Value::Object(serde_json::Map::from_iter([
        ("category".to_owned(), serde_json::json!(category)),
        (
            "local_case_identity".to_owned(),
            serde_json::json!(projection.local_case_identity),
        ),
        (
            "local_case_scope".to_owned(),
            serde_json::json!(projection.local_case_scope),
        ),
        ("flow".to_owned(), serde_json::json!(context.flow)),
        (
            "supporting_flows".to_owned(),
            serde_json::json!(context.supporting_flows),
        ),
        (
            "cohort_scope".to_owned(),
            serde_json::json!(context.cohort_scope),
        ),
        // Already-owned canonical values move into the final origin
        ("node".to_owned(), node.unwrap_or(serde_json::Value::Null)),
        ("source_ranges".to_owned(), serde_json::json!(source_ranges)),
        ("description".to_owned(), serde_json::json!(description)),
        (
            "selection".to_owned(),
            selection.unwrap_or(serde_json::Value::Null),
        ),
        (
            "signature_candidates".to_owned(),
            serde_json::Value::Array(candidates),
        ),
    ]))
}

fn copy_node(node: &Node, memory: &mut Option<MemoryLease>) -> Result<Node, Box<dyn Error>> {
    let Some(memory) = memory else {
        return Ok(node.clone());
    };
    let before = memory.bytes();
    let expected = node
        .owned_heap_bytes()
        .ok_or("Node copy memory overflows")?;
    crate::retained_memory::charge(memory, expected)?;
    let copy = node.clone();
    let admitted = copy
        .owned_heap_bytes()
        .and_then(|bytes| u64::try_from(bytes).ok())
        .and_then(|bytes| before.checked_add(bytes));
    let Some(admitted) = admitted else {
        drop(copy);
        memory.try_resize(before)?;
        return Err("Node copy memory overflows".into());
    };
    if let Err(error) = memory.try_resize(admitted) {
        drop(copy);
        memory.try_resize(before)?;
        return Err(Box::new(error));
    }
    Ok(copy)
}

fn selection_parts(
    selection: Option<ArtifactSelection>,
    graph_retained: bool,
) -> (Option<serde_json::Value>, Option<Vec<SourceRange>>) {
    let Some(mut selection) = selection else {
        return (None, None);
    };
    // An omitted Case stores the ranges directly on its artifact origin
    if graph_retained
        && !selection.source_ranges.is_empty()
        && let Some(fields) = selection.details.as_object_mut()
    {
        fields.insert(
            "source_ranges".to_owned(),
            serde_json::json!(&selection.source_ranges),
        );
    }
    (Some(selection.details), Some(selection.source_ranges))
}

pub(super) struct ArtifactSourceProjection<'a> {
    pub(super) source_ranges: Vec<SourceRange>,
    pub(super) local_case_identity: Option<serde_json::Value>,
    pub(super) local_case_scope: Option<&'a serde_json::Value>,
}

fn artifact_source_projection<'a>(
    context: &'a ArtifactSourceContext,
    node: Option<&Node>,
    selected_node_id: Option<u64>,
    selected_ranges: Option<Vec<SourceRange>>,
) -> ArtifactSourceProjection<'a> {
    let graph_retained = context.case_id.is_some();
    let source_backed = selected_ranges.as_ref().map_or_else(
        || node.is_some_and(|node| !node.ranges.is_empty()),
        |ranges| !ranges.is_empty(),
    );
    let source_ranges = match selected_ranges {
        Some(ranges) => ranges,
        None if graph_retained => Vec::new(),
        None => node.map_or_else(Vec::new, |node| node.ranges.clone()),
    };

    ArtifactSourceProjection {
        source_ranges,
        local_case_identity: (graph_retained && !source_backed).then(|| {
            serde_json::json!({
                "case_id": context.case_id,
                "node_id": selected_node_id,
            })
        }),
        local_case_scope: (graph_retained && !source_backed).then_some(&context.case_scope),
    }
}

fn sorted_ranges(ranges: &[SourceRange]) -> Vec<SourceRange> {
    let mut sorted = ranges.to_vec();
    sorted.sort_by(|left, right| {
        (&left.source, left.packet, left.offset, left.length).cmp(&(
            &right.source,
            right.packet,
            right.offset,
            right.length,
        ))
    });
    sorted
}

fn canonical_node(
    node: &Node,
    case: &dyn ArtifactGraph,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let ranges = sorted_ranges(&node.ranges);
    let mut details = node.details.clone();
    canonicalize_node_references(&mut details, case)?;
    Ok(serde_json::json!({
        "kind": node.kind,
        "blob": node.blob,
        "ranges": ranges,
        "details": details,
    }))
}

fn canonical_selection(
    selection: &serde_json::Value,
    case: &dyn ArtifactGraph,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let mut selection = selection.clone();
    if let Some(fields) = selection.as_object_mut() {
        fields.remove("id");
        fields.remove("selected_file_name");
    }
    canonicalize_node_references(&mut selection, case)?;
    Ok(selection)
}

fn canonical_nodes(
    nodes: &[Node],
    case: &dyn ArtifactGraph,
) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    nodes
        .iter()
        .map(|node| canonical_node(node, case))
        .collect()
}

fn canonicalize_node_references(
    value: &mut serde_json::Value,
    case: &dyn ArtifactGraph,
) -> Result<(), Box<dyn Error>> {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields.iter_mut() {
                if is_node_reference_list(key) {
                    let value_type = json_type(value);
                    let references = value.as_array_mut().ok_or_else(|| {
                        node_reference_error(
                            key,
                            "expected an array of unsigned node IDs",
                            value_type,
                        )
                    })?;
                    for reference in references {
                        let node_id = reference.as_u64().ok_or_else(|| {
                            node_reference_error(
                                key,
                                "expected an unsigned node ID",
                                json_type(reference),
                            )
                        })?;
                        let node = case.resolve(node_id)?.ok_or_else(|| {
                            missing_node_reference_error(key, json_type(reference))
                        })?;
                        *reference = canonical_node_reference(&node);
                    }
                } else if is_node_reference(key) {
                    // Null input_node is the documented multi-input form
                    if is_optional_node_reference(key) && value.is_null() {
                        continue;
                    }
                    let node_id = value.as_u64().ok_or_else(|| {
                        node_reference_error(key, "expected an unsigned node ID", json_type(value))
                    })?;
                    let node = case
                        .resolve(node_id)?
                        .ok_or_else(|| missing_node_reference_error(key, json_type(value)))?;
                    *value = canonical_node_reference(&node);
                } else {
                    canonicalize_node_references(value, case)?;
                }
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                canonicalize_node_references(value, case)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn canonical_node_reference(node: &Node) -> serde_json::Value {
    let ranges = sorted_ranges(&node.ranges);
    serde_json::json!({
        "kind": node.kind,
        "blob": node.blob,
        "ranges": ranges,
    })
}
