use super::super::file_signatures;
use super::analysis::Analysis;
use super::service::RecordGroupIssues;
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus, PrepackedReceipt},
    protocol::{RecordError, RecordGroupReceipt},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
};

pub(super) struct GroupNodes {
    pub(super) groups: Vec<u64>,
    pub(super) issues: Vec<u64>,
}

struct GroupContext<'a> {
    input_nodes: &'a [u64],
    receipt_node: u64,
    group_index: usize,
    receipt: &'a RecordGroupReceipt,
    terminal_sequence: Option<u64>,
    force_unresolved: bool,
}

pub(super) fn add_receipt_node(
    case: &mut Case,
    analysis: &Analysis,
    prepacked: Option<PrepackedReceipt>,
    issues: RecordGroupIssues<'_>,
    export: bool,
) -> Result<u64, Box<dyn Error>> {
    let complete_groups = analysis
        .assembly
        .groups()
        .iter()
        .filter(|group| group.receipt().complete)
        .count();
    let incomplete_groups = analysis
        .assembly
        .groups()
        .len()
        .saturating_sub(complete_groups);
    let record_count = analysis
        .assembly
        .groups()
        .iter()
        .map(|group| group.receipt().record_count)
        .sum::<usize>();
    let mut details = serde_json::Map::from_iter([
        (
            "input_node".to_owned(),
            json!(
                (analysis.inputs.len() == 1)
                    .then(|| analysis.inputs.first().map(|input| input.node))
                    .flatten()
            ),
        ),
        ("input_count".to_owned(), json!(analysis.inputs.len())),
        (
            "input_length".to_owned(),
            json!(analysis.assembly.report().input_length),
        ),
        ("record_count".to_owned(), json!(record_count)),
        (
            "rejected_input_count".to_owned(),
            json!(analysis.rejected_inputs.len()),
        ),
        (
            "group_count".to_owned(),
            json!(analysis.assembly.groups().len()),
        ),
        ("complete_group_count".to_owned(), json!(complete_groups)),
        (
            "incomplete_group_count".to_owned(),
            json!(incomplete_groups),
        ),
        ("representation".to_owned(), json!("json_blob")),
    ]);
    if let Some(paged) = &analysis.paged_input {
        details.insert("input_count".into(), json!(paged.selected));
        details.insert("paged_input".into(), json!(paged));
    }
    if matches!(issues, RecordGroupIssues::Receipt(_)) {
        details.insert(
            "group_issue_representation".to_owned(),
            json!("parse_receipt"),
        );
    }
    if export {
        return Ok(case.add_prepacked_export_receipt_node(
            "record_parse_receipt",
            &analysis.receipt,
            prepacked,
            Value::Object(details),
        )?);
    }
    Ok(case.add_bytes_node(
        "record_parse_receipt",
        &analysis.receipt,
        Vec::new(),
        Value::Object(details),
    )?)
}

pub(super) fn record_groups(
    case: &mut Case,
    receipt_node: u64,
    analysis: &Analysis,
    issues: RecordGroupIssues<'_>,
) -> Result<GroupNodes, Box<dyn Error>> {
    let group_input_nodes = group_input_nodes(analysis)?;
    let force_unresolved = !analysis.rejected_inputs.is_empty();
    let mut group_nodes = Vec::new();
    group_nodes
        .try_reserve_exact(analysis.assembly.groups().len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut issue_nodes = Vec::new();
    if matches!(issues, RecordGroupIssues::Individual) {
        issue_nodes
            .try_reserve_exact(analysis.assembly.groups().len())
            .map_err(|_| RecordError::AllocationFailed)?;
    }
    for (group_index, group) in analysis.assembly.groups().iter().enumerate() {
        let input_nodes = group_input_nodes
            .get(group_index)
            .ok_or("record group provenance is missing")?;
        let complete_bytes = group.bytes();
        if let Some(bytes) = complete_bytes.filter(|_| !force_unresolved) {
            let context = GroupContext {
                input_nodes,
                receipt_node,
                group_index,
                receipt: group.receipt(),
                terminal_sequence: analysis.assembly.report().terminal_sequence,
                force_unresolved: false,
            };
            let group_node = add_group(case, &context, bytes, GroupKind::Complete)?;
            group_nodes.push(group_node);
        } else {
            let context = GroupContext {
                input_nodes,
                receipt_node,
                group_index,
                receipt: group.receipt(),
                terminal_sequence: (!force_unresolved)
                    .then_some(analysis.assembly.report().terminal_sequence)
                    .flatten(),
                force_unresolved,
            };
            let group_node = add_group(
                case,
                &context,
                group.candidate_bytes(),
                GroupKind::Candidate(issues),
            )?;
            group_nodes.push(group_node);
            // The full receipt already keeps every group and its exact contradictions
            if matches!(issues, RecordGroupIssues::Individual)
                && (!force_unresolved || complete_bytes.is_none())
            {
                let issue_node = add_group_issue(case, &context)?;
                issue_nodes.push(issue_node);
            }
        }
    }
    Ok(GroupNodes {
        groups: group_nodes,
        issues: issue_nodes,
    })
}

fn group_input_nodes(analysis: &Analysis) -> Result<Vec<Vec<u64>>, RecordError> {
    // Reuse exact mappings to record the first input position for each source node
    let mut result = Vec::new();
    result
        .try_reserve_exact(analysis.assembly.groups().len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for group in analysis.assembly.groups() {
        let mut first_input_by_node = HashMap::<u64, usize>::new();
        for part in &group.receipt().parts {
            let original_index = analysis
                .assembly_input_indexes
                .get(part.input_index)
                .copied()
                .ok_or(RecordError::InvalidReport)?;
            let input = analysis
                .inputs
                .get(original_index)
                .ok_or(RecordError::InvalidReport)?;
            if let Some(first_index) = first_input_by_node.get_mut(&input.node) {
                *first_index = (*first_index).min(part.input_index);
            } else {
                first_input_by_node
                    .try_reserve(1)
                    .map_err(|_| RecordError::AllocationFailed)?;
                first_input_by_node.insert(input.node, part.input_index);
            }
        }
        let mut ordered_nodes = Vec::new();
        ordered_nodes
            .try_reserve_exact(first_input_by_node.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        for (node, first_index) in first_input_by_node {
            ordered_nodes.push((first_index, node));
        }
        ordered_nodes.sort_unstable_by_key(|(first_index, _)| *first_index);
        let mut group_nodes = Vec::new();
        group_nodes
            .try_reserve_exact(ordered_nodes.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        for (_, node) in ordered_nodes {
            group_nodes.push(node);
        }
        result.push(group_nodes);
    }
    Ok(result)
}

pub(super) fn add_receipt_edges(
    case: &mut Case,
    receipt_node: u64,
    analysis: &Analysis,
    issues: RecordGroupIssues<'_>,
) -> Result<(), Box<dyn Error>> {
    let mut count_nodes = BTreeSet::new();
    for input in &analysis.inputs {
        if let Some(source) = &input.count_source {
            count_nodes.insert(source.node);
        }
    }
    let ordered = analysis.paged_input.is_some() && analysis.inputs.len() > 1;
    let mut rejected = analysis.rejected_inputs.iter().peekable();
    for (input_index, input) in analysis.inputs.iter().enumerate() {
        // Each compact run can include both accepted and rejected records
        let is_rejected = if let Some(coverage) = &analysis.paged_input {
            *coverage
                .rejected_origins
                .get(input_index)
                .ok_or(RecordError::InvalidReport)?
        } else {
            rejected
                .next_if(|item| item.input_index == input_index)
                .is_some()
        };
        if is_rejected || (!ordered && matches!(issues, RecordGroupIssues::Individual)) {
            case.add_edge(Edge {
                from: input.node,
                to: receipt_node,
                relation: if is_rejected {
                    "record_parse_rejected".to_owned()
                } else {
                    "parsed_by".to_owned()
                },
                status: if is_rejected {
                    EvidenceStatus::ConstraintFailed
                } else {
                    EvidenceStatus::Observed
                },
                reason: if is_rejected {
                    "The strict record parser found a contradiction for this ordered input".to_owned()
                } else {
                    "The receipt records an explicit record schema, exact input digest, parsed ranges, and complete per-part consumption".to_owned()
                },
            })?;
        }
        // Place each rejection immediately before its own assembly link. The ordered
        // links retain repeated inputs even when equivalent origins are collapsed
        if ordered {
            case.add_edge(Edge {
                from: receipt_node,
                to: input.node,
                relation: "record_assembly".into(),
                status: EvidenceStatus::Observed,
                reason: "The parse receipt records this physical source in assembly order".into(),
            })?;
        }
    }
    for node in count_nodes {
        case.add_edge(Edge {
            from: node,
            to: receipt_node,
            relation: "supplied_record_count".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "The receipt records the exact retained byte range, byte order, digest, and decoded count applied to its ordered input part".to_owned(),
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum GroupKind<'a> {
    Complete,
    Candidate(RecordGroupIssues<'a>),
}

fn add_group(
    case: &mut Case,
    context: &GroupContext<'_>,
    bytes: &[u8],
    kind: GroupKind<'_>,
) -> Result<u64, Box<dyn Error>> {
    let (node_kind, input_relation, input_reason, receipt_relation, receipt_status, receipt_reason) =
        match kind {
            GroupKind::Complete => (
                "record_object",
                "assembled_from",
                "The parse receipt maps this source's exact payload ranges to intervals in the complete assembled object",
                "produced",
                EvidenceStatus::Observed,
                "The complete group receipt maps every output interval to one parsed input part and payload range",
            ),
            GroupKind::Candidate(_) => (
                "record_candidate",
                "candidate_from",
                "The parse receipt maps the retained candidate bytes to observed payload ranges from this source",
                "retained_candidate",
                EvidenceStatus::Unresolved,
                "Observed payloads are preserved for downstream checks without establishing a complete object boundary",
            ),
        };
    let compact = matches!(kind, GroupKind::Candidate(RecordGroupIssues::Receipt(_)))
        && case.nodes().len() >= l2_workbench::protocol::MAX_PROTOCOL_SAMPLES
        && context.input_nodes.iter().all(|id| {
            case.node(*id)
                .is_some_and(|n| n.kind == "custom_protocol_frame")
        });
    if compact
        && let GroupKind::Candidate(RecordGroupIssues::Receipt(index)) = kind
        && context.terminal_sequence.is_none()
        && context.receipt.record_count == context.input_nodes.len()
        && let Some(node) = super::candidates::representative(
            case,
            index,
            context.input_nodes,
            context.group_index,
            bytes,
        )?
    {
        return Ok(node);
    }
    let details = if compact {
        compact_group_details(context)
    } else {
        group_details(context)
    };
    let node = case.add_bytes_node(node_kind, bytes, Vec::new(), details)?;
    file_signatures::add(case, node, bytes)?;
    // Single native frames have a direct input reference. Every assembly
    // still links the candidate to its own parse receipt in the transaction
    if compact && context.input_nodes.len() == 1 {
        return Ok(node);
    }
    for input_node in context.input_nodes {
        case.add_edge(Edge {
            from: *input_node,
            to: node,
            relation: input_relation.to_owned(),
            status: EvidenceStatus::Observed,
            reason: input_reason.to_owned(),
        })?;
    }
    case.add_edge(Edge {
        from: context.receipt_node,
        to: node,
        relation: receipt_relation.to_owned(),
        status: receipt_status,
        reason: receipt_reason.to_owned(),
    })?;
    Ok(node)
}

// The first receipt gives a direct lookup. Every additional derived_from
// receipt uses the same group ordinal and retains its own interpretation
fn compact_group_details(context: &GroupContext<'_>) -> Value {
    let mut details = json!({
        "input_node": match context.input_nodes { [input] => Some(input), _ => None },
        "input_count":context.input_nodes.len(),
        "receipt_node":context.receipt_node,
        "group_index":context.group_index,
        "group_details":"parse_receipt",
        "record_count":context.receipt.record_count,
        "completion_basis":completion_basis(context.terminal_sequence),
        "group_complete":false,
        "assembly_complete":false
    });
    // Longer member lists remain in the receipt and candidate_from links
    if context.input_nodes.len() > 1
        && context.input_nodes.len() <= super::candidates::MAX_INDEXED_INPUTS
        && context.terminal_sequence.is_none()
        && context.receipt.record_count == context.input_nodes.len()
        && let Some(fields) = details.as_object_mut()
    {
        fields.insert("input_nodes".to_owned(), json!(context.input_nodes));
    }
    details
}

fn add_group_issue(case: &mut Case, context: &GroupContext<'_>) -> Result<u64, Box<dyn Error>> {
    let issue = case.add_node(
        "record_group_issue",
        None,
        Vec::new(),
        json!({
            "receipt_node":context.receipt_node,
            "group_index":context.group_index,
            "input_node":(context.input_nodes.len() == 1)
                .then(|| context.input_nodes.first().copied())
                .flatten(),
            "input_count":context.input_nodes.len(),
            "identifier_length":context.receipt.identifier.len(),
            "identifier_sha256":l2_workbench::sha256(&context.receipt.identifier),
            "record_count":context.receipt.record_count,
            "sequence_base":context.receipt.sequence_base,
            "terminal_sequence":context.terminal_sequence,
            "completion_basis":completion_basis(context.terminal_sequence),
            "minimum_sequence":context.receipt.minimum_sequence,
            "maximum_sequence":context.receipt.maximum_sequence,
            "missing_sequence_count":context.receipt.missing_sequence_count,
            "duplicate_sequence_count":context.receipt.duplicate_sequences.len()
                + context.receipt.omitted_duplicate_sequences,
            "sequences_before_base_count":context.receipt.sequences_before_base.len()
                + context.receipt.omitted_sequences_before_base,
            "sequences_after_terminal_count":context.receipt.sequences_after_terminal.len()
                + context.receipt.omitted_sequences_after_terminal,
            "omitted_missing_sequences":context.receipt.omitted_missing_sequences,
            "omitted_duplicate_sequences":context.receipt.omitted_duplicate_sequences,
            "omitted_sequences_before_base":context.receipt.omitted_sequences_before_base,
            "omitted_sequences_after_terminal":context.receipt.omitted_sequences_after_terminal
        }),
    )?;
    for input_node in context.input_nodes {
        case.add_edge(Edge {
            from: *input_node,
            to: issue,
            relation: "observed_in_group".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "This input contains one or more records in the diagnosed identifier group"
                .to_owned(),
        })?;
    }
    case.add_edge(Edge {
        from: context.receipt_node,
        to: issue,
        relation: "reported".to_owned(),
        status: EvidenceStatus::Unresolved,
        reason: if context.terminal_sequence.is_none() {
            "No operator-supplied terminal sequence establishes an end; observed payload bytes remain a prefix candidate".to_owned()
        } else {
            "Missing, repeated, pre-base, or beyond-terminal sequence evidence prevents complete object assembly".to_owned()
        },
    })?;
    Ok(issue)
}

fn group_details(context: &GroupContext<'_>) -> serde_json::Value {
    let preview_length = context.receipt.identifier.len().min(32);
    let preview = context
        .receipt
        .identifier
        .get(..preview_length)
        .unwrap_or_default();
    json!({
        "input_node":(context.input_nodes.len() == 1)
            .then(|| context.input_nodes.first().copied())
            .flatten(),
        "input_count":context.input_nodes.len(),
        "receipt_node":context.receipt_node,
        "group_index":context.group_index,
        "identifier_length":context.receipt.identifier.len(),
        "identifier_sha256":l2_workbench::sha256(&context.receipt.identifier),
        "identifier_preview":preview,
        "record_count":context.receipt.record_count,
        "group_complete":context.receipt.complete && !context.force_unresolved,
        "assembly_complete":context.receipt.complete && !context.force_unresolved,
        "sequence_base":context.receipt.sequence_base,
        "terminal_sequence":context.terminal_sequence,
        "completion_basis":completion_basis(context.terminal_sequence),
        "minimum_sequence":context.receipt.minimum_sequence,
        "maximum_sequence":context.receipt.maximum_sequence,
        "output_length":context.receipt.output_length,
        "output_sha256":context.receipt.output_sha256
    })
}

const fn completion_basis(terminal_sequence: Option<u64>) -> &'static str {
    if terminal_sequence.is_some() {
        "operator_terminal_sequence"
    } else {
        "observed_prefix_only"
    }
}
