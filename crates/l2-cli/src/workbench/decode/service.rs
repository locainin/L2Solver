//! Reusable in-process service for explicit byte derivation stages

mod staging;

use super::super::file_signatures;
use l2_workbench::{
    derivation::{self, DerivationLimits},
    evidence::{Case, Edge, EvidenceStatus},
};
use serde::Serialize;
use staging::{DecodeBudgets, StagedExecution, StagedItem, preflight_inputs, stage_items};
use std::error::Error;

// Candidate results and earlier collection omissions describe separate facts
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Completeness of all selected derivations and constraints
pub enum DecodeStageCompleteness {
    /// Every selected derivation and its constraints completed
    Complete,
    /// At least one selected candidate failed or did not satisfy its constraints
    Incomplete {
        /// Candidates with a failed derivation
        failed_items: usize,
        /// Completed candidates with at least one unsatisfied constraint
        rejected_items: usize,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Whether the input case already recorded collection omissions
pub enum DecodeOmissionState {
    /// The case collection is complete
    None,
    /// The case was already incomplete before this stage
    ExistingCollectionOmissions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Result of processing one selected node
pub enum DecodeItemState {
    /// Derivation and every explicit constraint completed
    Completed,
    /// Derivation completed but at least one constraint was not satisfied
    Rejected,
    /// The derivation could not complete
    Failed,
}

// Created node ids let later stages link results without reading case JSON
#[derive(Clone, Debug, Eq, PartialEq)]
/// Nodes recorded for one selected input
pub struct DecodeCreatedNodes {
    /// Input node used for this derivation
    pub input_node: u64,
    /// Receipt node containing the derivation report
    pub receipt_node: u64,
    /// Output node containing the last successful or fallback bytes
    pub output_node: u64,
    /// Related signature nodes created from the output
    pub related_nodes: Vec<u64>,
    /// Typed result for this selected input
    pub state: DecodeItemState,
    /// Work bytes actually charged by the canonical derivation engine
    pub work_bytes: usize,
    /// Whether an operation stopped at its explicit derivation work ceiling
    pub work_budget_exhausted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Created nodes and completion state for one service call
pub struct DecodeOutcome {
    /// Per-input node ids in selected-input order
    pub created_nodes: Vec<DecodeCreatedNodes>,
    /// Whether every candidate completed its derivation and constraints
    pub completeness: DecodeStageCompleteness,
    /// Whether the case carried prior collection omissions
    pub omissions: DecodeOmissionState,
}

impl DecodeOutcome {
    /// Return true when every derivation and the input collection are complete
    pub const fn is_complete(&self) -> bool {
        matches!(self.completeness, DecodeStageCompleteness::Complete)
            && matches!(self.omissions, DecodeOmissionState::None)
    }
}

/// Detached results from one recipe application, before evidence nodes are committed
pub(in crate::workbench) struct PreparedRecipe {
    recipe: derivation::Recipe,
    staged_items: Vec<StagedItem>,
    completeness: DecodeStageCompleteness,
    omissions: DecodeOmissionState,
}

#[derive(Clone, Copy)]
pub(in crate::workbench) struct PreparedItemSummary {
    pub(in crate::workbench) state: DecodeItemState,
    pub(in crate::workbench) work_bytes: usize,
    pub(in crate::workbench) work_budget_exhausted: bool,
    pub(in crate::workbench) output_limit_exceeded: Option<usize>,
}

impl PreparedRecipe {
    pub(in crate::workbench) fn item(&self, index: usize) -> Option<PreparedItemSummary> {
        self.staged_items
            .get(index)
            .map(|item| PreparedItemSummary {
                state: item_state(item),
                work_bytes: item.work_bytes,
                work_budget_exhausted: item.work_budget_exhausted,
                output_limit_exceeded: item.output_limit_exceeded,
            })
    }
}

/// Explicit aggregate limits applied to one decode batch
#[derive(Clone, Copy, Serialize, serde::Deserialize)]
pub struct DecodeBatchLimits {
    #[serde(rename = "max_items")]
    /// Maximum selected input count
    pub items: usize,
    #[serde(rename = "max_total_input_bytes")]
    /// Maximum bytes across all selected inputs
    pub total_input_bytes: usize,
    #[serde(rename = "max_total_work_bytes")]
    /// Maximum derivation work across the batch
    pub total_work_bytes: usize,
    #[serde(rename = "max_total_output_bytes")]
    /// Maximum retained output bytes across the batch
    pub total_output_bytes: usize,
    #[serde(rename = "max_total_report_bytes")]
    /// Maximum serialized receipt bytes across the batch
    pub total_report_bytes: usize,
}

/// Apply one explicit recipe to selected retained byte nodes
///
/// # Errors
/// Returns an error when selected inputs, runtime limits, report budgets, or case quotas fail
pub fn apply_recipe(
    case: &mut Case,
    selected_nodes: &[u64],
    recipe: &derivation::Recipe,
    limits: DerivationLimits,
    batch_limits: DecodeBatchLimits,
) -> Result<DecodeOutcome, Box<dyn Error>> {
    let prepared = prepare_recipe(case, selected_nodes, recipe, limits, batch_limits)?;
    commit_prepared_recipe(case, prepared)
}

/// Prepare one exact recipe without cloning or changing the retained Case
pub(in crate::workbench) fn prepare_recipe(
    case: &Case,
    selected_nodes: &[u64],
    recipe: &derivation::Recipe,
    limits: DerivationLimits,
    batch_limits: DecodeBatchLimits,
) -> Result<PreparedRecipe, Box<dyn Error>> {
    if selected_nodes.len() > batch_limits.items {
        return Err(format!(
            "decode has {} selected inputs; maximum is {}",
            selected_nodes.len(),
            batch_limits.items
        )
        .into());
    }
    // Resolve all retained inputs before running any recipe step
    let selected_inputs = preflight_inputs(case, selected_nodes, batch_limits)?;
    let budgets = DecodeBudgets {
        per_item: limits,
        batch: batch_limits,
        continue_after_item_error: selected_nodes.len() > 1,
    };
    // Derivation reports decide candidate status without duplicating transform logic
    let staged_items = stage_items(&selected_inputs, recipe, case, budgets)?;
    let failed_items = staged_items
        .iter()
        .filter(|item| item.execution != StagedExecution::Completed)
        .count();
    let rejected_items = staged_items
        .iter()
        .filter(|item| item.execution == StagedExecution::Completed && !item.constraints_satisfied)
        .count();
    let completeness = if failed_items == 0 && rejected_items == 0 {
        DecodeStageCompleteness::Complete
    } else {
        DecodeStageCompleteness::Incomplete {
            failed_items,
            rejected_items,
        }
    };
    let omissions = if case.collection_complete() {
        DecodeOmissionState::None
    } else {
        DecodeOmissionState::ExistingCollectionOmissions
    };
    drop(selected_inputs);

    Ok(PreparedRecipe {
        recipe: recipe.clone(),
        staged_items,
        completeness,
        omissions,
    })
}

/// Commit a prepared recipe to one Case after its work budget is accepted
pub(in crate::workbench) fn commit_prepared_recipe(
    case: &mut Case,
    prepared: PreparedRecipe,
) -> Result<DecodeOutcome, Box<dyn Error>> {
    case.transaction(|case| {
        let created_nodes = record_items(case, prepared.staged_items, &prepared.recipe)?;
        case.add_limitation(decode_limitation(&prepared.recipe))?;
        Ok(DecodeOutcome {
            created_nodes,
            completeness: prepared.completeness,
            omissions: prepared.omissions,
        })
    })
}

const fn item_state(item: &StagedItem) -> DecodeItemState {
    if !matches!(item.execution, StagedExecution::Completed) {
        DecodeItemState::Failed
    } else if !item.constraints_satisfied {
        DecodeItemState::Rejected
    } else {
        DecodeItemState::Completed
    }
}

fn record_items(
    case: &mut Case,
    items: Vec<StagedItem>,
    recipe: &derivation::Recipe,
) -> Result<Vec<DecodeCreatedNodes>, Box<dyn Error>> {
    let mut created_nodes = Vec::new();
    created_nodes
        .try_reserve_exact(items.len())
        .map_err(|_| "decode created-node allocation failed")?;
    for (item_index, item) in items.into_iter().enumerate() {
        created_nodes.push(record_item(case, item_index, item, recipe)?);
    }
    Ok(created_nodes)
}

fn record_item(
    case: &mut Case,
    item_index: usize,
    item: StagedItem,
    recipe: &derivation::Recipe,
) -> Result<DecodeCreatedNodes, Box<dyn Error>> {
    let state = item_state(&item);
    let completed = item.execution == StagedExecution::Completed;
    let execution_error = item.execution == StagedExecution::ExecutionError;
    let input_node = item.input_node;
    let receipt_node = case.add_bytes_node(
        "decoding_receipt",
        &item.receipt,
        Vec::new(),
        serde_json::json!({
            "representation":"json_blob",
            "item_index":item_index,
            "operation_completed":completed,
            "constraints_satisfied":item.constraints_satisfied
        }),
    )?;
    let output_node = case.add_bytes_node(
        "decoding_output",
        &item.output,
        Vec::new(),
        serde_json::json!({
            "item_index":item_index,
            "operation_completed":completed,
            "constraints_satisfied":item.constraints_satisfied,
            "external_acceptance":"not_tested"
        }),
    )?;
    // Keep signature observations in the returned node list
    let related_nodes = record_signatures(case, output_node, &item.output)?;
    let status = item_status(
        completed,
        item.constraints_satisfied,
        recipe.constraints.is_empty(),
    );
    case.add_edge(Edge {
        from: item.input_node,
        to: receipt_node,
        relation: "tested_by".to_owned(),
        status,
        reason: if execution_error {
            "The recipe could not be resolved or run for this selected input; the receipt records the error".to_owned()
        } else {
            "Explicit operations and checks were run on these retained input bytes".to_owned()
        },
    })?;
    case.add_edge(Edge {
        from: receipt_node,
        to: output_node,
        relation: "produced".to_owned(),
        status,
        reason: if execution_error {
            "The original selected bytes are retained as fallback output because the recipe could not run".to_owned()
        } else {
            "Output is the last successful step result; failed or skipped steps remain in the receipt".to_owned()
        },
    })?;
    for provider_node in item.operand_nodes {
        case.add_edge(Edge {
            from: provider_node,
            to: receipt_node,
            relation: "supplied_operand".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "A checked byte range from this retained node supplied a recipe operand"
                .to_owned(),
        })?;
    }
    Ok(DecodeCreatedNodes {
        input_node,
        receipt_node,
        output_node,
        related_nodes,
        state,
        work_bytes: item.work_bytes,
        work_budget_exhausted: item.work_budget_exhausted,
    })
}

fn record_signatures(
    case: &mut Case,
    output_node: u64,
    output: &[u8],
) -> Result<Vec<u64>, Box<dyn Error>> {
    let start = case.nodes().len();
    file_signatures::add(case, output_node, output)?;
    let count = case.nodes().len() - start;
    let mut related_nodes = Vec::new();
    related_nodes
        .try_reserve_exact(count)
        .map_err(|_| "decode related-node allocation failed")?;
    related_nodes.extend(case.nodes().iter().skip(start).map(|node| node.id));
    Ok(related_nodes)
}

const fn item_status(
    completed: bool,
    constraints_satisfied: bool,
    no_constraints: bool,
) -> EvidenceStatus {
    if !completed {
        EvidenceStatus::Unresolved
    } else if !constraints_satisfied {
        EvidenceStatus::ConstraintFailed
    } else if no_constraints {
        EvidenceStatus::Observed
    } else {
        EvidenceStatus::ConstraintSatisfied
    }
}

fn decode_limitation(recipe: &derivation::Recipe) -> &'static str {
    let has_authenticated_operation = recipe
        .steps
        .iter()
        .any(|operation| matches!(operation, derivation::Operation::AesGcmDecrypt { .. }));
    let has_authenticated_constraint = recipe
        .constraints
        .iter()
        .any(|constraint| matches!(constraint, derivation::Constraint::AesGcm { .. }));
    match (has_authenticated_operation, has_authenticated_constraint) {
        (true, true) => {
            "Explicit AES-GCM decryption operation and constraint results apply only to their supplied key, nonce, and associated data; each receipt records both statuses. Source authenticity and external credential acceptance are not established"
        }
        (true, false) => {
            "An explicit AES-GCM decryption operation releases plaintext only after authentication under its supplied key, nonce, and associated data; each receipt records its status. Source authenticity and external credential acceptance are not established"
        }
        (false, true) => {
            "An explicit AES-GCM constraint, when evaluated, checks authenticated decryption only under its supplied key, nonce, and associated data; each receipt records its status. Source authenticity and external credential acceptance are not established"
        }
        (false, false) => {
            "No authenticated-decryption operation or constraint was supplied; source authenticity and external credential acceptance are not established"
        }
    }
}
