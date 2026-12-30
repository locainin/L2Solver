use super::super::super::selected;
use super::DecodeBatchLimits;
use l2_workbench::{
    derivation::{
        self, ConstraintReport, ConstraintStatus, DerivationLimits, DerivationReport,
        DerivationStatus, StepFailure, StepReport, StepStatus,
    },
    evidence::Case,
};
use serde::Serialize;
use std::error::Error;

pub(super) struct StagedItem {
    pub(super) input_node: u64,
    pub(super) output: Vec<u8>,
    pub(super) receipt: Vec<u8>,
    pub(super) execution: StagedExecution,
    pub(super) constraints_satisfied: bool,
    pub(super) operand_nodes: Vec<u64>,
    pub(super) work_bytes: usize,
    pub(super) work_budget_exhausted: bool,
    pub(super) output_limit_exceeded: Option<usize>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum StagedExecution {
    Completed,
    Failed,
    ExecutionError,
}

#[derive(Clone, Copy)]
pub(super) struct DecodeBudgets {
    pub(super) per_item: DerivationLimits,
    pub(super) batch: DecodeBatchLimits,
    pub(super) continue_after_item_error: bool,
}

#[derive(Default)]
struct BatchUsage {
    work: usize,
    output: usize,
    report: usize,
}

#[derive(Serialize)]
struct DecodeReceipt<'a> {
    input_node: u64,
    item_index: usize,
    status: ReceiptStatus<'a>,
    input_length: usize,
    input_sha256: &'a str,
    output_length: usize,
    output_sha256: &'a str,
    steps: &'a [StepReport],
    constraints: &'a [ConstraintReport],
    intermediate_bytes: usize,
    work_bytes: usize,
    limits: DerivationLimits,
    batch_limits: DecodeBatchLimits,
    external_acceptance: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_error: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ReceiptStatus<'a> {
    Derivation(&'a DerivationStatus),
    Failed(ItemFailureStatus),
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ItemFailureStatus {
    Failed,
}

pub(super) type SelectedInput<'a> = (u64, &'a [u8]);

pub(super) fn preflight_inputs<'a>(
    case: &'a Case,
    selected_nodes: &[u64],
    limits: DecodeBatchLimits,
) -> Result<Vec<SelectedInput<'a>>, Box<dyn Error>> {
    // Resolve every input and total its bytes before staging any evidence changes
    let mut selected_inputs = Vec::new();
    selected_inputs
        .try_reserve_exact(selected_nodes.len())
        .map_err(|_| "decode input selection allocation failed")?;
    let mut total_input_bytes = 0_usize;
    for input_node in selected_nodes {
        let (_, bytes) = selected::bytes(case, *input_node)?;
        total_input_bytes = total_input_bytes
            .checked_add(bytes.len())
            .ok_or("aggregate decode input byte count overflowed")?;
        if total_input_bytes > limits.total_input_bytes {
            return Err(format!(
                "selected inputs contain {total_input_bytes} bytes; aggregate maximum is {}",
                limits.total_input_bytes
            )
            .into());
        }
        selected_inputs.push((*input_node, bytes));
    }
    Ok(selected_inputs)
}

pub(super) fn stage_items(
    selected_inputs: &[(u64, &[u8])],
    recipe: &derivation::Recipe,
    case: &Case,
    budgets: DecodeBudgets,
) -> Result<Vec<StagedItem>, Box<dyn Error>> {
    let mut staged_items = Vec::new();
    staged_items
        .try_reserve_exact(selected_inputs.len())
        .map_err(|_| "decode item allocation failed")?;
    let mut usage = BatchUsage::default();
    for (item_index, (input_node, input_bytes)) in selected_inputs.iter().enumerate() {
        staged_items.push(stage_item(
            item_index,
            *input_node,
            input_bytes,
            recipe,
            case,
            budgets,
            &mut usage,
        )?);
    }
    Ok(staged_items)
}

fn stage_item(
    item_index: usize,
    input_node: u64,
    input_bytes: &[u8],
    recipe: &derivation::Recipe,
    case: &Case,
    budgets: DecodeBudgets,
    usage: &mut BatchUsage,
) -> Result<StagedItem, Box<dyn Error>> {
    let remaining_work = budgets
        .batch
        .total_work_bytes
        .checked_sub(usage.work)
        .ok_or("aggregate decode work byte count exceeded its limit")?;
    let mut limits = budgets.per_item;
    // A one-byte allowance permits empty-work recipes after the aggregate is spent
    limits.max_work_bytes = limits.max_work_bytes.min(remaining_work.max(1));
    match derivation::run_with_selected_input(input_node, recipe, case, limits) {
        Ok(report) => stage_report(item_index, input_node, report, limits, budgets.batch, usage),
        Err(error) if budgets.continue_after_item_error => stage_error(
            item_index,
            input_node,
            input_bytes,
            error,
            limits,
            budgets.batch,
            usage,
        ),
        Err(error) => Err(error.into()),
    }
}

fn stage_report(
    item_index: usize,
    input_node: u64,
    report: DerivationReport,
    limits: DerivationLimits,
    batch_limits: DecodeBatchLimits,
    usage: &mut BatchUsage,
) -> Result<StagedItem, Box<dyn Error>> {
    usage.work = add_usage(
        usage.work,
        report.work_bytes,
        batch_limits.total_work_bytes,
        "derivation work",
    )?;
    let output_length = report.output.len();
    usage.output = add_usage(
        usage.output,
        output_length,
        batch_limits.total_output_bytes,
        "derivation outputs",
    )?;
    let execution = match report.status {
        DerivationStatus::Completed => StagedExecution::Completed,
        DerivationStatus::Failed { .. } => StagedExecution::Failed,
    };
    let work_budget_exhausted = report.steps.iter().any(|step| {
        matches!(
            step.status,
            StepStatus::Failed {
                error: StepFailure::WorkBudgetExceeded { .. }
            }
        )
    });
    let output_limit_exceeded = report.steps.iter().find_map(|step| match &step.status {
        StepStatus::Failed {
            error: StepFailure::OutputLimitExceeded { limit },
        } => Some(*limit),
        _ => None,
    });
    let work_bytes = report.work_bytes;
    // An empty constraint list must not certify retained fallback bytes
    let constraints_satisfied = execution == StagedExecution::Completed
        && report
            .constraints
            .iter()
            .all(|constraint| constraint.status == ConstraintStatus::Satisfied);
    let operand_nodes = report_operand_nodes(&report)?;
    let receipt_data = DecodeReceipt {
        input_node,
        item_index,
        status: ReceiptStatus::Derivation(&report.status),
        input_length: report.input_length,
        input_sha256: &report.input_sha256,
        output_length,
        output_sha256: &report.output_sha256,
        steps: &report.steps,
        constraints: &report.constraints,
        intermediate_bytes: report.intermediate_bytes,
        work_bytes: report.work_bytes,
        limits,
        batch_limits,
        external_acceptance: "not_tested",
        execution_error: None,
    };
    let receipt = encode_receipt(&receipt_data, remaining_report_budget(batch_limits, usage)?)?;
    usage.report = add_usage(
        usage.report,
        receipt.len(),
        batch_limits.total_report_bytes,
        "serialized receipts",
    )?;
    Ok(StagedItem {
        input_node,
        output: report.output,
        receipt,
        execution,
        constraints_satisfied,
        operand_nodes,
        work_bytes,
        work_budget_exhausted,
        output_limit_exceeded,
    })
}

fn stage_error(
    item_index: usize,
    input_node: u64,
    input_bytes: &[u8],
    error: derivation::DerivationError,
    limits: DerivationLimits,
    batch_limits: DecodeBatchLimits,
    usage: &mut BatchUsage,
) -> Result<StagedItem, Box<dyn Error>> {
    let mut fallback = Vec::new();
    fallback
        .try_reserve_exact(input_bytes.len())
        .map_err(|_| "decode fallback output allocation failed")?;
    fallback.extend_from_slice(input_bytes);
    usage.output = add_usage(
        usage.output,
        fallback.len(),
        batch_limits.total_output_bytes,
        "derivation outputs",
    )?;
    let input_sha256 = l2_workbench::sha256(input_bytes);
    let error_text = error.to_string();
    let receipt_data = DecodeReceipt {
        input_node,
        item_index,
        status: ReceiptStatus::Failed(ItemFailureStatus::Failed),
        input_length: input_bytes.len(),
        input_sha256: &input_sha256,
        output_length: fallback.len(),
        output_sha256: &input_sha256,
        steps: &[],
        constraints: &[],
        intermediate_bytes: 0,
        work_bytes: 0,
        limits,
        batch_limits,
        external_acceptance: "not_tested",
        execution_error: Some(&error_text),
    };
    let receipt = encode_receipt(&receipt_data, remaining_report_budget(batch_limits, usage)?)?;
    usage.report = add_usage(
        usage.report,
        receipt.len(),
        batch_limits.total_report_bytes,
        "serialized receipts",
    )?;
    Ok(StagedItem {
        input_node,
        output: fallback,
        receipt,
        execution: StagedExecution::ExecutionError,
        constraints_satisfied: false,
        operand_nodes: Vec::new(),
        work_bytes: 0,
        work_budget_exhausted: false,
        output_limit_exceeded: None,
    })
}

fn remaining_report_budget(
    limits: DecodeBatchLimits,
    usage: &BatchUsage,
) -> Result<usize, Box<dyn Error>> {
    limits
        .total_report_bytes
        .checked_sub(usage.report)
        .ok_or_else(|| "aggregate decode report byte count exceeded its limit".into())
}

fn add_usage(
    current: usize,
    additional: usize,
    maximum: usize,
    label: &str,
) -> Result<usize, Box<dyn Error>> {
    let total = current
        .checked_add(additional)
        .ok_or_else(|| format!("aggregate {label} byte count overflowed"))?;
    if total > maximum {
        return Err(format!("{label} exceed aggregate maximum of {maximum} bytes").into());
    }
    Ok(total)
}

fn encode_receipt(receipt: &DecodeReceipt<'_>, limit: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut storage = crate::io_writers::FallibleVecWriter::new("decode receipt allocation failed");
    let mut writer = crate::output::BoundedWriter::named(&mut storage, limit, "decode receipt");
    serde_json::to_writer(&mut writer, receipt)?;
    Ok(storage.into_vec())
}

fn report_operand_nodes(report: &DerivationReport) -> Result<Vec<u64>, Box<dyn Error>> {
    let provenance_count = report
        .steps
        .iter()
        .flat_map(|step| &step.operand_provenance)
        .chain(
            report
                .constraints
                .iter()
                .flat_map(|constraint| &constraint.operand_provenance),
        )
        .count();
    let mut result = Vec::new();
    result
        .try_reserve_exact(provenance_count)
        .map_err(|_| "decode operand edge allocation failed")?;
    result.extend(
        report
            .steps
            .iter()
            .flat_map(|step| &step.operand_provenance)
            .chain(
                report
                    .constraints
                    .iter()
                    .flat_map(|constraint| &constraint.operand_provenance),
            )
            .map(|operand| operand.provider_node),
    );
    result.sort_unstable();
    result.dedup();
    Ok(result)
}
