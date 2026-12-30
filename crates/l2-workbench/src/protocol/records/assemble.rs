mod budget;
mod indexed;

pub use indexed::RecordRunIndex;
mod sequence;
mod validation;

pub(super) use budget::{
    AssemblyPlanBudget, PhysicalPart, PreparedGroup, PreparedRecordGroups, RecordMetadataInput,
    finish_receipt_identity, materialize_layout,
};

use super::{
    ParsedRecord, RecordAssemblyInput, RecordAssemblyOutcome, RecordError, RecordGroupOutcome,
    RecordLimits, RecordParseReport, parse::validate_limits,
};
use budget::{charge_report_bytes, checkpoint_plan_budget, finish_receipt};
use sequence::{SequenceCompletion, prepare_group};
use std::collections::{BTreeMap, btree_map::Entry};
use validation::{validate_inputs, validate_metadata_inputs};

/// Group records by opaque identifier and materialize deterministic payload candidates
///
/// Only an explicit terminal sequence can establish complete object boundaries
///
/// # Errors
/// Rejects inconsistent reports, invalid limits, allocation failures, and output overflow
pub fn assemble_record_groups(
    bytes: &[u8],
    parsed: &RecordParseReport,
    limits: RecordLimits,
) -> Result<RecordAssemblyOutcome, RecordError> {
    assemble_record_groups_from_inputs(&[RecordAssemblyInput::new(bytes, parsed)], limits)
}

/// Group records globally across independently parsed inputs
///
/// Input order is preserved as provenance and breaks ties between repeated sequence values
/// while each parse report remains bound to its own complete source bytes
///
/// # Errors
/// Rejects inconsistent reports or layouts, aggregate limit violations, allocation failures,
/// and candidate output overflow
pub fn assemble_record_groups_from_inputs(
    inputs: &[RecordAssemblyInput<'_>],
    limits: RecordLimits,
) -> Result<RecordAssemblyOutcome, RecordError> {
    validate_limits(limits)?;
    let (input_length, sequence_base, terminal_sequence, report_bytes) =
        validate_inputs(inputs, limits)?;
    let mut metadata_inputs = Vec::new();
    metadata_inputs
        .try_reserve_exact(inputs.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    metadata_inputs.extend(inputs.iter().enumerate().map(|(input_index, input)| {
        RecordMetadataInput {
            input_index,
            input_length: input.bytes.len(),
            records: &input.report.records,
        }
    }));
    let prepared = prepare_record_groups_from_validated(
        &metadata_inputs,
        input_length,
        report_bytes,
        sequence_base,
        terminal_sequence,
        limits,
        None,
    )?;
    let mut groups = Vec::new();
    groups
        .try_reserve_exact(prepared.groups.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    for group in prepared.groups {
        let bytes = materialize_layout(inputs, &group.layout, group.output_length)?;
        let mut receipt = group.receipt;
        finish_receipt(&mut receipt, &bytes);
        groups.push(RecordGroupOutcome {
            receipt,
            candidate_bytes: bytes,
        });
    }
    Ok(RecordAssemblyOutcome {
        input_count: inputs.len(),
        input_length: prepared.input_length,
        output_bytes: prepared.output_bytes,
        terminal_sequence,
        report_bytes: prepared.report_bytes,
        groups,
    })
}

/// Build canonical sequence ordering, semantic receipts, and physical payload layouts
pub(super) fn prepare_record_groups(
    inputs: &[RecordMetadataInput<'_>],
    sequence_base: u64,
    terminal_sequence: Option<u64>,
    limits: RecordLimits,
    budget: &mut AssemblyPlanBudget,
) -> Result<PreparedRecordGroups, RecordError> {
    let (input_length, report_bytes) = validate_metadata_inputs(inputs, limits, Some(budget))?;
    prepare_record_groups_from_validated(
        inputs,
        input_length,
        report_bytes,
        sequence_base,
        terminal_sequence,
        limits,
        Some(budget),
    )
}

fn prepare_record_groups_from_validated(
    inputs: &[RecordMetadataInput<'_>],
    input_length: usize,
    mut report_bytes: usize,
    sequence_base: u64,
    terminal_sequence: Option<u64>,
    limits: RecordLimits,
    mut plan_budget: Option<&mut AssemblyPlanBudget>,
) -> Result<PreparedRecordGroups, RecordError> {
    let GroupedMetadataInputs {
        groups: grouped,
        workspace_bytes: grouping_workspace,
    } = group_metadata_inputs(inputs, limits, &mut plan_budget)?;
    let prepared_groups = prepare_groups(
        grouped,
        sequence_base,
        terminal_sequence,
        limits,
        &mut report_bytes,
        &mut plan_budget,
    );
    if let Some(budget) = plan_budget {
        budget.release_workspace(grouping_workspace);
    }
    let (groups, output_bytes) = prepared_groups?;
    Ok(PreparedRecordGroups {
        input_length,
        output_bytes,
        report_bytes,
        groups,
    })
}

struct GroupedMetadataInputs<'a> {
    groups: BTreeMap<&'a [u8], Vec<RecordReference<'a>>>,
    workspace_bytes: usize,
}

#[derive(Clone, Copy)]
struct RecordReference<'a> {
    input_index: usize,
    record: &'a ParsedRecord,
}

fn group_metadata_inputs<'a>(
    inputs: &'a [RecordMetadataInput<'a>],
    limits: RecordLimits,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<GroupedMetadataInputs<'a>, RecordError> {
    // Borrow identifier keys so grouping does not make another copy per record
    let mut grouped = BTreeMap::<&'a [u8], Vec<RecordReference<'a>>>::new();
    let mut workspace_bytes = 0_usize;
    for input in inputs {
        for record in input.records {
            checkpoint_plan_budget(plan_budget, record.identifier.len())?;
            let identifier = record.identifier.as_slice();
            let group_count = grouped.len();
            let reference_bytes = std::mem::size_of::<RecordReference<'_>>();
            match grouped.entry(identifier) {
                Entry::Occupied(entry) => {
                    if let Some(budget) = plan_budget.as_deref_mut() {
                        budget.charge_workspace(reference_bytes)?;
                    }
                    workspace_bytes = workspace_bytes.saturating_add(reference_bytes);
                    let group = entry.into_mut();
                    group
                        .try_reserve(1)
                        .map_err(|_| RecordError::AllocationFailed)?;
                    group.push(RecordReference {
                        input_index: input.input_index,
                        record,
                    });
                }
                Entry::Vacant(entry) => {
                    if group_count >= limits.max_groups {
                        return Err(RecordError::TooManyGroups {
                            count: group_count.saturating_add(1),
                            maximum: limits.max_groups,
                        });
                    }
                    let entry_bytes = std::mem::size_of::<&[u8]>()
                        .saturating_add(std::mem::size_of::<Vec<RecordReference<'_>>>())
                        .saturating_add(4_usize.saturating_mul(std::mem::size_of::<usize>()));
                    if let Some(budget) = plan_budget.as_deref_mut() {
                        let new_workspace = entry_bytes
                            .checked_add(reference_bytes)
                            .ok_or_else(|| budget.overflow_error())?;
                        budget.charge_workspace(new_workspace)?;
                    }
                    workspace_bytes = workspace_bytes
                        .saturating_add(entry_bytes)
                        .saturating_add(reference_bytes);
                    let mut references = Vec::new();
                    references
                        .try_reserve_exact(1)
                        .map_err(|_| RecordError::AllocationFailed)?;
                    references.push(RecordReference {
                        input_index: input.input_index,
                        record,
                    });
                    entry.insert(references);
                }
            }
        }
    }
    Ok(GroupedMetadataInputs {
        groups: grouped,
        workspace_bytes,
    })
}

fn prepare_groups(
    grouped: BTreeMap<&[u8], Vec<RecordReference<'_>>>,
    sequence_base: u64,
    terminal_sequence: Option<u64>,
    limits: RecordLimits,
    report_bytes: &mut usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<(Vec<PreparedGroup>, usize), RecordError> {
    let group_storage = std::mem::size_of::<RecordGroupOutcome>()
        .checked_mul(grouped.len())
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    charge_report_bytes(report_bytes, group_storage, limits, plan_budget)?;
    if let Some(budget) = plan_budget.as_deref_mut() {
        let prepared_group_bytes = std::mem::size_of::<PreparedGroup>()
            .checked_mul(grouped.len())
            .ok_or(RecordError::PlanTooLarge {
                bytes: usize::MAX,
                maximum: budget.maximum,
            })?;
        budget.charge_workspace(prepared_group_bytes)?;
    }

    let mut groups = Vec::new();
    groups
        .try_reserve_exact(grouped.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut total_output = 0_usize;
    let completion = SequenceCompletion {
        sequence_base,
        terminal_sequence,
    };
    for (identifier, mut records) in grouped {
        if plan_budget
            .as_ref()
            .is_some_and(|budget| budget.is_controlled())
        {
            let passes = usize::try_from(records.len().max(1).ilog2())
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let sort_work = records
                .len()
                .saturating_mul(passes)
                .saturating_mul(std::mem::size_of::<RecordReference<'_>>());
            checkpoint_plan_budget(plan_budget, sort_work)?;
        }
        // The standard sort finishes within the admitted record and workspace bounds
        // Explicit source order makes equal sequence handling reproducible
        records.sort_unstable_by_key(|record| {
            (
                record.record.sequence,
                record.input_index,
                record.record.index,
            )
        });
        checkpoint_plan_budget(plan_budget, 0)?;
        let group = prepare_group(
            identifier,
            &records,
            completion,
            limits,
            total_output,
            report_bytes,
            plan_budget,
        )?;
        total_output =
            total_output
                .checked_add(group.output_length)
                .ok_or(RecordError::OutputTooLarge {
                    length: usize::MAX,
                    maximum: limits.max_output_bytes,
                })?;
        groups.push(group);
    }
    Ok((groups, total_output))
}
