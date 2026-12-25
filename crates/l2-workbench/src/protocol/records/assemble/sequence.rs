use super::super::{RecordAssemblyPart, RecordError, RecordGroupReceipt, RecordLimits};
use super::RecordReference;
use super::budget::{
    AssemblyPlanBudget, PhysicalPart, PreparedGroup, charge_report_bytes, checkpoint_plan_budget,
};

#[derive(Clone, Copy)]
pub(super) struct SequenceCompletion {
    pub(super) sequence_base: u64,
    pub(super) terminal_sequence: Option<u64>,
}

pub(super) fn prepare_group(
    identifier: &[u8],
    records: &[RecordReference<'_>],
    completion: SequenceCompletion,
    limits: RecordLimits,
    prior_output: usize,
    report_bytes: &mut usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<PreparedGroup, RecordError> {
    charge_report_bytes(report_bytes, identifier.len(), limits, plan_budget)?;
    let diagnostics = sequence_diagnostics(records, completion, limits, report_bytes, plan_budget)?;
    let mapping_bytes = std::mem::size_of::<RecordAssemblyPart>()
        .checked_mul(records.len())
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    charge_report_bytes(report_bytes, mapping_bytes, limits, plan_budget)?;
    charge_report_bytes(
        report_bytes,
        std::mem::size_of::<[u8; 32]>() * 2,
        limits,
        plan_budget,
    )?;
    let (layout, parts, output_length) =
        prepare_layout(records, limits, prior_output, plan_budget)?;
    let receipt = build_group_receipt(identifier, diagnostics, output_length, parts)?;
    Ok(PreparedGroup {
        receipt,
        layout,
        output_length,
    })
}

struct GroupDiagnostics {
    record_count: usize,
    sequence_base: u64,
    minimum_sequence: u64,
    maximum_sequence: u64,
    complete: bool,
    missing_sequence_count: u128,
    missing_sequences: Vec<u64>,
    issues: SequenceIssues,
}

fn sequence_bounds(records: &[RecordReference<'_>]) -> Result<(u64, u64), RecordError> {
    let minimum = records
        .first()
        .map(|record| record.record.sequence)
        .ok_or(RecordError::InvalidReport)?;
    let maximum = records
        .last()
        .map(|record| record.record.sequence)
        .ok_or(RecordError::InvalidReport)?;
    Ok((minimum, maximum))
}

fn sequence_diagnostics(
    records: &[RecordReference<'_>],
    completion: SequenceCompletion,
    limits: RecordLimits,
    report_bytes: &mut usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<GroupDiagnostics, RecordError> {
    let (minimum_sequence, maximum_sequence) = sequence_bounds(records)?;
    let issues = sequence_issues(records, completion, limits, report_bytes, plan_budget)?;
    let counts = MissingSequenceCounts {
        maximum_observed_sequence: maximum_sequence,
        unique_in_expected_range: issues.unique_in_expected_range,
    };
    let (missing_sequence_count, missing_sequences) = missing_sequences(
        records,
        completion,
        counts,
        report_bytes,
        limits,
        plan_budget,
    )?;
    let complete = completion.terminal_sequence.is_some()
        && issues.before_base_count == 0
        && issues.duplicate_count == 0
        && issues.after_terminal_count == 0
        && missing_sequence_count == 0;
    Ok(GroupDiagnostics {
        record_count: records.len(),
        sequence_base: completion.sequence_base,
        minimum_sequence,
        maximum_sequence,
        complete,
        missing_sequence_count,
        missing_sequences,
        issues,
    })
}

fn build_group_receipt(
    identifier: &[u8],
    diagnostics: GroupDiagnostics,
    output_length: usize,
    parts: Vec<RecordAssemblyPart>,
) -> Result<RecordGroupReceipt, RecordError> {
    let mut identifier_copy = Vec::new();
    identifier_copy
        .try_reserve_exact(identifier.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    identifier_copy.extend_from_slice(identifier);
    let issues = diagnostics.issues;
    Ok(RecordGroupReceipt {
        identifier: identifier_copy,
        record_count: diagnostics.record_count,
        sequence_base: diagnostics.sequence_base,
        minimum_sequence: diagnostics.minimum_sequence,
        maximum_sequence: diagnostics.maximum_sequence,
        complete: diagnostics.complete,
        missing_sequence_count: diagnostics.missing_sequence_count,
        omitted_missing_sequences: diagnostics
            .missing_sequence_count
            .saturating_sub(diagnostics.missing_sequences.len() as u128),
        missing_sequences: diagnostics.missing_sequences,
        omitted_duplicate_sequences: issues
            .duplicate_count
            .saturating_sub(issues.duplicates.len()),
        duplicate_sequences: issues.duplicates,
        omitted_sequences_before_base: issues
            .before_base_count
            .saturating_sub(issues.before_base.len()),
        sequences_before_base: issues.before_base,
        omitted_sequences_after_terminal: issues
            .after_terminal_count
            .saturating_sub(issues.after_terminal.len()),
        sequences_after_terminal: issues.after_terminal,
        output_length: Some(output_length),
        output_sha256: None,
        parts,
    })
}

struct SequenceIssues {
    unique_in_expected_range: u128,
    duplicates: Vec<u64>,
    duplicate_count: usize,
    before_base: Vec<u64>,
    before_base_count: usize,
    after_terminal: Vec<u64>,
    after_terminal_count: usize,
}

fn sequence_issues(
    records: &[RecordReference<'_>],
    completion: SequenceCompletion,
    limits: RecordLimits,
    report_bytes: &mut usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<SequenceIssues, RecordError> {
    let mut unique_in_expected_range = 0_u128;
    let mut duplicates = Vec::new();
    let mut duplicate_count = 0_usize;
    let mut before_base = Vec::new();
    let mut before_base_count = 0_usize;
    let mut after_terminal = Vec::new();
    let mut after_terminal_count = 0_usize;
    let mut previous = None;
    let mut last_duplicate = None;
    for record in records {
        checkpoint_plan_budget(plan_budget, std::mem::size_of::<RecordReference<'_>>())?;
        let sequence = record.record.sequence;
        let repeated = previous == Some(sequence);
        if repeated {
            // Count each duplicated value once even after its example is omitted
            if last_duplicate != Some(sequence) {
                duplicate_count = duplicate_count.saturating_add(1);
                retain_example(
                    &mut duplicates,
                    sequence,
                    limits.max_issue_examples,
                    report_bytes,
                    limits,
                    plan_budget,
                )?;
                last_duplicate = Some(sequence);
            }
        } else if sequence < completion.sequence_base {
            before_base_count = before_base_count.saturating_add(1);
            retain_example(
                &mut before_base,
                sequence,
                limits.max_issue_examples,
                report_bytes,
                limits,
                plan_budget,
            )?;
        } else if completion
            .terminal_sequence
            .is_some_and(|terminal| sequence > terminal)
        {
            after_terminal_count = after_terminal_count.saturating_add(1);
            retain_example(
                &mut after_terminal,
                sequence,
                limits.max_issue_examples,
                report_bytes,
                limits,
                plan_budget,
            )?;
        } else {
            unique_in_expected_range = unique_in_expected_range.saturating_add(1);
        }
        previous = Some(sequence);
    }

    Ok(SequenceIssues {
        unique_in_expected_range,
        duplicates,
        duplicate_count,
        before_base,
        before_base_count,
        after_terminal,
        after_terminal_count,
    })
}

#[derive(Clone, Copy)]
struct MissingSequenceCounts {
    maximum_observed_sequence: u64,
    unique_in_expected_range: u128,
}

fn missing_sequences(
    records: &[RecordReference<'_>],
    completion: SequenceCompletion,
    counts: MissingSequenceCounts,
    report_bytes: &mut usize,
    limits: RecordLimits,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<(u128, Vec<u64>), RecordError> {
    let expected_terminal = completion
        .terminal_sequence
        .unwrap_or(counts.maximum_observed_sequence);
    if expected_terminal < completion.sequence_base {
        return Ok((0, Vec::new()));
    }
    let expected_cardinality = u128::from(expected_terminal)
        .saturating_sub(u128::from(completion.sequence_base))
        .saturating_add(1);
    let missing_count = expected_cardinality.saturating_sub(counts.unique_in_expected_range);
    let maximum_examples = limits.max_issue_examples;
    let reserve_count = maximum_examples.min(usize::try_from(missing_count).unwrap_or(usize::MAX));
    let example_bytes = std::mem::size_of::<u64>()
        .checked_mul(reserve_count)
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    charge_report_bytes(report_bytes, example_bytes, limits, plan_budget)?;
    let mut examples = Vec::new();
    examples
        .try_reserve_exact(reserve_count)
        .map_err(|_| RecordError::AllocationFailed)?;

    // Walk expected values once and retain only bounded gap examples
    let mut next_expected = Some(completion.sequence_base);
    let mut previous_observed = None;
    for record in records {
        checkpoint_plan_budget(plan_budget, std::mem::size_of::<RecordReference<'_>>())?;
        let sequence = record.record.sequence;
        if sequence < completion.sequence_base
            || sequence > expected_terminal
            || previous_observed == Some(sequence)
        {
            previous_observed = Some(sequence);
            continue;
        }
        if let Some(expected) = next_expected {
            append_gap_examples(
                &mut examples,
                expected,
                sequence,
                false,
                maximum_examples,
                plan_budget,
            )?;
        }
        next_expected = sequence.checked_add(1);
        previous_observed = Some(sequence);
        if examples.len() == maximum_examples && missing_count > maximum_examples as u128 {
            break;
        }
    }
    if examples.len() < maximum_examples
        && let Some(expected) = next_expected.filter(|expected| *expected <= expected_terminal)
    {
        append_gap_examples(
            &mut examples,
            expected,
            expected_terminal,
            true,
            maximum_examples,
            plan_budget,
        )?;
    }
    Ok((missing_count, examples))
}

fn retain_example(
    examples: &mut Vec<u64>,
    value: u64,
    maximum: usize,
    report_bytes: &mut usize,
    limits: RecordLimits,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<(), RecordError> {
    if examples.len() < maximum {
        charge_report_bytes(
            report_bytes,
            std::mem::size_of::<u64>(),
            limits,
            plan_budget,
        )?;
        examples
            .try_reserve(1)
            .map_err(|_| RecordError::AllocationFailed)?;
        examples.push(value);
    }
    Ok(())
}

fn append_gap_examples(
    examples: &mut Vec<u64>,
    start: u64,
    end: u64,
    include_end: bool,
    maximum: usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget<'_>>,
) -> Result<(), RecordError> {
    let available = maximum.saturating_sub(examples.len());
    let gap = u128::from(end)
        .saturating_sub(u128::from(start))
        .saturating_add(u128::from(include_end));
    let retain = gap.min(available as u128);
    for delta in 0..retain {
        if delta.is_multiple_of(256) {
            checkpoint_plan_budget(plan_budget, 0)?;
        }
        if let Ok(delta) = u64::try_from(delta)
            && let Some(value) = start.checked_add(delta)
        {
            examples.push(value);
        }
    }
    Ok(())
}

fn prepare_layout(
    records: &[RecordReference<'_>],
    limits: RecordLimits,
    prior_output: usize,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<(Vec<PhysicalPart>, Vec<RecordAssemblyPart>, usize), RecordError> {
    let mut length = 0_usize;
    for record in records {
        checkpoint_plan_budget(plan_budget, std::mem::size_of::<RecordReference<'_>>())?;
        let payload_length = record
            .record
            .payload
            .end
            .checked_sub(record.record.payload.start)
            .ok_or(RecordError::InvalidReport)?;
        length = length
            .checked_add(payload_length)
            .ok_or(RecordError::OutputTooLarge {
                length: usize::MAX,
                maximum: limits.max_output_bytes,
            })?;
    }
    let aggregate = prior_output
        .checked_add(length)
        .ok_or(RecordError::OutputTooLarge {
            length: usize::MAX,
            maximum: limits.max_output_bytes,
        })?;
    if aggregate > limits.max_output_bytes {
        return Err(RecordError::OutputTooLarge {
            length: aggregate,
            maximum: limits.max_output_bytes,
        });
    }

    if let Some(budget) = plan_budget.as_deref_mut() {
        let layout_bytes = std::mem::size_of::<PhysicalPart>()
            .checked_mul(records.len())
            .ok_or(RecordError::PlanTooLarge {
                bytes: usize::MAX,
                maximum: budget.maximum,
            })?;
        budget.charge_workspace(layout_bytes)?;
    }
    let mut layout = Vec::new();
    layout
        .try_reserve_exact(records.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(records.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut output_offset = 0_usize;
    for record in records {
        checkpoint_plan_budget(plan_budget, std::mem::size_of::<RecordReference<'_>>())?;
        let payload_length = record.record.payload.end - record.record.payload.start;
        let output_end =
            output_offset
                .checked_add(payload_length)
                .ok_or(RecordError::OutputTooLarge {
                    length: usize::MAX,
                    maximum: limits.max_output_bytes,
                })?;
        layout.push(PhysicalPart {
            input_index: record.input_index,
            start: record.record.payload.start,
            end: record.record.payload.end,
        });
        parts.push(RecordAssemblyPart {
            input_index: record.input_index,
            record_index: record.record.index,
            sequence: record.record.sequence,
            input: record.record.payload,
            output: crate::protocol::ByteRange {
                start: output_offset,
                end: output_end,
            },
        });
        output_offset = output_end;
    }
    Ok((layout, parts, length))
}
