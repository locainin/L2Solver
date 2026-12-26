mod evaluate;
mod partition;

use super::super::RecordWorkBudget;
use super::super::{RecordError, RecordInput, RecordParseReport, RecordSchema};
use super::error::RecordDiscoveryError;
use super::model::{
    RecordDiscoveryLimits, RecordDiscoveryValidationBasis, RecordSchemaDiscoveryReport,
    RecordSchemaDiscoverySpace, RecordSchemaHypothesis,
};
use evaluate::{CandidateSearchInputs, evaluate_combinations};
use std::ops::ControlFlow;

pub(in crate::protocol::records) type RecordSchemaParseObserver<'observer> =
    dyn FnMut(
            &RecordSchemaHypothesis,
            &[RecordParseReport],
            &[RecordParseReport],
        ) -> ControlFlow<()>
        + 'observer;

/// Discover exact record layouts from caller-framed training and held-out messages
///
/// Each candidate describes a complete repeated-record list using caller-selected offsets and
/// count modes. The strict parser must consume every message. Discovery reports only parse
/// counts; assembly remains separate because these inputs have no capture or conversation context
/// Empty holdout input selects training-only validation, which the report identifies explicitly
///
/// # Errors
/// Rejects empty domains or training input, invalid limits, and aggregate resource excess
pub fn discover_record_schemas(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    space: &RecordSchemaDiscoverySpace,
    limits: RecordDiscoveryLimits,
) -> Result<RecordSchemaDiscoveryReport, RecordDiscoveryError> {
    space.validate()?;
    limits.validate()?;
    validate_messages(training_messages, held_out_messages, limits)?;
    let training_inputs = own_inputs(training_messages)?;
    let held_out_inputs = own_inputs(held_out_messages)?;
    let training_refs = input_refs(&training_inputs)?;
    let held_out_refs = input_refs(&held_out_inputs)?;
    discover_record_schemas_from_validated_inputs(
        &training_refs,
        &held_out_refs,
        space.candidate_count(),
        limits,
        |ordinal, _work| Ok(space.candidate_at(ordinal)),
        None,
        None,
    )
    .map(|(report, _)| report)
}

pub(in crate::protocol::records) fn discover_record_schemas_from_candidates_with_work<F>(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    candidate_combinations: Option<usize>,
    limits: RecordDiscoveryLimits,
    candidate_at: F,
    work: Option<&mut RecordWorkBudget>,
) -> Result<RecordSchemaDiscoveryReport, RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    discover_record_schemas_from_inputs_impl(
        training_inputs,
        held_out_inputs,
        candidate_combinations,
        limits,
        candidate_at,
        None,
        work,
    )
    .map(|(report, _)| report)
}

pub(in crate::protocol::records) fn discover_record_schemas_from_candidates_observed<F>(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    candidate_combinations: Option<usize>,
    limits: RecordDiscoveryLimits,
    candidate_at: F,
    work: Option<&mut RecordWorkBudget>,
    observer: &mut RecordSchemaParseObserver<'_>,
) -> Result<(RecordSchemaDiscoveryReport, bool), RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    discover_record_schemas_from_inputs_impl(
        training_inputs,
        held_out_inputs,
        candidate_combinations,
        limits,
        candidate_at,
        Some(observer),
        work,
    )
}

fn discover_record_schemas_from_inputs_impl<F>(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    candidate_combinations: Option<usize>,
    limits: RecordDiscoveryLimits,
    candidate_at: F,
    observer: Option<&mut RecordSchemaParseObserver<'_>>,
    work: Option<&mut RecordWorkBudget>,
) -> Result<(RecordSchemaDiscoveryReport, bool), RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    limits.validate()?;
    validate_inputs(training_inputs, held_out_inputs, limits)?;

    discover_record_schemas_from_validated_inputs(
        training_inputs,
        held_out_inputs,
        candidate_combinations,
        limits,
        candidate_at,
        observer,
        work,
    )
}

fn discover_record_schemas_from_validated_inputs<F>(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    candidate_combinations: Option<usize>,
    limits: RecordDiscoveryLimits,
    candidate_at: F,
    observer: Option<&mut RecordSchemaParseObserver<'_>>,
    mut work: Option<&mut RecordWorkBudget>,
) -> Result<(RecordSchemaDiscoveryReport, bool), RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    let validation_basis = if held_out_inputs.is_empty() {
        RecordDiscoveryValidationBasis::TrainingOnly
    } else {
        RecordDiscoveryValidationBasis::HeldOutMessages
    };
    let mut report = discovery_report(candidate_combinations, validation_basis);
    let stopped_by_observer = evaluate_combinations(
        &mut report,
        CandidateSearchInputs {
            training_inputs,
            held_out_inputs,
            limits,
            candidate_combinations,
        },
        candidate_at,
        observer,
        &mut work,
    )?;
    report.unexamined_combinations = candidate_combinations
        .map(|total| {
            total
                .checked_sub(report.examined_combinations)
                .ok_or(RecordDiscoveryError::InvalidLimits)
        })
        .transpose()?;
    report.search_exhaustive_within_plan = report.unexamined_combinations == Some(0)
        && !report.work_limit_reached
        && report.resource_limited_candidates == 0;
    report.report_details_complete = report.omitted_survivors == 0
        && report.omitted_falsification_examples == 0
        && !report.work_limit_reached
        && report.resource_limited_candidates == 0;
    Ok((report, stopped_by_observer))
}

pub(in crate::protocol::records) fn validate_messages(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordDiscoveryLimits,
) -> Result<(), RecordDiscoveryError> {
    validate_message_count(training_messages.len(), held_out_messages.len(), limits)?;
    validate_input_lengths(
        training_messages
            .iter()
            .chain(held_out_messages)
            .map(|message| message.len()),
        limits,
    )
}

pub(in crate::protocol::records) fn validate_inputs(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    limits: RecordDiscoveryLimits,
) -> Result<(), RecordDiscoveryError> {
    validate_message_count(training_inputs.len(), held_out_inputs.len(), limits)?;
    validate_input_lengths(
        training_inputs
            .iter()
            .chain(held_out_inputs)
            .map(|input| input.bytes().len()),
        limits,
    )
}

fn validate_message_count(
    training_count: usize,
    held_out_count: usize,
    limits: RecordDiscoveryLimits,
) -> Result<(), RecordDiscoveryError> {
    // One training message can support structural parsing; more messages add corroboration
    if training_count == 0 {
        return Err(RecordDiscoveryError::NoTrainingMessages {
            held_out: held_out_count,
        });
    }
    let message_count = training_count.checked_add(held_out_count).ok_or(
        RecordDiscoveryError::TooManyMessages {
            count: usize::MAX,
            maximum: limits.max_messages,
        },
    )?;
    if message_count > limits.max_messages {
        return Err(RecordDiscoveryError::TooManyMessages {
            count: message_count,
            maximum: limits.max_messages,
        });
    }
    if message_count > limits.record_limits.max_records {
        return Err(RecordDiscoveryError::RecordOperation(
            RecordError::TooManyRecords {
                count: u64::try_from(message_count).unwrap_or(u64::MAX),
                maximum: limits.record_limits.max_records,
            },
        ));
    }
    Ok(())
}

fn validate_input_lengths(
    lengths: impl Iterator<Item = usize>,
    limits: RecordDiscoveryLimits,
) -> Result<(), RecordDiscoveryError> {
    // One shared input ceiling applies across training and held-out messages
    let mut total_input_bytes = 0_usize;
    for input_length in lengths {
        total_input_bytes = total_input_bytes.checked_add(input_length).ok_or(
            RecordDiscoveryError::RecordOperation(RecordError::InputTooLarge {
                length: usize::MAX,
                maximum: limits.record_limits.max_input_bytes,
            }),
        )?;
        if input_length > limits.record_limits.max_input_bytes
            || total_input_bytes > limits.record_limits.max_input_bytes
        {
            return Err(RecordDiscoveryError::RecordOperation(
                RecordError::InputTooLarge {
                    length: total_input_bytes,
                    maximum: limits.record_limits.max_input_bytes,
                },
            ));
        }
    }
    Ok(())
}

const fn discovery_report(
    candidate_combinations: Option<usize>,
    validation_basis: RecordDiscoveryValidationBasis,
) -> RecordSchemaDiscoveryReport {
    RecordSchemaDiscoveryReport {
        validation_basis,
        candidate_combinations,
        examined_combinations: 0,
        unexamined_combinations: None,
        search_exhaustive_within_plan: false,
        report_details_complete: true,
        work_limit_reached: false,
        resource_limited_candidates: 0,
        surviving: Vec::new(),
        omitted_survivors: 0,
        falsifications: Vec::new(),
        falsified_count: 0,
        omitted_falsification_examples: 0,
    }
}

pub(in crate::protocol::records) fn collect_exact<T>(
    iter: impl ExactSizeIterator<Item = T>,
) -> Result<Vec<T>, RecordDiscoveryError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(iter.len())
        .map_err(|_| RecordDiscoveryError::RecordOperation(RecordError::AllocationFailed))?;
    values.extend(iter);
    Ok(values)
}

pub(in crate::protocol::records) fn own_inputs<'bytes>(
    messages: &[&'bytes [u8]],
) -> Result<Vec<RecordInput<'bytes>>, RecordDiscoveryError> {
    collect_exact(messages.iter().map(|message| RecordInput::new(message)))
}

pub(in crate::protocol::records) fn input_refs<'inputs, 'bytes>(
    inputs: &'inputs [RecordInput<'bytes>],
) -> Result<Vec<&'inputs RecordInput<'bytes>>, RecordDiscoveryError> {
    collect_exact(inputs.iter())
}
