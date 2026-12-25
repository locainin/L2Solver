use super::super::super::super::RecoveryExecutionError;
use super::super::super::{
    DecodedFrameOutput, aggregate_validator, charge_verification, check_cancelled, invalid_policy,
    operational, reserve_exact, reserve_executor_memory,
};
use super::super::checkpoint::{SchemaCacheRestoreContext, structural::StructuralWitness};
use super::super::record_inputs;
use super::observe::parse_single_input;
use super::types::{
    CandidateInspection, HypothesisEvaluation, HypothesisEvidence, ParseOutcome,
    RecordReportTotals, SchemaScreenContext, accepted_record_schema, reserve_schema_work,
    total_indexed_bytes,
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationOutcome, has_file_signature_match},
    protocol::{
        RecordAssemblyInput, RecordAssemblyOutcome, RecordParseReport, RecordSchemaHypothesis,
        RecordSchemaStrategy, RecordWorkBudget, assemble_record_groups_from_inputs,
    },
    recovery::RecoveryError,
};
use std::collections::{BTreeMap, HashMap};

pub(super) fn evaluate_hypothesis_with_accounting(
    context: &SchemaScreenContext<'_>,
    hypothesis: &RecordSchemaHypothesis,
    used_work: &mut usize,
    count_rejections: bool,
    capture_strategy: Option<RecordSchemaStrategy>,
) -> Result<HypothesisEvaluation, RecoveryExecutionError> {
    let mut parser_work = RecordWorkBudget::new(context.work_limit.saturating_sub(*used_work));
    let parsed = parse_hypothesis_frames(context, hypothesis, &mut parser_work, count_rejections);
    reserve_schema_work(used_work, parser_work.consumed(), context.work_limit)?;
    let parse_reports = match parsed? {
        ParseOutcome::Complete(reports) => reports,
        ParseOutcome::Contradicted => return Ok(HypothesisEvaluation::default()),
        ParseOutcome::WorkLimit => {
            return Ok(HypothesisEvaluation {
                pending: true,
                parser_omissions: 1,
                work_limited: true,
                ..HypothesisEvaluation::default()
            });
        }
        ParseOutcome::Omitted => {
            return Ok(HypothesisEvaluation {
                pending: true,
                parser_omissions: 1,
                ..HypothesisEvaluation::default()
            });
        }
    };
    let mut report_references = reserve_exact(
        parse_reports.len(),
        "record gate parse reference allocation failed",
    )?;
    report_references.extend(&parse_reports);
    let mut result = evaluate_hypothesis_reports(context, &report_references, used_work)?;
    if result.exact_artifact_matches > 0
        && let Some(strategy) = capture_strategy
    {
        let receipt = result
            .accepted_receipt
            .clone()
            .ok_or_else(|| invalid_policy("validated artifact has no record assembly receipt"))?;
        result.accepted_schema = Some(accepted_record_schema(
            context,
            hypothesis.schema.clone(),
            strategy,
            receipt,
            Some(&report_references),
        )?);
    }
    Ok(result)
}

pub(super) fn evaluate_hypothesis_reports(
    context: &SchemaScreenContext<'_>,
    parse_reports: &[&RecordParseReport],
    used_work: &mut usize,
) -> Result<HypothesisEvaluation, RecoveryExecutionError> {
    let assembly_work = assembly_work_bytes(parse_reports)?;
    if !reserve_schema_work(used_work, assembly_work, context.work_limit)? {
        return Ok(HypothesisEvaluation {
            pending: true,
            parser_omissions: 1,
            work_limited: true,
            ..HypothesisEvaluation::default()
        });
    }
    let Some(assembly) = assemble_hypothesis(context, parse_reports)? else {
        return Ok(HypothesisEvaluation {
            pending: true,
            ..HypothesisEvaluation::default()
        });
    };
    let mut result = inspect_assembly(context, &assembly, used_work)?;
    if result.exact_artifact_matches > 0 {
        result.evidence = HypothesisEvidence::ArtifactValidated;
        return Ok(result);
    }

    let variable_length_relation = has_variable_record_lengths(context, parse_reports)?;
    let sequence_conflict = has_sequence_conflicts(context, parse_reports, &assembly)?;
    let coherent_sequence_relation =
        !sequence_conflict && has_coherent_sequence_relation(context, &assembly)?;
    result.evidence = if variable_length_relation && sequence_conflict {
        HypothesisEvidence::VariableLengthWithSequenceConflict
    } else if variable_length_relation {
        HypothesisEvidence::VariableLength
    } else if sequence_conflict {
        HypothesisEvidence::SequenceConflict
    } else if coherent_sequence_relation {
        HypothesisEvidence::CoherentSequence
    } else {
        HypothesisEvidence::ParserOnly
    };
    result.pending |= result.evidence.is_underdetermined();
    Ok(result)
}

pub(super) fn parse_hypothesis_frames(
    context: &SchemaScreenContext<'_>,
    hypothesis: &RecordSchemaHypothesis,
    work: &mut RecordWorkBudget,
    count_rejections: bool,
) -> Result<ParseOutcome<Vec<RecordParseReport>>, RecoveryExecutionError> {
    let mut reports = reserve_exact(
        context.frame_indices.len(),
        "record gate parse report allocation failed",
    )?;
    let base_limits = context.limits.discovery.record_limits;
    let mut totals = RecordReportTotals::default();
    for &frame_index in context.frame_indices {
        check_cancelled(context.job)?;
        let input = context
            .inputs
            .get(frame_index)
            .ok_or_else(|| invalid_policy("record gate alternative input is missing"))?;
        // Enforce cumulative record and report-byte budgets across all frames in the group
        let mut frame_limits = base_limits;
        frame_limits.max_records = base_limits.max_records.saturating_sub(totals.records);
        frame_limits.max_report_bytes = base_limits
            .max_report_bytes
            .saturating_sub(totals.metadata_bytes);
        if frame_limits.max_records == 0 || frame_limits.max_report_bytes == 0 {
            return Ok(ParseOutcome::Omitted);
        }
        match parse_single_input(
            context,
            input,
            &hypothesis.schema,
            frame_limits,
            work,
            count_rejections,
        )? {
            ParseOutcome::Complete(parsed) => {
                if !totals.include(&parsed, base_limits) {
                    return Ok(ParseOutcome::Omitted);
                }
                reports.push(parsed);
            }
            ParseOutcome::WorkLimit => return Ok(ParseOutcome::WorkLimit),
            ParseOutcome::Omitted => return Ok(ParseOutcome::Omitted),
            ParseOutcome::Contradicted => return Ok(ParseOutcome::Contradicted),
        }
    }
    Ok(ParseOutcome::Complete(reports))
}

pub(in crate::workbench::recovery_executor::relational::record_gate) fn verify_checkpoint_schema(
    witness: &StructuralWitness,
    frames: &[DecodedFrameOutput],
    context: &mut SchemaCacheRestoreContext<'_, '_>,
) -> Result<(), RecoveryExecutionError> {
    let _workspace = reserve_executor_memory(
        context.memory,
        context.maximum_workspace_bytes,
        "structural verification admission failed",
    )?;
    let inputs = record_inputs(frames)?;
    let mut limits = context.schema_limits;
    let logical = context.maximum_workspace_bytes / 16;
    if logical == 0 {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    limits.discovery.record_limits.max_report_bytes =
        limits.discovery.record_limits.max_report_bytes.min(logical);
    limits.discovery.record_limits.max_output_bytes =
        limits.discovery.record_limits.max_output_bytes.min(logical);
    let full_input_bytes = total_indexed_bytes(frames, &witness.frame_indices)?;
    let parser_format = frames
        .first()
        .ok_or(RecoveryError::InvalidCheckpoint)?
        .parser_format;
    let screen_context = SchemaScreenContext {
        frames,
        inputs: &inputs,
        frame_indices: &witness.frame_indices,
        limits,
        parser_format,
        artifact_policy: context.artifact_policy,
        work_limit: context.work.remaining_verification_work_bytes(),
        job: context.job,
        structural_admission: None,
        full_input_bytes,
    };
    let hypothesis = RecordSchemaHypothesis {
        schema: witness.schema.clone(),
        training_message_count: 0,
        held_out_message_count: 0,
        training_record_count: 0,
        held_out_record_count: 0,
    };
    let mut used = 0;
    // Verification work is separate from the saved search's diagnostics and counters
    let result =
        evaluate_hypothesis_with_accounting(&screen_context, &hypothesis, &mut used, false, None);
    charge_verification(
        context.work,
        used,
        "structural verification work limit reached",
    )?;
    let result = result?;
    if !result.evidence.is_supported() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    Ok(())
}

fn assembly_work_bytes(
    parse_reports: &[&RecordParseReport],
) -> Result<usize, RecoveryExecutionError> {
    let mut metadata_bytes = 0_usize;
    let mut output_bytes = 0_usize;
    for report in parse_reports {
        metadata_bytes = metadata_bytes
            .checked_add(report.metadata_bytes())
            .ok_or_else(|| invalid_policy("record gate assembly metadata work overflowed"))?;
        for record in report.records() {
            output_bytes = output_bytes
                .checked_add(record.payload.end.saturating_sub(record.payload.start))
                .ok_or_else(|| invalid_policy("record gate assembly output work overflowed"))?;
        }
    }
    metadata_bytes
        .checked_add(
            output_bytes
                .checked_mul(2)
                .ok_or_else(|| invalid_policy("record gate assembly output work overflowed"))?,
        )
        .ok_or_else(|| invalid_policy("record gate assembly work overflowed"))
}

fn assemble_hypothesis(
    context: &SchemaScreenContext<'_>,
    parse_reports: &[&RecordParseReport],
) -> Result<Option<RecordAssemblyOutcome>, RecoveryExecutionError> {
    let mut inputs = reserve_exact(
        context.frame_indices.len(),
        "record gate assembly input allocation failed",
    )?;
    if parse_reports.len() != context.frame_indices.len() {
        return Err(invalid_policy(
            "record gate parser report count differs from inputs",
        ));
    }
    for (frame_index, parsed) in context.frame_indices.iter().zip(parse_reports) {
        let input = context
            .inputs
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("record gate assembly input is missing"))?;
        inputs.push(
            RecordAssemblyInput::from_input(input, parsed)
                .map_err(|source| operational("record gate input identity changed", source))?,
        );
    }
    Ok(assemble_record_groups_from_inputs(&inputs, context.limits.discovery.record_limits).ok())
}

fn inspect_assembly(
    context: &SchemaScreenContext<'_>,
    assembly: &RecordAssemblyOutcome,
    used_work: &mut usize,
) -> Result<HypothesisEvaluation, RecoveryExecutionError> {
    let mut result = HypothesisEvaluation::default();
    for group in assembly.report().groups {
        let inspection = inspect_candidate_bytes(group.candidate_bytes(), context, used_work)?;
        if inspection.exact_artifact_match && result.accepted_receipt.is_none() {
            let receipt = group.receipt();
            if receipt.output_length != Some(group.candidate_bytes().len())
                || receipt.output_sha256.is_none()
            {
                return Err(invalid_policy(
                    "validated artifact record receipt does not match its output",
                ));
            }
            result.accepted_receipt = Some(receipt.clone());
        }
        result.exact_artifact_matches = result
            .exact_artifact_matches
            .saturating_add(usize::from(inspection.exact_artifact_match));
        result.parser_omissions = result
            .parser_omissions
            .saturating_add(usize::from(inspection.parser_omission));
        result.work_limited |= inspection.work_limited.is_some();
        result.pending |= inspection.pending;
        if inspection.pending {
            break;
        }
    }
    Ok(result)
}

fn has_variable_record_lengths(
    context: &SchemaScreenContext<'_>,
    parse_reports: &[&RecordParseReport],
) -> Result<bool, RecoveryExecutionError> {
    let mut session_lengths = BTreeMap::<u64, (usize, usize)>::new();
    for (frame_index, parsed) in context.frame_indices.iter().zip(parse_reports) {
        let frame = context
            .frames
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("record gate alternative references a missing frame"))?;
        for record in parsed.records() {
            let record_length = record
                .record
                .end
                .checked_sub(record.record.start)
                .ok_or_else(|| invalid_policy("parsed record range is inverted"))?;
            let lengths = session_lengths
                .entry(frame.context.session)
                .or_insert((record_length, record_length));
            lengths.0 = lengths.0.min(record_length);
            lengths.1 = lengths.1.max(record_length);
        }
    }
    if session_lengths.len() < 2 {
        return Ok(false);
    }

    let mut common_length = None;
    for (minimum, maximum) in session_lengths.values() {
        if minimum != maximum || common_length.is_some_and(|length| length != *minimum) {
            return Ok(true);
        }
        common_length = Some(*minimum);
    }
    Ok(false)
}

fn frame_for_assembly_input<'a>(
    context: &'a SchemaScreenContext<'_>,
    input_index: usize,
) -> Result<&'a DecodedFrameOutput, RecoveryExecutionError> {
    let frame_index = context
        .frame_indices
        .get(input_index)
        .ok_or_else(|| invalid_policy("record gate assembly references a missing input"))?;
    context
        .frames
        .get(*frame_index)
        .ok_or_else(|| invalid_policy("record gate assembly references a missing frame"))
}

fn has_coherent_sequence_relation(
    context: &SchemaScreenContext<'_>,
    assembly: &RecordAssemblyOutcome,
) -> Result<bool, RecoveryExecutionError> {
    for group in assembly.report().groups {
        let receipt = group.receipt();
        if receipt.record_count < 2
            || receipt.minimum_sequence == receipt.maximum_sequence
            || receipt.parts.len() != receipt.record_count
        {
            continue;
        }
        let mut first_session = None;
        for part in &receipt.parts {
            let session = frame_for_assembly_input(context, part.input_index)?
                .context
                .session;
            if first_session.is_some_and(|first| first != session) {
                return Ok(true);
            }
            first_session.get_or_insert(session);
        }
    }
    Ok(false)
}

fn has_sequence_conflicts(
    context: &SchemaScreenContext<'_>,
    parse_reports: &[&RecordParseReport],
    assembly: &RecordAssemblyOutcome,
) -> Result<bool, RecoveryExecutionError> {
    for group in assembly.report().groups {
        let receipt = group.receipt();
        if receipt.missing_sequence_count > 0
            || !receipt.sequences_before_base.is_empty()
            || receipt.omitted_sequences_before_base > 0
            || !receipt.sequences_after_terminal.is_empty()
            || receipt.omitted_sequences_after_terminal > 0
            || receipt.parts.len() != receipt.record_count
        {
            return Ok(true);
        }
        let mut records_by_sequence = HashMap::<u64, &[u8]>::new();
        records_by_sequence
            .try_reserve(receipt.record_count)
            .map_err(|source| operational("record gate sequence map allocation failed", source))?;
        for part in &receipt.parts {
            let frame = frame_for_assembly_input(context, part.input_index)?;
            let parsed = parse_reports
                .get(part.input_index)
                .ok_or_else(|| invalid_policy("record gate parse report is missing"))?;
            let record = parsed.records().get(part.record_index).ok_or_else(|| {
                invalid_policy("record gate assembly references a missing record")
            })?;
            if record.sequence != part.sequence {
                return Err(invalid_policy(
                    "record gate assembly sequence differs from its parse report",
                ));
            }
            let record_bytes = frame
                .bytes
                .get(record.record.start..record.record.end)
                .ok_or_else(|| invalid_policy("parsed record range is outside its frame"))?;
            if let Some(previous) = records_by_sequence.insert(part.sequence, record_bytes)
                && previous != record_bytes
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(super) fn inspect_candidate_bytes(
    candidate_bytes: &[u8],
    context: &SchemaScreenContext<'_>,
    used_work: &mut usize,
) -> Result<CandidateInspection, RecoveryExecutionError> {
    if candidate_bytes.is_empty() {
        return Ok(CandidateInspection::default());
    }
    if !reserve_schema_work(used_work, candidate_bytes.len(), context.work_limit)? {
        return Ok(CandidateInspection::omitted(true));
    }
    if !has_file_signature_match(candidate_bytes) {
        return Ok(CandidateInspection::default());
    }
    if !reserve_schema_work(used_work, candidate_bytes.len(), context.work_limit)? {
        return Ok(CandidateInspection::omitted(true));
    }
    let remaining_after_input = context.work_limit.saturating_sub(*used_work);
    let Ok(validator) = aggregate_validator(
        context.artifact_policy,
        candidate_bytes.len(),
        remaining_after_input,
    ) else {
        return Ok(CandidateInspection::omitted(remaining_after_input == 0));
    };
    let mut expansion_remaining = remaining_after_input;
    let validation = if context.parser_format == ArtifactValidationFormat::Zip {
        validator.validate_as_with_zip_budget(
            context.parser_format,
            candidate_bytes,
            &mut expansion_remaining,
        )
    } else {
        validator.validate_as(context.parser_format, candidate_bytes)
    };
    let expansion_work = remaining_after_input.saturating_sub(expansion_remaining);
    if !reserve_schema_work(used_work, expansion_work, context.work_limit)? {
        return Ok(CandidateInspection::omitted(true));
    }
    match validation {
        ArtifactValidationOutcome::Validated { range, .. }
            if range.offset == 0 && range.length == candidate_bytes.len() =>
        {
            Ok(CandidateInspection {
                exact_artifact_match: true,
                ..CandidateInspection::default()
            })
        }
        ArtifactValidationOutcome::Omitted { .. } => Ok(CandidateInspection::omitted(true)),
        _ => Ok(CandidateInspection::default()),
    }
}
