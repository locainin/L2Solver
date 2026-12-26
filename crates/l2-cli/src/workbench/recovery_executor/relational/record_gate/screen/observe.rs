use super::super::super::super::RecoveryExecutionError;
use super::super::super::{check_cancelled, invalid_policy, operational, reserve_exact};
use super::header_plan::capture_header_model;
use super::plan_eval::capture_structural_witness;
use super::types::{
    HypothesisEvaluation, ParseOutcome, RecordReportTotals, SchemaAlternativeEvaluation,
    SchemaScreenContext, SurvivingSchemaInputs, accepted_record_schema, reserve_schema_work,
};
use super::verify::evaluate_hypothesis_reports;
use l2_workbench::{
    job::Counter,
    protocol::{
        RecordError, RecordInput, RecordLimits, RecordParseReport, RecordSchema,
        RecordSchemaHypothesis, RecordSchemaStrategy, RecordWorkBudget,
    },
};
use std::{borrow::Cow, collections::HashMap, ops::ControlFlow};

pub(in crate::workbench::recovery_executor::relational::record_gate) fn observe_surviving_schema(
    context: &SchemaScreenContext<'_>,
    strategy: RecordSchemaStrategy,
    hypothesis: &RecordSchemaHypothesis,
    inputs: &SurvivingSchemaInputs<'_>,
    observer_work: &mut usize,
    evaluation: &mut SchemaAlternativeEvaluation,
) -> Result<ControlFlow<()>, RecoveryExecutionError> {
    check_cancelled(context.job)?;
    let before_work = *observer_work;
    let mut parser_work = RecordWorkBudget::new(context.work_limit.saturating_sub(before_work));
    let completed = complete_application_reports(context, hypothesis, inputs, &mut parser_work);
    reserve_schema_work(observer_work, parser_work.consumed(), context.work_limit)?;
    let completed_reports = match completed? {
        ParseOutcome::Complete(reports) => reports,
        ParseOutcome::Contradicted => {
            finish_observer_work(evaluation, *observer_work, before_work);
            return Ok(ControlFlow::Continue(()));
        }
        ParseOutcome::WorkLimit => {
            evaluation.pending = true;
            evaluation.work_limited = true;
            finish_observer_work(evaluation, *observer_work, before_work);
            return Ok(ControlFlow::Break(()));
        }
        ParseOutcome::Omitted => {
            evaluation.pending = true;
            finish_observer_work(evaluation, *observer_work, before_work);
            return Ok(ControlFlow::Continue(()));
        }
    };
    if strategy == RecordSchemaStrategy::FixedLayout
        && let Some(model) = capture_header_model(
            context,
            hypothesis,
            &completed_reports,
            observer_work,
            evaluation,
        )?
    {
        let next_bytes = evaluation
            .header_model_bytes
            .checked_add(model.retained_bytes)
            .ok_or_else(|| invalid_policy("record gate header model size overflowed"))?;
        if next_bytes <= context.limits.discovery.record_limits.max_report_bytes {
            evaluation
                .header_models
                .try_reserve_exact(1)
                .map_err(|source| {
                    operational("record gate header model allocation failed", source)
                })?;
            evaluation.header_models.push(model);
            evaluation.header_model_bytes = next_bytes;
        } else {
            evaluation.header_models_omitted = evaluation.header_models_omitted.saturating_add(1);
        }
    }
    let mut report_references = reserve_exact(
        completed_reports.len(),
        "record gate parse reference allocation failed",
    )?;
    report_references.extend(completed_reports.iter().map(Cow::as_ref));
    let result = evaluate_hypothesis_reports(context, &report_references, observer_work)?;
    if result.evidence.is_supported() && evaluation.structural_witness.is_none() {
        evaluation.structural_witness = capture_structural_witness(context, hypothesis)?;
    }
    let artifact_validated = result.exact_artifact_matches > 0;
    finish_observer_work(evaluation, *observer_work, before_work);
    accumulate_hypothesis_result(
        context,
        strategy,
        hypothesis,
        result,
        &report_references,
        evaluation,
    )?;
    Ok(if artifact_validated {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(())
    })
}

fn complete_application_reports<'reports>(
    context: &SchemaScreenContext<'_>,
    hypothesis: &RecordSchemaHypothesis,
    inputs: &SurvivingSchemaInputs<'reports>,
    work: &mut RecordWorkBudget,
) -> Result<ParseOutcome<Vec<Cow<'reports, RecordParseReport>>>, RecoveryExecutionError> {
    let mut totals = RecordReportTotals::default();
    let training = match complete_reports(
        context,
        inputs.selected_training_indices,
        inputs.training_reports,
        inputs.all_training_indices,
        hypothesis,
        &mut totals,
        work,
    )? {
        ParseOutcome::Complete(reports) => reports,
        outcome => return Ok(outcome),
    };
    let heldout = match complete_reports(
        context,
        inputs.selected_heldout_indices,
        inputs.heldout_reports,
        inputs.all_heldout_indices,
        hypothesis,
        &mut totals,
        work,
    )? {
        ParseOutcome::Complete(reports) => reports,
        outcome => return Ok(outcome),
    };
    let report_count = training
        .len()
        .checked_add(heldout.len())
        .ok_or_else(|| invalid_policy("record gate full parse report count overflowed"))?;
    let mut indexed_reports =
        reserve_exact(report_count, "record gate ordered report allocation failed")?;
    indexed_reports.extend(inputs.all_training_indices.iter().copied().zip(training));
    indexed_reports.extend(inputs.all_heldout_indices.iter().copied().zip(heldout));
    indexed_reports.sort_unstable_by_key(|(index, _)| *index);
    if indexed_reports
        .iter()
        .map(|(index, _)| *index)
        .ne(context.frame_indices.iter().copied())
    {
        return Err(invalid_policy(
            "record gate full application frame order differs from parse reports",
        ));
    }
    Ok(ParseOutcome::Complete(
        indexed_reports
            .into_iter()
            .map(|(_, report)| report)
            .collect(),
    ))
}

fn accumulate_hypothesis_result(
    context: &SchemaScreenContext<'_>,
    strategy: RecordSchemaStrategy,
    hypothesis: &RecordSchemaHypothesis,
    result: HypothesisEvaluation,
    parse_reports: &[&RecordParseReport],
    evaluation: &mut SchemaAlternativeEvaluation,
) -> Result<(), RecoveryExecutionError> {
    evaluation.counts.record_hypothesis(&result);
    evaluation.work_limited |= result.work_limited;
    if result.exact_artifact_matches > 0 {
        let receipt = result
            .accepted_receipt
            .ok_or_else(|| invalid_policy("validated artifact has no record assembly receipt"))?;
        evaluation.accepted_schema = Some(accepted_record_schema(
            context,
            hypothesis.schema.clone(),
            strategy,
            receipt,
            Some(parse_reports),
        )?);
    }
    evaluation.survives |= result.evidence.is_supported();
    evaluation.pending |= result.pending;
    Ok(())
}

const fn finish_observer_work(
    evaluation: &mut SchemaAlternativeEvaluation,
    observer_work: usize,
    before_work: usize,
) {
    evaluation.work_bytes = evaluation
        .work_bytes
        .saturating_add(observer_work.saturating_sub(before_work));
}

pub(super) fn parse_single_input(
    context: &SchemaScreenContext<'_>,
    input: &RecordInput<'_>,
    schema: &RecordSchema,
    limits: RecordLimits,
    work: &mut RecordWorkBudget,
    count_rejections: bool,
) -> Result<ParseOutcome<RecordParseReport>, RecoveryExecutionError> {
    match input.parse_with_work(schema, limits, work) {
        Ok(report) => Ok(ParseOutcome::Complete(report)),
        Err(RecordError::WorkLimitExceeded { .. }) => Ok(ParseOutcome::WorkLimit),
        Err(
            RecordError::InputTooLarge { .. }
            | RecordError::TooManyRecords { .. }
            | RecordError::ReportTooLarge { .. }
            | RecordError::AllocationFailed,
        ) => Ok(ParseOutcome::Omitted),
        Err(_) => {
            if let Some(job) = context.job.filter(|_| count_rejections) {
                job.increment(Counter::CandidatesRejected, 1)?;
            }
            Ok(ParseOutcome::Contradicted)
        }
    }
}

fn complete_reports<'reports>(
    context: &SchemaScreenContext<'_>,
    selected_indices: &[usize],
    selected_reports: &'reports [RecordParseReport],
    all_indices: &[usize],
    hypothesis: &RecordSchemaHypothesis,
    totals: &mut RecordReportTotals,
    work: &mut RecordWorkBudget,
) -> Result<ParseOutcome<Vec<Cow<'reports, RecordParseReport>>>, RecoveryExecutionError> {
    if context.full_input_bytes > context.limits.discovery.record_limits.max_input_bytes {
        return Ok(ParseOutcome::Omitted);
    }
    if selected_indices.len() != selected_reports.len() {
        return Err(invalid_policy(
            "record gate selected frame and parser report counts differ",
        ));
    }
    let mut selected_by_index = HashMap::new();
    selected_by_index
        .try_reserve(selected_indices.len())
        .map_err(|source| operational("record gate selected report allocation failed", source))?;
    for (index, report) in selected_indices.iter().copied().zip(selected_reports) {
        if selected_by_index.insert(index, report).is_some() {
            return Err(invalid_policy("record gate selected frame is repeated"));
        }
    }
    let mut reports = reserve_exact(
        all_indices.len(),
        "record gate full parse report allocation failed",
    )?;
    for index in all_indices {
        let report = if let Some(report) = selected_by_index.remove(index) {
            Cow::Borrowed(report)
        } else {
            check_cancelled(context.job)?;
            let input = context
                .inputs
                .get(*index)
                .ok_or_else(|| invalid_policy("record gate full application input is missing"))?;
            match parse_single_input(
                context,
                input,
                &hypothesis.schema,
                context.limits.discovery.record_limits,
                work,
                true,
            )? {
                ParseOutcome::Complete(report) => Cow::Owned(report),
                ParseOutcome::Omitted => return Ok(ParseOutcome::Omitted),
                ParseOutcome::WorkLimit => return Ok(ParseOutcome::WorkLimit),
                ParseOutcome::Contradicted => return Ok(ParseOutcome::Contradicted),
            }
        };
        if !totals.include(&report, context.limits.discovery.record_limits) {
            return Ok(ParseOutcome::Omitted);
        }
        reports.push(report);
    }
    if !selected_by_index.is_empty() {
        return Err(invalid_policy(
            "record gate selected parser report is outside full application frames",
        ));
    }
    Ok(ParseOutcome::Complete(reports))
}
