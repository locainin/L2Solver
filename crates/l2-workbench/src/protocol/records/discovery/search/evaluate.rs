use super::super::super::{
    RecordError, RecordInput, RecordParseReport, RecordSchema, RecordWorkBudget,
};
use super::super::error::RecordDiscoveryError;
use super::super::model::{
    CandidateKey, RecordDiscoveryLimits, RecordDiscoveryPartition, RecordSchemaDiscoveryReport,
    RecordSchemaFalsification, RecordSchemaHypothesis, seen_candidate,
};
use super::RecordSchemaParseObserver;
use super::partition::{CandidateEvaluation, evaluate_candidate};
use std::collections::HashSet;
use std::ops::ControlFlow;

#[derive(Clone, Copy)]
pub(super) struct CandidateSearchInputs<'refs, 'record, 'bytes> {
    pub(super) training_inputs: &'refs [&'record RecordInput<'bytes>],
    pub(super) held_out_inputs: &'refs [&'record RecordInput<'bytes>],
    pub(super) limits: RecordDiscoveryLimits,
    pub(super) candidate_combinations: Option<usize>,
}

#[derive(Clone, Copy)]
enum CandidateProgress {
    Continue,
    Stop,
}

pub(super) fn evaluate_combinations<F>(
    report: &mut RecordSchemaDiscoveryReport,
    inputs: CandidateSearchInputs<'_, '_, '_>,
    mut candidate_at: F,
    mut observer: Option<&mut RecordSchemaParseObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<bool, RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    let combination_budget = inputs
        .candidate_combinations
        .unwrap_or(inputs.limits.max_candidates)
        .min(inputs.limits.max_candidates);
    let mut seen = HashSet::<CandidateKey>::new();
    let mut stopped_by_observer = false;
    for ordinal in 0..combination_budget {
        let Some(schema) = next_schema(report, ordinal, &mut candidate_at, work)? else {
            break;
        };
        match evaluate_schema(
            report,
            &inputs,
            schema,
            &mut seen,
            &mut observer,
            work,
            &mut stopped_by_observer,
        )? {
            CandidateProgress::Continue => {}
            CandidateProgress::Stop => break,
        }
    }
    Ok(stopped_by_observer)
}

fn next_schema<F>(
    report: &mut RecordSchemaDiscoveryReport,
    ordinal: usize,
    candidate_at: &mut F,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<Option<RecordSchema>, RecordDiscoveryError>
where
    F: FnMut(
        usize,
        &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError>,
{
    if !charge_work(work, std::mem::size_of::<RecordSchema>()) {
        report.work_limit_reached = true;
        return Ok(None);
    }
    match candidate_at(ordinal, work) {
        Ok(Some(schema)) => Ok(Some(schema)),
        Ok(None) => Err(RecordDiscoveryError::InvalidLimits),
        Err(RecordDiscoveryError::RecordOperation(RecordError::WorkLimitExceeded { .. })) => {
            report.work_limit_reached = true;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn evaluate_schema(
    report: &mut RecordSchemaDiscoveryReport,
    inputs: &CandidateSearchInputs<'_, '_, '_>,
    schema: RecordSchema,
    seen: &mut HashSet<CandidateKey>,
    observer: &mut Option<&mut RecordSchemaParseObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
    stopped_by_observer: &mut bool,
) -> Result<CandidateProgress, RecordDiscoveryError> {
    report.examined_combinations = report
        .examined_combinations
        .checked_add(1)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    // Repeated entries in caller domains describe the same schema only once
    if !charge_work(work, std::mem::size_of::<RecordSchema>()) {
        report.examined_combinations = report.examined_combinations.saturating_sub(1);
        report.work_limit_reached = true;
        return Ok(CandidateProgress::Stop);
    }
    let is_new = match seen_candidate(seen, &schema) {
        Ok(is_new) => is_new,
        Err(RecordDiscoveryError::RecordOperation(RecordError::AllocationFailed)) => {
            report.examined_combinations = report.examined_combinations.saturating_sub(1);
            report.resource_limited_candidates = report
                .resource_limited_candidates
                .checked_add(1)
                .ok_or(RecordDiscoveryError::InvalidLimits)?;
            return Ok(CandidateProgress::Stop);
        }
        Err(error) => return Err(error),
    };
    if !is_new {
        return Ok(CandidateProgress::Continue);
    }
    let evaluation = evaluate_candidate(
        &schema,
        inputs.training_inputs,
        inputs.held_out_inputs,
        inputs.limits.record_limits,
        observer.is_some(),
        work,
    )?;
    record_candidate_evaluation(
        report,
        inputs,
        schema,
        evaluation,
        observer,
        work,
        stopped_by_observer,
    )
}

fn record_candidate_evaluation(
    report: &mut RecordSchemaDiscoveryReport,
    inputs: &CandidateSearchInputs<'_, '_, '_>,
    schema: RecordSchema,
    evaluation: CandidateEvaluation,
    observer: &mut Option<&mut RecordSchemaParseObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
    stopped_by_observer: &mut bool,
) -> Result<CandidateProgress, RecordDiscoveryError> {
    match evaluation {
        CandidateEvaluation::WorkLimit => {
            report.examined_combinations = report.examined_combinations.saturating_sub(1);
            report.work_limit_reached = true;
            Ok(CandidateProgress::Stop)
        }
        CandidateEvaluation::ResourceLimited { stop_search } => {
            report.examined_combinations = report.examined_combinations.saturating_sub(1);
            report.resource_limited_candidates = report
                .resource_limited_candidates
                .checked_add(1)
                .ok_or(RecordDiscoveryError::InvalidLimits)?;
            Ok(if stop_search {
                CandidateProgress::Stop
            } else {
                CandidateProgress::Continue
            })
        }
        CandidateEvaluation::Falsified {
            partition,
            message_index,
            error,
        } => {
            let continue_search = record_falsification(
                report,
                inputs.limits.max_falsifications,
                schema,
                partition,
                message_index,
                error,
                work,
            )?;
            Ok(if continue_search {
                CandidateProgress::Continue
            } else {
                CandidateProgress::Stop
            })
        }
        CandidateEvaluation::Survives {
            training_record_count,
            held_out_record_count,
            parsed_reports,
        } => {
            let hypothesis = RecordSchemaHypothesis {
                schema,
                training_message_count: inputs.training_inputs.len(),
                held_out_message_count: inputs.held_out_inputs.len(),
                training_record_count,
                held_out_record_count,
            };
            record_survivor(
                report,
                inputs,
                hypothesis,
                parsed_reports.as_ref(),
                observer,
                work,
                stopped_by_observer,
            )
        }
    }
}

fn record_survivor(
    report: &mut RecordSchemaDiscoveryReport,
    inputs: &CandidateSearchInputs<'_, '_, '_>,
    hypothesis: RecordSchemaHypothesis,
    parsed_reports: Option<&(Vec<RecordParseReport>, Vec<RecordParseReport>)>,
    observer: &mut Option<&mut RecordSchemaParseObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
    stopped_by_observer: &mut bool,
) -> Result<CandidateProgress, RecordDiscoveryError> {
    if let (Some(observer), Some((training_reports, held_out_reports))) =
        (observer.as_deref_mut(), parsed_reports)
        && matches!(
            observer(&hypothesis, training_reports, held_out_reports),
            ControlFlow::Break(())
        )
    {
        *stopped_by_observer = true;
    }
    if report.surviving.len() >= inputs.limits.max_survivors {
        report.omitted_survivors = report
            .omitted_survivors
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        return Ok(if *stopped_by_observer {
            CandidateProgress::Stop
        } else {
            CandidateProgress::Continue
        });
    }
    if !charge_work(work, std::mem::size_of::<RecordSchemaHypothesis>()) {
        report.omitted_survivors = report
            .omitted_survivors
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        report.work_limit_reached = true;
        return Ok(CandidateProgress::Stop);
    }
    if report.surviving.try_reserve(1).is_err() {
        report.omitted_survivors = report
            .omitted_survivors
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        report.resource_limited_candidates = report
            .resource_limited_candidates
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        return Ok(CandidateProgress::Stop);
    }
    report.surviving.push(hypothesis);
    Ok(if *stopped_by_observer {
        CandidateProgress::Stop
    } else {
        CandidateProgress::Continue
    })
}

fn record_falsification(
    report: &mut RecordSchemaDiscoveryReport,
    maximum_examples: usize,
    schema: RecordSchema,
    partition: RecordDiscoveryPartition,
    message_index: usize,
    error: RecordError,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<bool, RecordDiscoveryError> {
    report.falsified_count = report
        .falsified_count
        .checked_add(1)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    if report.falsifications.len() >= maximum_examples {
        report.omitted_falsification_examples = report
            .omitted_falsification_examples
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        return Ok(true);
    }
    if !charge_work(work, std::mem::size_of::<RecordSchemaFalsification>()) {
        report.omitted_falsification_examples = report
            .omitted_falsification_examples
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        report.work_limit_reached = true;
        return Ok(false);
    }
    if report.falsifications.try_reserve(1).is_err() {
        report.omitted_falsification_examples = report
            .omitted_falsification_examples
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        return Ok(false);
    }
    report.falsifications.push(RecordSchemaFalsification {
        schema,
        partition,
        message_index,
        error,
    });
    Ok(true)
}

fn charge_work(work: &mut Option<&mut RecordWorkBudget>, amount: usize) -> bool {
    work.as_deref_mut()
        .is_none_or(|budget| budget.try_charge(amount))
}
