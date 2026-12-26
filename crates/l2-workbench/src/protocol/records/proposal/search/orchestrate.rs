use super::super::super::discovery::{
    RecordDiscoveryError, RecordSchemaHypothesis, discover_record_schemas_from_candidates_observed,
    discover_record_schemas_from_candidates_with_work,
};
use super::super::super::{RecordInput, RecordParseReport, RecordWorkBudget};
use super::super::model::{
    LIMITATIONS, RecordBoundaryCue, RecordSchemaAnalysisReport,
    RecordSchemaMultiStrategyAnalysisReport, RecordSchemaProposalLimits,
    RecordSchemaProposalReport, RecordSchemaProposalValidationBasis, RecordSchemaStrategy,
};
use super::ranking::generate_candidates;
use super::repeated;
use super::types::CandidateGeneration;
use std::ops::ControlFlow;

pub(super) type SurvivorObserver<'observer> = dyn FnMut(
        RecordSchemaStrategy,
        &RecordSchemaHypothesis,
        &[RecordParseReport],
        &[RecordParseReport],
    ) -> ControlFlow<()>
    + 'observer;

#[derive(Clone, Copy)]
pub(super) struct ProposalInputs<'messages, 'inputs, 'record, 'bytes> {
    pub(super) training_messages: &'messages [&'bytes [u8]],
    pub(super) held_out_messages: &'messages [&'bytes [u8]],
    pub(super) training_inputs: &'inputs [&'record RecordInput<'bytes>],
    pub(super) held_out_inputs: &'inputs [&'record RecordInput<'bytes>],
}

pub(super) fn include_shared_view_work(
    report: &mut RecordSchemaMultiStrategyAnalysisReport,
    shared_work: usize,
) -> Result<(), RecordDiscoveryError> {
    let fixed_work = report
        .fixed_layout
        .work_bytes
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    report.fixed_layout.work_bytes = Some(
        fixed_work
            .checked_add(shared_work)
            .ok_or(RecordDiscoveryError::InvalidLimits)?,
    );
    Ok(())
}

fn run_fixed_strategy(
    inputs: ProposalInputs<'_, '_, '_, '_>,
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    observer: Option<&mut SurvivorObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(RecordSchemaAnalysisReport, bool), RecordDiscoveryError> {
    let work_start = current_work(work);
    let generated = generate_candidates(
        inputs.training_messages,
        inputs.training_inputs,
        limits,
        training_data_offsets,
        work,
    )?;
    let (mut analysis, stopped) = analyze_generated_candidates_with_observer(
        inputs,
        limits,
        generated,
        RecordSchemaStrategy::FixedLayout,
        observer,
        work,
    )?;
    analysis.work_bytes = work_delta(work_start, work);
    Ok((analysis, stopped))
}

pub(super) fn analyze_record_schemas_with_repeated_boundaries_and_offsets_validated(
    inputs: ProposalInputs<'_, '_, '_, '_>,
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    mut observer: Option<Box<SurvivorObserver<'_>>>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(RecordSchemaMultiStrategyAnalysisReport, bool), RecordDiscoveryError> {
    let Some((fixed_limits, repeated_limits)) = split_strategy_limits(limits) else {
        let (fixed_layout, stopped) = run_fixed_strategy(
            inputs,
            limits,
            training_data_offsets,
            observer.as_deref_mut(),
            work,
        )?;
        return Ok((
            RecordSchemaMultiStrategyAnalysisReport {
                fixed_layout,
                fixed_layout_limits: limits,
                repeated_boundaries: None,
                repeated_boundary_limits: None,
            },
            stopped,
        ));
    };

    let (fixed_layout, fixed_stopped) = run_fixed_strategy(
        inputs,
        fixed_limits,
        training_data_offsets,
        observer.as_deref_mut(),
        work,
    )?;
    if fixed_stopped {
        return Ok((
            RecordSchemaMultiStrategyAnalysisReport {
                fixed_layout,
                fixed_layout_limits: fixed_limits,
                repeated_boundaries: None,
                repeated_boundary_limits: None,
            },
            true,
        ));
    }

    let repeated_work_start = current_work(work);
    let repeated_generated = repeated::generate_candidates(
        inputs.training_messages,
        inputs.training_inputs,
        repeated_limits,
        work,
    )?;
    let (mut repeated_boundaries, repeated_stopped) = analyze_generated_candidates_with_observer(
        inputs,
        repeated_limits,
        repeated_generated,
        RecordSchemaStrategy::RepeatedBoundaries,
        observer.as_deref_mut(),
        work,
    )?;
    repeated_boundaries.work_bytes = work_delta(repeated_work_start, work);
    Ok((
        RecordSchemaMultiStrategyAnalysisReport {
            fixed_layout,
            fixed_layout_limits: fixed_limits,
            repeated_boundaries: Some(repeated_boundaries),
            repeated_boundary_limits: Some(repeated_limits),
        },
        repeated_stopped,
    ))
}

pub(super) fn analyze_generated_candidates_with_observer(
    inputs: ProposalInputs<'_, '_, '_, '_>,
    limits: RecordSchemaProposalLimits,
    generated: CandidateGeneration,
    strategy: RecordSchemaStrategy,
    observer: Option<&mut SurvivorObserver<'_>>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(RecordSchemaAnalysisReport, bool), RecordDiscoveryError> {
    let mut observer_stopped = false;
    let discovery = if let Some(space) = generated.candidate_space.as_ref() {
        let mut schemas = generated.schemas(space);
        let discovery = match observer {
            Some(callback) => {
                let observer = callback;
                let (discovery, stopped) = discover_record_schemas_from_candidates_observed(
                    inputs.training_inputs,
                    inputs.held_out_inputs,
                    generated.candidate_combinations,
                    limits.discovery,
                    |_, work| schemas.try_next(work),
                    work.as_deref_mut(),
                    &mut |hypothesis, training_reports, held_out_reports| {
                        observer(strategy, hypothesis, training_reports, held_out_reports)
                    },
                )?;
                observer_stopped = stopped;
                discovery
            }
            None => discover_record_schemas_from_candidates_with_work(
                inputs.training_inputs,
                inputs.held_out_inputs,
                generated.candidate_combinations,
                limits.discovery,
                |_, work| schemas.try_next(work),
                work.as_deref_mut(),
            )?,
        };
        Some(discovery)
    } else {
        None
    };
    let proposal = proposal_report(
        inputs.training_messages,
        inputs.held_out_messages,
        generated,
    );
    Ok((
        RecordSchemaAnalysisReport {
            proposal,
            discovery,
            work_bytes: None,
        },
        observer_stopped,
    ))
}

fn current_work(work: &Option<&mut RecordWorkBudget>) -> Option<usize> {
    work.as_ref().map(|budget| budget.consumed())
}

fn work_delta(start: Option<usize>, work: &Option<&mut RecordWorkBudget>) -> Option<usize> {
    Some(current_work(work)?.saturating_sub(start?))
}

pub(super) fn split_strategy_limits(
    limits: RecordSchemaProposalLimits,
) -> Option<(RecordSchemaProposalLimits, RecordSchemaProposalLimits)> {
    // Repeated-boundary search splits its field checks across raw and header domains,
    // so it needs at least 2 field checks alongside fixed-layout's minimum of 1
    if limits.max_field_checks_per_domain < 3 {
        return None;
    }
    let mut fixed = limits;
    let mut repeated = limits;
    if limits.max_field_checks_per_domain == 3 {
        fixed.max_field_checks_per_domain = 1;
        repeated.max_field_checks_per_domain = 2;
    } else {
        split_limit(
            &mut fixed.max_field_checks_per_domain,
            &mut repeated.max_field_checks_per_domain,
        )?;
    }
    split_limit(&mut fixed.max_pair_checks, &mut repeated.max_pair_checks)?;
    split_limit(
        &mut fixed.max_length_checks,
        &mut repeated.max_length_checks,
    )?;
    split_limit(
        &mut fixed.discovery.max_candidates,
        &mut repeated.discovery.max_candidates,
    )?;
    split_limit(
        &mut fixed.discovery.max_survivors,
        &mut repeated.discovery.max_survivors,
    )?;
    split_limit(
        &mut fixed.discovery.max_falsifications,
        &mut repeated.discovery.max_falsifications,
    )?;
    Some((fixed, repeated))
}

const fn split_limit(fixed: &mut usize, repeated: &mut usize) -> Option<()> {
    if *fixed < 2 {
        return None;
    }
    let total = *fixed;
    *fixed = total / 2 + total % 2;
    *repeated = total / 2;
    Some(())
}

pub(super) fn proposal_report(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    generated: CandidateGeneration,
) -> RecordSchemaProposalReport {
    let validation_basis = if held_out_messages.is_empty() {
        RecordSchemaProposalValidationBasis::DiscoveryOnly
    } else {
        RecordSchemaProposalValidationBasis::HeldOutMessagesAvailable
    };
    RecordSchemaProposalReport {
        validation_basis,
        training_message_count: training_messages.len(),
        held_out_message_count: held_out_messages.len(),
        candidate_space: generated.candidate_space,
        candidate_combinations: generated.candidate_combinations,
        examined_field_checks: generated.examined_field_checks,
        omitted_field_checks: generated.omitted_field_checks,
        examined_pair_checks: generated.examined_pair_checks,
        omitted_pair_checks: generated.omitted_pair_checks,
        examined_length_checks: generated.examined_length_checks,
        omitted_length_checks: generated.omitted_length_checks,
        omitted_record_views: generated.omitted_record_views,
        repeated_boundary_cues: generated
            .record_ranges
            .into_iter()
            .map(|range| RecordBoundaryCue {
                message_index: range.message_index,
                range: crate::protocol::ByteRange {
                    start: range.start,
                    end: range.end,
                },
            })
            .collect(),
        omitted_schema_combinations: generated.omitted_schema_combinations,
        search_exhaustive_within_plan: generated.search_exhaustive_within_plan,
        work_limit_reached: generated.work_limit_reached,
        limitations: LIMITATIONS,
    }
}

pub(super) const fn validate_training_offsets(
    offsets: &[usize],
    limits: RecordSchemaProposalLimits,
) -> Result<(), RecordDiscoveryError> {
    if offsets.len() > limits.discovery.max_messages {
        return Err(RecordDiscoveryError::InvalidLimits);
    }
    Ok(())
}

pub(super) fn charge_input_view_storage(
    training_count: usize,
    held_out_count: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<usize, RecordDiscoveryError> {
    let input_count = training_count
        .checked_add(held_out_count)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    let view_storage = input_count
        .checked_mul(std::mem::size_of::<&[u8]>())
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    if let Some(work) = work.as_deref_mut() {
        work.charge(view_storage)
            .map_err(RecordDiscoveryError::RecordOperation)?;
    }
    Ok(view_storage)
}
