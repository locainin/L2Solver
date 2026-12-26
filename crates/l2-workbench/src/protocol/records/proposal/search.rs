//! Infer record-header layouts from training bytes and test schemas on held-out messages
//!
//! A record schema locates the object identifier, sequence number, length field, and payload
//! This search proposes field positions, widths, byte orders, and length meanings that fit
//! the training input, then enumerates compatible layouts in a stable, bounded order
//! Supported field relationships stay together instead of forming an unrestricted product
//!
//! Proposal generation reads training bytes only. The shared strict record parser checks
//! candidate schemas against training and held-out messages, preserving failures and search
//! omissions in the report. Surviving layouts remain hypotheses; record assembly and file
//! validation are later recovery steps

mod fields;
mod length_layouts;
mod orchestrate;
mod pairs;
mod ranking;
mod repeated;
mod types;

use super::super::discovery::{
    RecordDiscoveryError, RecordSchemaHypothesis, collect_exact, input_refs, own_inputs,
    validate_inputs as validate_discovery_inputs, validate_messages as validate_discovery_messages,
};
use super::super::{RecordInput, RecordParseReport, RecordWorkBudget};
use super::model::{
    RecordSchemaAnalysisReport, RecordSchemaMultiStrategyAnalysisReport,
    RecordSchemaProposalLimits, RecordSchemaProposalReport, RecordSchemaStrategy,
};
use fields::{candidate_field_domains, varying_sequence_fields};
#[cfg(test)]
use orchestrate::split_strategy_limits;
use orchestrate::{
    ProposalInputs, SurvivorObserver, analyze_generated_candidates_with_observer,
    analyze_record_schemas_with_repeated_boundaries_and_offsets_validated,
    charge_input_view_storage, include_shared_view_work, proposal_report,
    validate_training_offsets,
};
use pairs::sequence_group_candidates;
use ranking::{finish_candidate_generation, generate_candidates};
use std::ops::ControlFlow;
use types::{
    CandidateGeneration, FieldDomains, LengthFieldMembership, LengthFields, PairCheckProgress,
    RecordRange, RepeatedViewGroup, SupportedLength, SupportedPairCollection, allocation_error,
    empty_length_fields, empty_pair_fields, try_charge_work,
};

/// Suggest possible record-header fields from training messages within search limits
///
/// Checks field positions, widths, byte orders, identifier/sequence relationships, and candidate
/// length layouts using training bytes only. The report describes the proposed field domains
/// and how much search was completed. Supplied held-out input is recorded as a validation basis
/// Use [`analyze_record_schemas`] to enumerate compatible schemas and check them with the strict
/// parser. Without held-out input, a surviving schema has discovery support only
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn propose_record_schema_space(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
) -> Result<RecordSchemaProposalReport, RecordDiscoveryError> {
    limits.validate()?;
    validate_discovery_messages(training_messages, held_out_messages, limits.discovery)?;
    let inputs = own_inputs(training_messages)?;
    let input_refs = input_refs(&inputs)?;
    let mut work = None;
    let generated = generate_candidates(training_messages, &input_refs, limits, &[], &mut work)?;
    Ok(proposal_report(
        training_messages,
        held_out_messages,
        generated,
    ))
}

/// Infer compatible record schemas and check each against training and held-out messages
///
/// Reuses the supported field pairs and length layouts from one proposal pass. This avoids
/// retrying unrelated field combinations from the report's individual field lists. The shared
/// strict parser checks each complete schema; the result retains surviving hypotheses,
/// falsifications, and search coverage. Record assembly remains a separate operation
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_schemas(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
) -> Result<RecordSchemaAnalysisReport, RecordDiscoveryError> {
    limits.validate()?;
    validate_discovery_messages(training_messages, held_out_messages, limits.discovery)?;
    let training_inputs = own_inputs(training_messages)?;
    let held_out_inputs = own_inputs(held_out_messages)?;
    let training_refs = input_refs(&training_inputs)?;
    let held_out_refs = input_refs(&held_out_inputs)?;
    let mut work = None;
    let generated = generate_candidates(training_messages, &training_refs, limits, &[], &mut work)?;
    analyze_generated_candidates_with_observer(
        ProposalInputs {
            training_messages,
            held_out_messages,
            training_inputs: &training_refs,
            held_out_inputs: &held_out_refs,
        },
        limits,
        generated,
        RecordSchemaStrategy::FixedLayout,
        None,
        &mut work,
    )
    .map(|(analysis, _)| analysis)
}

/// Analyze fixed-layout and repeated-boundary schemas as separate bounded strategies
///
/// Search and canonical parser budgets are divided between the two strategies. The fixed-layout
/// analysis keeps the established one-record-per-message behavior, while repeated-boundary
/// analysis first uses length fields to locate bounded record views and only then proposes header
/// fields. Each strategy retains its own proposal and parser report so unrelated candidate
/// dimensions are never combined into a synthetic Cartesian search space
///
/// Repeated-boundary layouts use a deterministic compact-prefix priority heuristic. The report's
/// omission counts show when the configured check cap leaves layouts unexamined
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_schemas_with_repeated_boundaries(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError> {
    analyze_record_schemas_with_repeated_boundaries_and_offsets(
        training_messages,
        held_out_messages,
        limits,
        &[],
    )
}

/// Analyze fixed and repeated-boundary layouts with explicit training-derived payload offsets
///
/// `training_data_offsets` supplies known boundaries from source framing when those boundaries
/// are not inferred by the fixed-layout field search. Values beyond `max_field_offset` are
/// ignored. These offsets affect only fixed-layout schema proposals and must come from training
/// input; held-out frames are checked against the resulting frozen candidates
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_schemas_with_repeated_boundaries_and_offsets(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError> {
    analyze_messages_multi_strategy(
        training_messages,
        held_out_messages,
        limits,
        training_data_offsets,
        None,
    )
}

/// Analyze schemas while exposing each strict survivor before report retention
///
/// The callback receives the canonical parse reports for the exact training and held-out input
/// order. Returning `Break(())` stops candidate search after the current survivor is accounted
/// for; the returned discovery report keeps the remaining combinations marked unexamined
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_schemas_with_repeated_boundaries_and_offsets_observed<F>(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    observer: F,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError>
where
    F: FnMut(
        RecordSchemaStrategy,
        &RecordSchemaHypothesis,
        &[RecordParseReport],
        &[RecordParseReport],
    ) -> ControlFlow<()>,
{
    analyze_messages_multi_strategy(
        training_messages,
        held_out_messages,
        limits,
        training_data_offsets,
        Some(Box::new(observer)),
    )
}

fn analyze_messages_multi_strategy(
    training_messages: &[&[u8]],
    held_out_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    observer: Option<Box<SurvivorObserver<'_>>>,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError> {
    limits.validate()?;
    validate_discovery_messages(training_messages, held_out_messages, limits.discovery)?;
    validate_training_offsets(training_data_offsets, limits)?;
    let training_inputs = own_inputs(training_messages)?;
    let held_out_inputs = own_inputs(held_out_messages)?;
    let training_refs = input_refs(&training_inputs)?;
    let held_out_refs = input_refs(&held_out_inputs)?;
    let mut work = None;
    analyze_record_schemas_with_repeated_boundaries_and_offsets_validated(
        ProposalInputs {
            training_messages,
            held_out_messages,
            training_inputs: &training_refs,
            held_out_inputs: &held_out_refs,
        },
        limits,
        training_data_offsets,
        observer,
        &mut work,
    )
    .map(|(report, _)| report)
}

/// Analyze existing inputs with one work budget without retaining parse reports for a callback
///
/// Input identities are reused by proposal checks, schema validation, and later assembly
/// A work-limited result remains incomplete and cannot falsify an untested schema
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_inputs_with_repeated_boundaries_and_offsets(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    work: &mut RecordWorkBudget,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError> {
    analyze_inputs_multi_strategy(
        training_inputs,
        held_out_inputs,
        limits,
        training_data_offsets,
        work,
        None,
    )
}

/// Analyze existing inputs with one work budget and expose strict survivors to a gate
///
/// The same input identities are reused by proposal checks, strict parsing, and later assembly
/// The report marks work-limited searches as incomplete so a budget stop cannot falsify a schema
///
/// # Errors
/// Rejects empty training input, invalid limits, and aggregate message resource excess
pub fn analyze_record_inputs_with_repeated_boundaries_and_offsets_observed<F>(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    work: &mut RecordWorkBudget,
    observer: F,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError>
where
    F: FnMut(
        RecordSchemaStrategy,
        &RecordSchemaHypothesis,
        &[RecordParseReport],
        &[RecordParseReport],
    ) -> ControlFlow<()>,
{
    analyze_inputs_multi_strategy(
        training_inputs,
        held_out_inputs,
        limits,
        training_data_offsets,
        work,
        Some(Box::new(observer)),
    )
}

fn analyze_inputs_multi_strategy(
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    work: &mut RecordWorkBudget,
    observer: Option<Box<SurvivorObserver<'_>>>,
) -> Result<RecordSchemaMultiStrategyAnalysisReport, RecordDiscoveryError> {
    limits.validate()?;
    validate_discovery_inputs(training_inputs, held_out_inputs, limits.discovery)?;
    validate_training_offsets(training_data_offsets, limits)?;
    let mut work = Some(work);
    let input_view_work =
        charge_input_view_storage(training_inputs.len(), held_out_inputs.len(), &mut work)?;
    let training_messages = collect_exact(training_inputs.iter().map(|input| input.bytes()))?;
    let held_out_messages = collect_exact(held_out_inputs.iter().map(|input| input.bytes()))?;
    let (mut report, _) = analyze_record_schemas_with_repeated_boundaries_and_offsets_validated(
        ProposalInputs {
            training_messages: &training_messages,
            held_out_messages: &held_out_messages,
            training_inputs,
            held_out_inputs,
        },
        limits,
        training_data_offsets,
        observer,
        &mut work,
    )?;
    include_shared_view_work(&mut report, input_view_work)?;
    Ok(report)
}

#[cfg(test)]
mod field_budget_tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn split_strategy_limits_prevents_zero_header_checks_for_repeated_boundaries()
    -> Result<(), Box<dyn Error>> {
        let limits_two = RecordSchemaProposalLimits {
            max_field_checks_per_domain: 2,
            ..RecordSchemaProposalLimits::default()
        };
        assert!(split_strategy_limits(limits_two).is_none());

        let limits_three = RecordSchemaProposalLimits {
            max_field_checks_per_domain: 3,
            ..RecordSchemaProposalLimits::default()
        };
        let (fixed, repeated) = split_strategy_limits(limits_three).ok_or("3 splits cleanly")?;
        assert_eq!(fixed.max_field_checks_per_domain, 1);
        assert_eq!(repeated.max_field_checks_per_domain, 2);
        let (raw, header) = repeated::split_field_check_budget(repeated);
        assert_eq!(raw.max_field_checks_per_domain, 1);
        assert_eq!(header.max_field_checks_per_domain, 1);

        let limits_four = RecordSchemaProposalLimits {
            max_field_checks_per_domain: 4,
            ..RecordSchemaProposalLimits::default()
        };
        let (fixed, repeated) = split_strategy_limits(limits_four).ok_or("4 splits evenly")?;
        assert_eq!(fixed.max_field_checks_per_domain, 2);
        assert_eq!(repeated.max_field_checks_per_domain, 2);
        let (raw, header) = repeated::split_field_check_budget(repeated);
        assert_eq!(raw.max_field_checks_per_domain, 1);
        assert_eq!(header.max_field_checks_per_domain, 1);
        Ok(())
    }
}
