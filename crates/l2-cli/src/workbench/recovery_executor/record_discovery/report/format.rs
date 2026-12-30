use super::super::super::RecoveryExecutionError;
use super::super::analysis::reports as strategy_reports;
use super::super::input::{RecordCohortOrigin, RecordFrameInput};
use super::types::{
    REPORT_VERSION, RecordAnalysis, RecordDiscoveryContext, RecordReportOutput,
    STATUS_NO_CANDIDATES, operational,
};
use l2_workbench::{
    protocol::{RecordDiscoveryPartition, RecordSchemaDiscoveryReport, RecordSchemaProposalReport},
    recovery::RecoveryError,
};
use serde_json::{Value, json};

pub(super) fn record_report_bytes(
    reports: &[RecordReportOutput],
) -> Result<usize, RecoveryExecutionError> {
    reports.iter().try_fold(0_usize, |total, report| {
        total.checked_add(report.bytes.len()).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy(
                "combined record discovery report size overflowed".to_owned(),
            )
        })
    })
}

pub(super) fn compact_reports_if_needed(
    reports: &mut [RecordReportOutput],
    max_output_bytes: usize,
) -> Result<bool, RecoveryExecutionError> {
    if record_report_bytes(reports)? <= max_output_bytes {
        return Ok(false);
    }
    for report in reports {
        report.analysis.report_details_complete = false;
        let compact_report = build_report_body(
            &report.context,
            &report.analysis,
            report.work_bound_bytes,
            true,
        )?;
        report.bytes = serde_json::to_vec(&compact_report).map_err(|source| {
            operational(
                "compact record discovery report serialization failed",
                source,
            )
        })?;
    }
    Ok(true)
}

pub(super) fn build_report_body(
    context: &RecordDiscoveryContext,
    analysis: &RecordAnalysis,
    requested_work: usize,
    compact: bool,
) -> Result<Value, RecoveryExecutionError> {
    let decode = |raw: &str, label: &'static str| {
        serde_json::from_str::<Value>(raw).map_err(|source| operational(label, source))
    };
    let scope = decode(
        &context.key.scope_json,
        "record discovery scope could not be decoded",
    )?;
    let endpoints = decode(
        &context.key.endpoints_json,
        "record discovery endpoints could not be decoded",
    )?;
    let framing_rule = decode(
        &context.key.framing_rule_json,
        "record discovery rule could not be decoded",
    )?;
    let mut report = json!({
        "version":REPORT_VERSION,
        "case_scope":"current_case",
        "result":analysis.result,
        "search_exhaustive_within_plan":analysis.search_exhaustive_within_plan,
        "report_details_complete":!compact && analysis.report_details_complete,
        "no_candidate_reason":analysis.no_candidate_reason,
        "strategy_omission":analysis.strategy_omission,
        "strategy_not_run_reason":analysis.strategy_not_run_reason,
        "cohort":{
            "source_id":context.key.source_id,
            "scope":scope,
            "endpoints":endpoints,
            "direction":context.key.direction,
            "framing_rule":framing_rule,
        },
        "partition":report_partition(context, analysis),
        "input_frame_refs":report_input_frame_refs(&context.inputs, analysis.partition.training_count),
        "input_omissions":report_input_omissions(context,analysis),
        "application":report_application(context, analysis),
        "work_bound_bytes":requested_work,
    });
    let object = report
        .as_object_mut()
        .ok_or(RecoveryError::InvariantFailure)?;
    if let Some(sample) = &analysis.partition.paged_training {
        object.insert("paged_training".into(), json!(sample));
    }
    if let RecordCohortOrigin::Transformed { ancestry_id } = &context.key.origin {
        object.insert(
            "input_generation".into(),
            json!({"kind":"transformed_stream","ancestry_id":ancestry_id}),
        );
    }
    insert_report_strategy_details(object, context, analysis, compact);
    add_family_details(&mut report, analysis)?;
    Ok(report)
}

fn insert_report_strategy_details(
    object: &mut serde_json::Map<String, Value>,
    context: &RecordDiscoveryContext,
    analysis: &RecordAnalysis,
    compact: bool,
) {
    if compact {
        let (frames, proposals, survivors, falsifications) =
            report_detail_counts(analysis, context);
        object.insert(
            "report_detail_omissions".to_owned(),
            json!({
                "input_frame_descriptors":frames,
                "schema_proposal_details":proposals,
                "schema_survivor_details":survivors,
                "schema_falsification_details":falsifications,
            }),
        );
        return;
    }
    let fixed_layout = analysis.strategies.as_ref().map(|s| &s.fixed_layout);
    object.insert(
        "schema_proposal".to_owned(),
        json!(fixed_layout.map(|report| proposal_json(&report.proposal))),
    );
    object.insert(
        "schema_discovery".to_owned(),
        json!(
            fixed_layout
                .and_then(|report| report.discovery.as_ref())
                .map(discovery_json)
        ),
    );
    object.insert(
        "repeated_boundary_analysis".to_owned(),
        json!(
            analysis
                .strategies
                .as_ref()
                .and_then(|s| s.repeated_boundaries.as_ref())
                .map(|report| {
                    json!({
                        "proposal":proposal_json(&report.proposal),
                        "discovery":report.discovery.as_ref().map(discovery_json),
                    })
                })
        ),
    );
}

pub(super) fn report_detail_counts(
    analysis: &RecordAnalysis,
    context: &RecordDiscoveryContext,
) -> (usize, usize, usize, usize) {
    let (proposal_count, survivor_count, falsification_count) = analysis
        .strategies
        .as_ref()
        .map_or((0_usize, 0_usize, 0_usize), |strategies| {
            strategy_reports(strategies).fold((0_usize, 0_usize, 0_usize), |counts, report| {
                (
                    counts.0.saturating_add(1),
                    counts.1.saturating_add(
                        report
                            .discovery
                            .as_ref()
                            .map_or(0, |item| item.surviving.len()),
                    ),
                    counts.2.saturating_add(
                        report
                            .discovery
                            .as_ref()
                            .map_or(0, |item| item.falsifications.len()),
                    ),
                )
            })
        });
    (
        context.inputs.len(),
        proposal_count,
        survivor_count,
        falsification_count,
    )
}

fn add_family_details(
    report: &mut Value,
    analysis: &RecordAnalysis,
) -> Result<(), RecoveryExecutionError> {
    if let Some(selection) = &analysis.family_selection {
        let details = serde_json::to_value(selection)
            .map_err(|source| operational("family selection serialization failed", source))?;
        report
            .as_object_mut()
            .ok_or(RecoveryError::InvariantFailure)?
            .insert("family_selection".to_owned(), details);
    }
    if let Some(summary) = &analysis.family_search {
        let details = serde_json::to_value(summary)
            .map_err(|source| operational("family search serialization failed", source))?;
        report
            .as_object_mut()
            .ok_or(RecoveryError::InvariantFailure)?
            .insert("family_search".to_owned(), details);
    }
    Ok(())
}

fn report_partition(context: &RecordDiscoveryContext, analysis: &RecordAnalysis) -> Value {
    json!({
        "basis":analysis.partition.basis,
        "sampling":context.sampling.label(),
        "training_session_nodes":analysis.partition.training_session_nodes,
        "held_out_session_nodes":analysis.partition.held_out_session_nodes,
        "training_message_count":analysis.partition.training_count + analysis.partition.borrowed_count(),
        "held_out_message_count":context.inputs.len() - analysis.partition.training_count,
    })
}

fn report_input_omissions(context: &RecordDiscoveryContext, analysis: &RecordAnalysis) -> Value {
    json!({
        "learning_budget_omitted_frame_count":context.omitted_frames + analysis.indexed.selected.saturating_sub(analysis.partition.borrowed_count()),
        "eligibility_omitted_frame_count":context.eligibility_omissions.total,
        "eligibility_reason_counts":context.eligibility_omissions.reason_counts,
        "eligibility_examples":context.eligibility_omissions.examples,
    })
}

fn report_application(context: &RecordDiscoveryContext, analysis: &RecordAnalysis) -> Value {
    let eligible = context.application_inputs.len() + analysis.indexed.selected;
    let mut report = json!({
        "eligible_frame_count":eligible,
        "learning_sampled_frame_count":context.inputs.len() + analysis.partition.borrowed_count(),
        "not_applied_by_this_report_no_schema_frame_count":if analysis.result == STATUS_NO_CANDIDATES { eligible } else { 0 },
        "session_count":application_session_count(&context.application_inputs) + analysis.indexed.additional_sessions,
    });
    if (!analysis.indexed.runs.is_empty() || analysis.indexed.incomplete)
        && let Some(object) = report.as_object_mut()
    {
        object.insert("paged_inputs".into(), json!(analysis.indexed));
    }
    report
}

pub(super) fn application_session_count(inputs: &[RecordFrameInput]) -> usize {
    inputs
        .chunk_by(|left, right| left.session_node_id == right.session_node_id)
        .count()
}

fn report_input_frame_refs(inputs: &[RecordFrameInput], training_count: usize) -> Vec<Value> {
    inputs
        .iter()
        .enumerate()
        .map(|(index, input)| {
            let partition = if index < training_count {
                RecordDiscoveryPartition::Training
            } else {
                RecordDiscoveryPartition::HeldOut
            };
            json!([input.node_id, partition.as_str()])
        })
        .collect()
}

fn proposal_json(report: &RecordSchemaProposalReport) -> Value {
    let candidate_space = report.candidate_space.as_ref().map(|space| {
        json!({
            "records_offsets":space.records_offsets,
            "counts":space.counts,
            "identifier_fields":space.identifier_fields,
            "sequence_fields":space.sequence_fields,
            "length_fields":space.length_fields,
            "data_offsets":space.data_offsets,
            "length_meanings":space.length_meanings,
            "sequence_base":space.sequence_base,
        })
    });
    json!({
        "validation_basis":report.validation_basis.as_str(),
        "training_message_count":report.training_message_count,
        "held_out_message_count":report.held_out_message_count,
        "candidate_space":candidate_space,
        "candidate_combinations":report.candidate_combinations,
        "examined_field_checks":report.examined_field_checks,
        "omitted_field_checks":report.omitted_field_checks,
        "examined_pair_checks":report.examined_pair_checks,
        "omitted_pair_checks":report.omitted_pair_checks,
        "examined_length_checks":report.examined_length_checks,
        "omitted_length_checks":report.omitted_length_checks,
        "omitted_record_views":report.omitted_record_views,
        "repeated_boundary_cues":report.repeated_boundary_cues.iter().map(|cue| {
            json!({"message_index":cue.message_index,"range":cue.range})
        }).collect::<Vec<_>>(),
        "omitted_schema_combinations":report.omitted_schema_combinations,
        "search_exhaustive_within_plan":report.search_exhaustive_within_plan,
        "limitations":report.limitations,
    })
}

fn discovery_json(report: &RecordSchemaDiscoveryReport) -> Value {
    let surviving = report
        .surviving
        .iter()
        .map(|hypothesis| {
            json!({
                "schema":hypothesis.schema,
                "training_message_count":hypothesis.training_message_count,
                "held_out_message_count":hypothesis.held_out_message_count,
                "training_record_count":hypothesis.training_record_count,
                "held_out_record_count":hypothesis.held_out_record_count,
            })
        })
        .collect::<Vec<_>>();
    let falsifications = report
        .falsifications
        .iter()
        .map(|failure| {
            json!({
                "schema":failure.schema,
                "partition":failure.partition.as_str(),
                "message_index":failure.message_index,
                "error":format!("{:?}", failure.error),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "validation_basis":report.validation_basis.as_str(),
        "candidate_combinations":report.candidate_combinations,
        "examined_combinations":report.examined_combinations,
        "unexamined_combinations":report.unexamined_combinations,
        "search_exhaustive_within_plan":report.search_exhaustive_within_plan,
        "report_details_complete":report.report_details_complete,
        "surviving":surviving,
        "omitted_survivors":report.omitted_survivors,
        "falsifications":falsifications,
        "falsified_count":report.falsified_count,
        "omitted_falsification_examples":report.omitted_falsification_examples,
    })
}
