use super::execute::{FramingDiscoveryContext, framing_operational};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage, framing_discovery::input::FramingInput,
};
use l2_workbench::protocol::{FramingBootstrapReport, ProtocolLimits};
use serde_json::{Value, json};

pub(super) const REPORT_VERSION: u16 = 1;

pub(super) fn build_framing_report(
    context: &FramingDiscoveryContext,
    runs: &[FramingInput],
    requested_work: usize,
    limits: ProtocolLimits,
    bootstrap: Option<&FramingBootstrapReport>,
) -> Value {
    let input_runs = runs
        .iter()
        .map(|input| {
            json!({
                "node_id": input.node_id,
                "blob_id": input.blob_id,
                "context": input.context,
                "ancestry": {
                    "direction_node_id": input.direction_node_id,
                    "direction_contains_status": input.direction_contains_status,
                    "episode_node_id": input.episode_node_id,
                    "episode_contains_status": input.episode_contains_status,
                },
                "stream_offset": input.stream_offset,
                "byte_length": input.byte_length,
                "start_known": input.start_known,
                "end_observed": input.end_observed,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "version": REPORT_VERSION,
        "case_scope": "current_case",
        "source_id": context.source_id,
        "input_generation": context.ancestry_id.as_deref().map_or_else(
            || json!({"kind":"tcp_materialized_stream"}),
            |ancestry_id| json!({"kind":"transformed_stream", "ancestry_id":ancestry_id}),
        ),
        "cohort": {
            "scope": context.scope,
            "endpoint_pair": context.endpoint_pair,
            "direction": context.direction,
        },
        "protocol_limits": limits,
        "input_runs": input_runs,
        "unknown_wire_relational_scope": {
            "native_http_coverage_receipts": context.native_http_coverage_receipts,
            "scope_reason": "Complete native HTTP message ranges exclude only the covered source bytes from unknown-wire relational discovery; an entire raw run is excluded only when those ranges cover every observed byte",
            "frame_range_rule": "A source-framed range is excluded only when complete native HTTP message ranges cover the full frame range",
            "end_observed_required": false,
            "unparsed_ranges_remain_eligible": true,
        },
        "bootstrap": bootstrap,
        "work_bound_bytes": requested_work,
    })
}

pub(in crate::workbench::recovery_executor) fn bounded_report_bytes(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    maximum: usize,
) -> Result<(Vec<u8>, bool), RecoveryExecutionError> {
    let full = serialize_report(full_report)?;
    if full.len() <= maximum {
        return Ok((full, false));
    }
    let counts = omitted_report_counts(full_report, bootstrap)?;
    let compact = serialize_report(&compact_report(full_report, bootstrap, counts))?;
    if compact.len() <= maximum {
        return Ok((compact, true));
    }
    let minimal = serialize_report(&minimal_report(full_report, bootstrap, counts))?;
    if minimal.len() > maximum {
        return Err(RecoveryExecutionError::Operational {
            stage: RecoveryStage::FramingDiscovery,
            source: "minimum framing report exceeds configured report limit".into(),
        });
    }
    Ok((minimal, true))
}

#[derive(Clone, Copy)]
struct OmittedReportCounts {
    input_runs: usize,
    boundary_runs: usize,
    sample_ids: usize,
}

fn omitted_report_counts(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
) -> Result<OmittedReportCounts, RecoveryExecutionError> {
    let input_runs = full_report
        .get("input_runs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let (boundary_runs, sample_ids) = match bootstrap {
        Some(report) => {
            let boundary_runs = report
                .discovery
                .len()
                .checked_add(report.holdout.len())
                .ok_or_else(report_count_overflow)?;
            let sample_ids = report
                .discovery_samples
                .len()
                .checked_add(report.holdout_samples.len())
                .ok_or_else(report_count_overflow)?;
            (boundary_runs, sample_ids)
        }
        None => (0, 0),
    };
    Ok(OmittedReportCounts {
        input_runs,
        boundary_runs,
        sample_ids,
    })
}

fn report_count_overflow() -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(
        "framing report detail counts exceed this platform's address space".to_owned(),
    )
}

fn compact_report(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    counts: OmittedReportCounts,
) -> Value {
    json!({
        "version": REPORT_VERSION,
        "case_scope": value_field(full_report, "case_scope"),
        "source_id": value_field(full_report, "source_id"),
        "cohort": value_field(full_report, "cohort"),
        "unknown_wire_relational_scope": value_field(full_report, "unknown_wire_relational_scope"),
        "protocol_limits": value_field(full_report, "protocol_limits"),
        "input_run_count": counts.input_runs,
        "input_run_details_omitted": counts.input_runs,
        "bootstrap_summary": bootstrap.map(|report| json!({
            "hypothesis_count": report.hypotheses.len(),
            "hypotheses_omitted": report.hypotheses.len(),
            "discovery_run_count": report.discovery_samples.len(),
            "holdout_run_count": report.holdout_samples.len(),
            "boundary_details_omitted": counts.boundary_runs,
            "sample_ids_omitted": counts.sample_ids,
            "limitations_omitted": report.limitations.len(),
            "prefix_offset_limit": report.prefix_offset_limit,
            "split_basis": report.split_basis,
            "validation_basis": report.validation_basis,
            "omitted_candidates": report.omitted_candidates,
            "omitted_hypothesis_details": report.omitted_hypothesis_details,
            "omitted_candidate_details": report.omitted_candidate_details,
            "omitted_alias_candidates": report.omitted_alias_candidates,
            "search_exhaustive_within_plan": report.search_exhaustive_within_plan,
            "report_details_complete": report.report_details_complete,
        })),
        "report_truncated": true,
        "work_bound_bytes": value_field(full_report, "work_bound_bytes"),
    })
}

fn minimal_report(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    counts: OmittedReportCounts,
) -> Value {
    json!({
        "version": REPORT_VERSION,
        "case_scope": "current_case",
        "source_id": value_field(full_report, "source_id"),
        "cohort": value_field(full_report, "cohort"),
        "unknown_wire_relational_scope": value_field(full_report, "unknown_wire_relational_scope"),
        "input_run_count": counts.input_runs,
        "input_run_details_omitted": counts.input_runs,
        "protocol_limits_omitted": true,
        "bootstrap_details_omitted": bootstrap.is_some(),
        "bootstrap_hypotheses_omitted": bootstrap.map_or(0, |report| report.hypotheses.len()),
        "bootstrap_run_details_omitted": counts.boundary_runs,
        "bootstrap_sample_ids_omitted": counts.sample_ids,
        "bootstrap_limitations_omitted": bootstrap.map_or(0, |report| report.limitations.len()),
        "bootstrap_prefix_offset_limit_omitted": bootstrap.is_some(),
        "bootstrap_omitted_candidates": bootstrap.map_or(0, |report| report.omitted_candidates),
        "bootstrap_omitted_hypothesis_details": bootstrap.map_or(0, |report| report.omitted_hypothesis_details),
        "bootstrap_omitted_candidate_details": bootstrap.map_or(0, |report| report.omitted_candidate_details),
        "bootstrap_omitted_alias_candidates": bootstrap.map_or(0, |report| report.omitted_alias_candidates),
        "bootstrap_search_exhaustive_within_plan": bootstrap.map(|report| report.search_exhaustive_within_plan),
        "bootstrap_report_details_complete": bootstrap.map(|report| report.report_details_complete),
        "report_truncated": true,
        "work_bound_bytes": value_field(full_report, "work_bound_bytes"),
    })
}

fn serialize_report(value: &Value) -> Result<Vec<u8>, RecoveryExecutionError> {
    serde_json::to_vec(value).map_err(framing_operational)
}

fn value_field(value: &Value, field: &str) -> Value {
    value.get(field).cloned().unwrap_or(Value::Null)
}
