use super::super::{RecoveryCaseKind, RecoveryCoverage};
use crate::workbench::{
    RecoveryOmission, RecoveryResourceSummary, RecoveryRunSummary,
    full_source::{
        FlowAnalysisCoverage, FullSourceCoverage, ReconstructionOmissionCoverage, SourceCoverage,
    },
};
use std::{collections::BTreeMap, error::Error};

pub(super) const INPUT_COVERAGE_INCOMPLETE: [bool; 3] = [false, true, true];
pub(super) const SEARCH_NON_EXHAUSTIVE: [bool; 3] = [true, false, true];
pub(super) const REPORT_DETAILS_INCOMPLETE: [bool; 3] = [true, true, false];
pub(super) const INPUT_AND_SEARCH_INCOMPLETE: [bool; 3] = [false, false, true];
pub(super) const ALL_DISCOVERY_STATUS_COMPLETE: [bool; 3] = [true, true, true];

pub(super) fn clean_full_source_coverage() -> FullSourceCoverage {
    FullSourceCoverage {
        source: SourceCoverage {
            source_id: "source".to_owned(),
            bytes: 0,
            packet_records: 0,
            supported_transport_records: 0,
            packets_without_supported_transport: 0,
            collection_summary: l2_pcap::CollectionSummary::default(),
        },
        analysis: FlowAnalysisCoverage::default(),
        cohort_reconstruction: ReconstructionOmissionCoverage::default(),
        cohort_analysis: Some(l2_workbench::store::FlowCohortCoverage::default()),
    }
}

pub(super) fn recovery_with_flow_and_cohort_totals() -> Result<RecoveryCoverage, Box<dyn Error>> {
    let mut recovery = RecoveryCoverage::default();
    let mut flow =
        recovery_run_summary(INPUT_COVERAGE_INCOMPLETE, 3, 1, 1, &flow_resource_totals())?;
    flow.complete_negative_transform_searches = 5;
    flow.test_omissions_mut()
        .push(RecoveryOmission::FramingDiscoveryInputs {
            source_id: Some("source".to_owned()),
            omitted_runs: 1,
            reason_counts: BTreeMap::default(),
        });
    recovery.record(&flow, RecoveryCaseKind::Flow)?;
    let mut cohort = recovery_run_summary(
        ALL_DISCOVERY_STATUS_COMPLETE,
        1,
        1,
        0,
        &cohort_resource_totals(),
    )?;
    cohort.complete_negative_transform_searches = 7;
    recovery.record(&cohort, RecoveryCaseKind::Cohort)?;
    Ok(recovery)
}

pub(super) fn recovery_run_summary(
    [
        input_coverage_complete,
        search_exhaustive_within_plan,
        report_details_complete,
    ]: [bool; 3],
    candidate_count: usize,
    validated_artifact_count: usize,
    cycle_skips: usize,
    resources: &RecoveryResourceSummary,
) -> Result<RecoveryRunSummary, Box<dyn Error>> {
    let mut case = l2_workbench::evidence::Case::new();
    let mut summary = crate::workbench::recover_case(&mut case)?;
    summary.discovery.input_coverage_complete = input_coverage_complete;
    summary.discovery.search_exhaustive_within_plan = search_exhaustive_within_plan;
    summary.discovery.report_details_complete = report_details_complete;
    summary.candidate_count = candidate_count;
    summary.validated_artifact_count = validated_artifact_count;
    summary.cycle_skips = cycle_skips;
    summary.resources = *resources;
    Ok(summary)
}

pub(super) fn assert_json_u64(value: &serde_json::Value, field: &str, expected: u64) {
    assert_eq!(
        value.get(field).and_then(serde_json::Value::as_u64),
        Some(expected),
        "manifest field {field} has an unexpected value"
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "parameterizes test summary fixtures in one place"
)]
const fn sample_resource_totals(
    work: usize,
    case_index: usize,
    candidate_id: (usize, usize),
    transform_id: (usize, usize),
    associations: (usize, usize),
    parent_links: usize,
    lineage_work: usize,
    context_aliases: (usize, usize),
    pending_origins: (usize, usize),
    record_phase: (usize, usize),
) -> RecoveryResourceSummary {
    RecoveryResourceSummary {
        max_input_bytes: 10,
        max_output_bytes: 20,
        max_work_bytes: 30,
        work_charged_bytes: work,
        work_remaining_bytes: 30 - work,
        max_case_index_work_units: 21,
        case_index_work_units_charged: case_index,
        case_index_work_units_remaining: 21 - case_index,
        max_candidate_task_identity_bytes: candidate_id.0,
        candidate_task_identity_bytes_charged: candidate_id.1,
        candidate_task_identity_bytes_remaining: candidate_id.0 - candidate_id.1,
        max_transform_proposal_identity_bytes: transform_id.0,
        transform_proposal_identity_bytes_charged: transform_id.1,
        transform_proposal_identity_bytes_remaining: transform_id.0 - transform_id.1,
        max_transform_proposal_associations: associations.0,
        transform_proposal_associations_charged: associations.1,
        transform_proposal_associations_remaining: associations.0 - associations.1,
        max_parent_links: 40,
        parent_links_retained: parent_links,
        parent_links_remaining: 40 - parent_links,
        max_lineage_work: 50,
        lineage_work_charged: lineage_work,
        lineage_work_remaining: 50 - lineage_work,
        max_context_aliases: context_aliases.0,
        context_aliases_retained: context_aliases.1,
        context_aliases_remaining: context_aliases.0 - context_aliases.1,
        max_pending_origin_links: pending_origins.0,
        pending_origin_links_retained: pending_origins.1,
        pending_origin_links_remaining: pending_origins.0 - pending_origins.1,
        max_record_phase_work: record_phase.0,
        record_phase_work_charged: record_phase.1,
        record_phase_work_remaining: record_phase.0 - record_phase.1,
        max_depth: 4,
    }
}

pub(super) fn flow_resource_totals() -> RecoveryResourceSummary {
    sample_resource_totals(
        12,
        9,
        (24, 8),
        (32, 12),
        (55, 9),
        7,
        9,
        (60, 10),
        (70, 11),
        (19, 7),
    )
}

pub(super) fn cohort_resource_totals() -> RecoveryResourceSummary {
    sample_resource_totals(
        4,
        3,
        (16, 8),
        (24, 8),
        (80, 4),
        2,
        3,
        (80, 4),
        (90, 5),
        (23, 5),
    )
}

pub(super) fn deserialize_coverage(
    fields: impl IntoIterator<Item = (&'static str, serde_json::Value)>,
) -> Result<RecoveryCoverage, Box<dyn Error>> {
    let mut document = serde_json::to_value(RecoveryCoverage::default())?;
    for (path, value) in fields {
        *document
            .pointer_mut(path)
            .ok_or_else(|| format!("coverage fixture field is missing: {path}"))? = value;
    }
    Ok(serde_json::from_value(document)?)
}
