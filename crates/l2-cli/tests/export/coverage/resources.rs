use super::super::{
    ArtifactCoverage, ArtifactLimits, DiscoveryCoverage, EvidenceCoverage, RecoveryCaseKind,
    RecoveryCoverage, write_recovery_status,
};
use super::support::{
    ALL_DISCOVERY_STATUS_COMPLETE, INPUT_AND_SEARCH_INCOMPLETE, assert_json_u64,
    flow_resource_totals, recovery_run_summary, recovery_with_flow_and_cohort_totals,
};
use crate::workbench::RecoveryOmission;
use std::{collections::BTreeMap, error::Error, fs::File};

#[test]
fn writes_parent_and_lineage_resource_totals() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("summary.txt");
    let mut coverage = RecoveryCoverage::default();
    let mut outcome = recovery_run_summary(
        INPUT_AND_SEARCH_INCOMPLETE,
        3,
        1,
        1,
        &flow_resource_totals(),
    )?;
    *outcome.test_omissions_mut() = vec![
        RecoveryOmission::FramingDiscoveryInputs {
            source_id: Some("source".to_owned()),
            omitted_runs: 1,
            reason_counts: BTreeMap::default(),
        },
        RecoveryOmission::FramingDiscoveryAnalysis {
            source_id: "source".to_owned(),
            search_exhaustive_within_plan: false,
            report_details_complete: true,
            omitted_candidates: 1,
            omitted_hypothesis_details: 0,
            omitted_candidate_details: 0,
            omitted_alias_candidates: 0,
            detail_incomplete_runs: 0,
            omitted_frame_examples: 0,
        },
    ];
    let expected_omission_count = u64::try_from(outcome.omissions().len())?;
    coverage.record(&outcome, RecoveryCaseKind::Flow)?;
    assert_eq!(coverage.omissions, expected_omission_count);
    let mut output = File::create(&path)?;

    write_recovery_status(&mut output, &coverage)?;

    let summary = std::fs::read_to_string(path)?;
    assert_summary_coverage(&summary);
    assert!(summary.contains("Structurally validated recovery artifacts: 1"));
    assert!(summary.contains(&format!(
        "Recovery omission entries: {expected_omission_count} (one entry may cover multiple omitted inputs or report details)"
    )));
    assert!(summary.contains("Recovery transform-proposal association ceiling per Case: 55"));
    assert!(summary.contains(
        "Recovery transform-proposal associations across independent Cases: 9 charged, 46 remaining"
    ));
    assert!(
        summary
            .contains("Recovery parent links across independent Cases: 7 retained, 33 remaining")
    );
    assert!(summary.contains("Recovery lineage-work ceiling per Case: 50"));
    assert!(summary.contains(
        "Recovery lineage work across independent Cases: 9 operations charged, 41 operations remaining"
    ));
    assert!(summary.contains("Recovery context-alias ceiling per Case: 60"));
    assert!(
        summary.contains(
            "Recovery context aliases across independent Cases: 10 retained, 50 remaining"
        )
    );
    assert!(summary.contains("Recovery pending-origin-link ceiling per Case: 70"));
    assert!(summary.contains(
        "Recovery pending origin links across independent Cases: 11 retained, 59 remaining"
    ));
    assert!(summary.contains("Recovery record-discovery work ceiling per Case: 19"));
    assert!(summary.contains(
        "Recovery record-discovery work across independent Cases: 7 operations charged, 12 operations remaining"
    ));
    Ok(())
}

#[test]
fn writes_complete_negative_transform_search_count() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("summary.txt");
    let mut coverage = RecoveryCoverage::default();
    let mut outcome = recovery_run_summary(
        ALL_DISCOVERY_STATUS_COMPLETE,
        0,
        0,
        0,
        &flow_resource_totals(),
    )?;
    outcome.complete_negative_transform_searches = 4;
    coverage.record(&outcome, RecoveryCaseKind::Flow)?;
    let mut output = File::create(&path)?;

    write_recovery_status(&mut output, &coverage)?;

    let summary = std::fs::read_to_string(path)?;
    assert!(summary.contains("Complete negative transform searches: 4"));
    Ok(())
}

#[test]
fn serializes_per_case_and_aggregate_recovery_resource_totals_in_discovery_manifest()
-> Result<(), Box<dyn Error>> {
    let discovery = DiscoveryCoverage {
        scope: "test_scope",
        status: "partial",
        flow_cases_processed: 1,
        limits: ArtifactLimits::default(),
        artifacts: ArtifactCoverage::default(),
        recovery: recovery_with_flow_and_cohort_totals()?,
        evidence: EvidenceCoverage::default(),
    };
    // DiscoveryCoverage is the exact payload serialized under this manifest key
    let manifest = serde_json::json!({"discovery_coverage": discovery});
    let recovery = manifest
        .pointer("/discovery_coverage/recovery")
        .ok_or("discovery recovery status is missing")?;
    assert_serialized_flow_recovery_statuses(recovery);
    assert_json_u64(recovery, "complete_negative_transform_searches", 12);
    let resources = manifest
        .pointer("/discovery_coverage/recovery/resources")
        .ok_or("discovery recovery resources are missing")?;

    assert_discovery_resource_totals(resources);
    Ok(())
}

fn assert_serialized_flow_recovery_statuses(recovery: &serde_json::Value) {
    for (field, expected) in [
        ("flow_cases", 1),
        ("flow_cases_with_incomplete_case_evidence_collection", 0),
        ("flow_cases_with_incomplete_discovery_input_coverage", 1),
        ("flow_cases_with_non_exhaustive_search", 0),
        ("flow_cases_with_incomplete_report_details", 0),
        ("cohort_cases_with_incomplete_discovery_input_coverage", 0),
    ] {
        assert_json_u64(recovery, field, expected);
    }
}

fn assert_discovery_resource_totals(resources: &serde_json::Value) {
    assert_per_case_resource_limits(resources);
    assert_aggregate_work_totals(resources);
    assert_aggregate_origin_totals(resources);
}

fn assert_per_case_resource_limits(resources: &serde_json::Value) {
    assert_eq!(
        resources.pointer("/candidate_task_identity_bytes_per_case"),
        Some(&serde_json::json!({"minimum": 16, "maximum": 24}))
    );
    assert_eq!(
        resources.pointer("/transform_proposal_identity_bytes_per_case"),
        Some(&serde_json::json!({"minimum": 24, "maximum": 32}))
    );
    assert_eq!(
        resources.pointer("/parent_links_per_case"),
        Some(&serde_json::json!({"minimum": 40, "maximum": 40}))
    );
    assert_eq!(
        resources.pointer("/transform_proposal_associations_per_case"),
        Some(&serde_json::json!({"minimum": 55, "maximum": 80}))
    );
    assert_eq!(
        resources.pointer("/lineage_work_per_case"),
        Some(&serde_json::json!({"minimum": 50, "maximum": 50}))
    );
    assert_eq!(
        resources.pointer("/context_aliases_per_case"),
        Some(&serde_json::json!({"minimum": 60, "maximum": 80}))
    );
    assert_eq!(
        resources.pointer("/pending_origin_links_per_case"),
        Some(&serde_json::json!({"minimum": 70, "maximum": 90}))
    );
}

fn assert_aggregate_work_totals(resources: &serde_json::Value) {
    assert_eq!(
        resources.pointer("/candidate_task_identity_bytes_charged_total"),
        Some(&16.into())
    );
    assert_eq!(
        resources.pointer("/candidate_task_identity_bytes_remaining_total"),
        Some(&24.into())
    );
    assert_eq!(
        resources.pointer("/transform_proposal_identity_bytes_charged_total"),
        Some(&20.into())
    );
    assert_eq!(
        resources.pointer("/transform_proposal_identity_bytes_remaining_total"),
        Some(&36.into())
    );
    assert_eq!(
        resources.pointer("/transform_proposal_associations_charged_total"),
        Some(&13.into())
    );
    assert_eq!(
        resources.pointer("/transform_proposal_associations_remaining_total"),
        Some(&122.into())
    );
    assert_eq!(
        resources.pointer("/lineage_work_charged_total"),
        Some(&12.into())
    );
    assert_eq!(
        resources.pointer("/lineage_work_remaining_total"),
        Some(&88.into())
    );
    assert_eq!(
        resources.pointer("/case_index_work_units_per_case"),
        Some(&serde_json::json!({"minimum": 21, "maximum": 21}))
    );
    assert_eq!(
        resources.pointer("/case_index_work_units_charged_total"),
        Some(&12.into())
    );
    assert_eq!(
        resources.pointer("/case_index_work_units_remaining_total"),
        Some(&30.into())
    );
    assert_eq!(
        resources.pointer("/record_phase_work_per_case"),
        Some(&serde_json::json!({"minimum": 19, "maximum": 23}))
    );
    assert_eq!(
        resources.pointer("/record_phase_work_charged_total"),
        Some(&12.into())
    );
    assert_eq!(
        resources.pointer("/record_phase_work_remaining_total"),
        Some(&30.into())
    );
}

fn assert_aggregate_origin_totals(resources: &serde_json::Value) {
    assert_eq!(
        resources.pointer("/parent_links_retained_total"),
        Some(&9.into())
    );
    assert_eq!(
        resources.pointer("/parent_links_remaining_total"),
        Some(&71.into())
    );
    assert_eq!(
        resources.pointer("/context_aliases_retained_total"),
        Some(&14.into())
    );
    assert_eq!(
        resources.pointer("/context_aliases_remaining_total"),
        Some(&126.into())
    );
    assert_eq!(
        resources.pointer("/pending_origin_links_retained_total"),
        Some(&16.into())
    );
    assert_eq!(
        resources.pointer("/pending_origin_links_remaining_total"),
        Some(&144.into())
    );
}

fn assert_summary_coverage(summary: &str) {
    assert!(summary.contains("Default recovery Case evidence collection: 1 complete, 0 incomplete flow Cases; not applicable (no cohort Cases)"));
    assert!(summary.contains("Recovery parent-link ceiling per Case: 40"));
    assert!(summary.contains("Default recovery discovery input coverage: 0 complete, 1 incomplete flow Cases; not applicable (no cohort Cases); 1 framing input runs and 0 record input frames omitted"));
    assert!(summary.contains("Default recovery search exhaustiveness within the declared plan: 0 exhaustive, 1 non-exhaustive flow Cases; not applicable (no cohort Cases)"));
    assert!(
        summary.contains("Default recovery rule application: 1 complete, 0 incomplete flow Cases")
    );
    assert!(summary.contains("Default recovery report details: 1 complete, 0 incomplete flow Cases; not applicable (no cohort Cases)"));
}

#[test]
fn separates_blocked_frames_from_record_and_transform_coverage() -> Result<(), Box<dyn Error>> {
    let mut run = recovery_run_summary(
        INPUT_AND_SEARCH_INCOMPLETE,
        3,
        1,
        1,
        &flow_resource_totals(),
    )?;
    *run.test_omissions_mut() = vec![
        RecoveryOmission::PagedFrameAnalysis {
            input_node: 1,
            receipt_node: 2,
            analyzed_prefix: 72,
            deferred: 9,
        },
        RecoveryOmission::FrameTransformLimit {
            receipt_node: 2,
            first_frame: 3,
            end_frame: 72,
            inconclusive: 5,
        },
    ];
    let mut coverage = RecoveryCoverage::default();
    coverage.record(&run, RecoveryCaseKind::Flow)?;
    let mut aggregate = RecoveryCoverage::default();
    aggregate.merge(&coverage)?;
    let value = serde_json::to_value(aggregate)?;
    assert_eq!(
        value.get("unexamined_frame_occurrences"),
        Some(&serde_json::json!(9))
    );
    assert_eq!(
        value.get("inconclusive_frame_transforms"),
        Some(&serde_json::json!(5))
    );
    assert_eq!(aggregate.omitted_record_input_frames, 0);
    let mut text = Vec::new();
    write_recovery_status(&mut text, &aggregate)?;
    assert!(
        String::from_utf8(text)?
            .contains("9 unexamined frame occurrences, 5 inconclusive transform searches")
    );
    Ok(())
}
