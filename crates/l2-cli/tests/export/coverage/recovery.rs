use super::super::{
    ArtifactCoverage, ArtifactLimits, EvidenceCoverage, RecoveryCaseKind, RecoveryCoverage,
    discovery_coverage,
};
use super::support::{
    ALL_DISCOVERY_STATUS_COMPLETE, INPUT_COVERAGE_INCOMPLETE, REPORT_DETAILS_INCOMPLETE,
    SEARCH_NON_EXHAUSTIVE, assert_json_u64, clean_full_source_coverage, cohort_resource_totals,
    deserialize_coverage, flow_resource_totals, recovery_run_summary,
};
use crate::workbench::RecoveryOmission;
use std::{collections::BTreeMap, error::Error};

#[test]
fn memory_limited_cases_survive_aggregation() -> Result<(), Box<dyn Error>> {
    let mut summary = recovery_run_summary(
        ALL_DISCOVERY_STATUS_COMPLETE,
        0,
        0,
        0,
        &flow_resource_totals(),
    )?;
    summary.memory_limited = true;
    let mut single = RecoveryCoverage::default();
    single.record(&summary, RecoveryCaseKind::Flow)?;
    let mut combined = RecoveryCoverage::default();
    combined.merge(&single)?;
    assert_eq!(combined.memory_limited_cases, 1);
    assert!(!combined.is_complete());
    Ok(())
}

#[test]
fn bounded_record_learning_is_counted_without_claiming_input_loss() -> Result<(), Box<dyn Error>> {
    let mut summary =
        recovery_run_summary(SEARCH_NON_EXHAUSTIVE, 1, 1, 0, &flow_resource_totals())?;
    summary
        .test_omissions_mut()
        .push(RecoveryOmission::RecordDiscoveryLearningSample {
            source_id: Some("source".to_owned()),
            unsampled_frames: 9,
            reason_counts: BTreeMap::from([("learning_prefix_message_count_limit".into(), 9)]),
            examples: Vec::new(),
        });
    let mut coverage = RecoveryCoverage::default();
    coverage.record(&summary, RecoveryCaseKind::Flow)?;
    assert_eq!(coverage.omitted_record_input_frames, 0);
    assert_eq!(coverage.record_learning_frames_not_sampled, 9);
    assert_eq!(
        coverage.flow_cases_with_incomplete_discovery_input_coverage,
        0
    );
    assert_eq!(coverage.flow_cases_with_non_exhaustive_search, 1);
    assert!(!coverage.is_complete());
    let mut merged = RecoveryCoverage::default();
    merged.merge(&coverage)?;
    merged.merge(&coverage)?;
    assert_eq!(merged.record_learning_frames_not_sampled, 18);
    assert_eq!(merged.omitted_record_input_frames, 0);
    let serialized = serde_json::to_value(merged)?;
    assert_json_u64(&serialized, "record_learning_frames_not_sampled", 18);
    assert_json_u64(&serialized, "omitted_record_input_frames", 0);
    Ok(())
}

#[test]
fn recovery_coverage_preserves_input_search_and_report_detail_statuses()
-> Result<(), Box<dyn Error>> {
    let coverage = recovery_status_coverage()?;
    assert_recovery_status_counts(&coverage);
    let manifest = serde_json::to_value(coverage)?;
    assert_serialized_flow_and_cohort_statuses(&manifest);
    assert_json_u64(&manifest, "omitted_framing_input_runs", 2);
    assert_json_u64(&manifest, "omitted_record_input_frames", 3);
    assert_json_u64(&manifest, "validated_artifacts", 3);
    assert!(manifest.get("reconstruction_complete").is_none());
    Ok(())
}

fn recovery_status_coverage() -> Result<RecoveryCoverage, Box<dyn Error>> {
    let mut coverage = RecoveryCoverage::default();
    let mut input_partial =
        recovery_run_summary(INPUT_COVERAGE_INCOMPLETE, 3, 1, 0, &flow_resource_totals())?;
    *input_partial.test_omissions_mut() = vec![
        RecoveryOmission::FramingDiscoveryInputs {
            source_id: Some("source".to_owned()),
            omitted_runs: 2,
            reason_counts: BTreeMap::default(),
        },
        RecoveryOmission::RecordDiscoveryInputs {
            source_id: Some("source".to_owned()),
            omitted_frames: 3,
            reason_counts: BTreeMap::default(),
            examples: Vec::new(),
        },
    ];
    coverage.record(&input_partial, RecoveryCaseKind::Flow)?;

    let mut search_partial =
        recovery_run_summary(SEARCH_NON_EXHAUSTIVE, 2, 1, 0, &flow_resource_totals())?;
    search_partial
        .test_omissions_mut()
        .push(RecoveryOmission::FramingDiscoveryAnalysis {
            source_id: "source".to_owned(),
            search_exhaustive_within_plan: false,
            report_details_complete: true,
            omitted_candidates: 1,
            omitted_hypothesis_details: 0,
            omitted_candidate_details: 0,
            omitted_alias_candidates: 0,
            detail_incomplete_runs: 0,
            omitted_frame_examples: 0,
        });
    coverage.record(&search_partial, RecoveryCaseKind::Flow)?;

    let mut details_partial = recovery_run_summary(
        REPORT_DETAILS_INCOMPLETE,
        1,
        1,
        0,
        &cohort_resource_totals(),
    )?;
    details_partial
        .test_omissions_mut()
        .push(RecoveryOmission::RecordDiscoveryAnalysis {
            source_id: "source".to_owned(),
            search_exhaustive_within_plan: true,
            report_details_complete: false,
            omitted_candidates: Some(0),
            omitted_survivors: 0,
            omitted_falsification_examples: 1,
            omitted_field_checks: 0,
            omitted_pair_checks: 0,
            omitted_length_checks: 0,
        });
    coverage.record(&details_partial, RecoveryCaseKind::Cohort)?;
    Ok(coverage)
}

fn assert_recovery_status_counts(coverage: &RecoveryCoverage) {
    assert_eq!((coverage.flow_cases, coverage.cohort_cases), (2, 1));
    assert_eq!(
        coverage.flow_cases_with_incomplete_discovery_input_coverage,
        1
    );
    assert_eq!(coverage.flow_cases_with_non_exhaustive_search, 1);
    assert_eq!(coverage.flow_cases_with_incomplete_report_details, 0);
    assert_eq!(
        coverage.cohort_cases_with_incomplete_discovery_input_coverage,
        0
    );
    assert_eq!(coverage.cohort_cases_with_non_exhaustive_search, 0);
    assert_eq!(coverage.cohort_cases_with_incomplete_report_details, 1);
    assert_eq!(
        (
            coverage.omitted_framing_input_runs,
            coverage.omitted_record_input_frames,
            coverage.validated_artifacts
        ),
        (2, 3, 3)
    );
}

fn assert_serialized_flow_and_cohort_statuses(manifest: &serde_json::Value) {
    for (field, expected) in [
        ("flow_cases", 2),
        ("flow_cases_with_incomplete_discovery_input_coverage", 1),
        ("flow_cases_with_non_exhaustive_search", 1),
        ("flow_cases_with_incomplete_report_details", 0),
        ("cohort_cases_with_incomplete_report_details", 1),
    ] {
        assert_json_u64(manifest, field, expected);
    }
}

#[test]
fn incomplete_case_evidence_collection_keeps_discovery_axes_independent()
-> Result<(), Box<dyn Error>> {
    let mut case = l2_workbench::evidence::Case::new();
    case.mark_incomplete("A prior collection result was incomplete")?;
    let summary = crate::workbench::recover_case(&mut case)?;

    assert!(!summary.case_evidence_collection_complete);
    assert!(summary.discovery.input_coverage_complete);
    assert!(summary.discovery.search_exhaustive_within_plan);
    assert!(summary.discovery.report_details_complete);
    assert_eq!(summary.omissions().len(), 0);

    let mut coverage = RecoveryCoverage::default();
    coverage.record(&summary, RecoveryCaseKind::Flow)?;

    assert!(!coverage.is_complete());
    assert_eq!(
        coverage.flow_cases_with_incomplete_case_evidence_collection,
        1
    );
    assert_eq!(
        coverage.flow_cases_with_incomplete_discovery_input_coverage,
        0
    );
    assert_eq!(coverage.flow_cases_with_non_exhaustive_search, 0);
    assert_eq!(coverage.flow_cases_with_incomplete_report_details, 0);
    Ok(())
}

#[test]
fn validation_work_omission_keeps_recovery_coverage_partial() -> Result<(), Box<dyn Error>> {
    let mut coverage = RecoveryCoverage::default();
    let mut summary = recovery_run_summary(
        ALL_DISCOVERY_STATUS_COMPLETE,
        1,
        0,
        0,
        &flow_resource_totals(),
    )?;
    summary
        .test_omissions_mut()
        .push(RecoveryOmission::ArtifactValidation {
            input_node_id: 14,
            reason: l2_workbench::artifact::ArtifactResourceOmissionReason::InputTooLarge {
                length: 12,
                maximum: 8,
            },
        });
    coverage.record(&summary, RecoveryCaseKind::Flow)?;

    assert!(!coverage.is_complete());
    assert_eq!(coverage.omissions, 1);
    assert_eq!(coverage.validated_artifacts, 0);
    assert_eq!(coverage.flow_cases_with_non_exhaustive_search, 0);
    assert_eq!(coverage.flow_cases_with_incomplete_report_details, 0);
    assert_eq!(
        coverage.flow_cases_with_incomplete_discovery_input_coverage,
        0
    );

    let source = clean_full_source_coverage();
    let discovery = discovery_coverage(
        &source,
        ArtifactCoverage::default(),
        ArtifactLimits::default(),
        &coverage,
        true,
        EvidenceCoverage::default(),
    );
    assert_eq!(discovery.status, "partial");

    let manifest = serde_json::to_value(discovery)?;
    let recovery = manifest
        .get("recovery")
        .ok_or("recovery status is missing")?;
    assert_json_u64(recovery, "omissions", 1);
    assert_json_u64(recovery, "validated_artifacts", 0);
    Ok(())
}

#[test]
fn merges_deserialized_recovery_coverage_and_budget_ranges() -> Result<(), Box<dyn Error>> {
    let mut first = deserialize_coverage([
        ("/flow_cases", 1.into()),
        ("/candidates", 3.into()),
        ("/resources/recovery_cases", 1.into()),
        (
            "/resources/input_bytes_per_item_by_case",
            serde_json::json!({"minimum": 128, "maximum": 256}),
        ),
        ("/resources/work_bytes_charged_total", 10.into()),
    ])?;
    let second = deserialize_coverage([
        ("/cohort_cases", 1.into()),
        ("/candidates", 4.into()),
        ("/resources/recovery_cases", 1.into()),
        (
            "/resources/input_bytes_per_item_by_case",
            serde_json::json!({"minimum": 64, "maximum": 512}),
        ),
        ("/resources/work_bytes_charged_total", 20.into()),
    ])?;

    first.merge(&second)?;

    assert_eq!((first.flow_cases, first.cohort_cases), (1, 1));
    assert_eq!(first.candidates, 7);
    assert_eq!(first.resources.recovery_cases, 2);
    assert_eq!(first.resources.work_bytes_charged_total, 30);
    assert_eq!(
        serde_json::to_value(first)?.pointer("/resources/input_bytes_per_item_by_case"),
        Some(&serde_json::json!({"minimum": 64, "maximum": 512}))
    );
    Ok(())
}

#[test]
fn coverage_merge_overflow_keeps_existing_aggregate_unchanged() -> Result<(), Box<dyn Error>> {
    let mut first =
        deserialize_coverage([("/flow_cases", 7.into()), ("/candidates", u64::MAX.into())])?;
    let second = deserialize_coverage([("/flow_cases", 1.into()), ("/candidates", 1.into())])?;
    let before = serde_json::to_value(first)?;

    assert!(first.merge(&second).is_err());
    assert_eq!(serde_json::to_value(first)?, before);
    Ok(())
}

#[test]
fn unresolved_application_counts_cases_independently_of_search() -> Result<(), Box<dyn Error>> {
    let mut summary = recovery_run_summary(
        ALL_DISCOVERY_STATUS_COMPLETE,
        1,
        0,
        0,
        &flow_resource_totals(),
    )?;
    for (node, complete) in [
        (1, Some(false)),
        (2, Some(false)),
        (3, Some(true)),
        (4, None),
    ] {
        let entry = serde_json::json!({"RelationalTransformAnalysis":{
            "source_id":"fixture","sessions_available":2,"omitted_sessions":0,"omitted_samples":0,
            "omitted_rules":0,"candidate_limit_remaining":0,"locator_candidate_limit_remaining":0,
            "work_bytes_remaining":0,"input_coverage_complete":true,
            "search_exhaustive_within_plan":true,"report_details_complete":true,
            "report_node_id":node,"application_coverage_complete":complete,
            "reason":"application_pending_evidence"
        }});
        summary
            .test_omissions_mut()
            .push(serde_json::from_value(entry)?);
    }
    let mut flow = RecoveryCoverage::default();
    flow.record(&summary, RecoveryCaseKind::Flow)?;
    let mut total = RecoveryCoverage::default();
    total.record(&summary, RecoveryCaseKind::Cohort)?;
    total.merge(&flow)?;
    let serialized = serde_json::to_value(total)?;
    assert_json_u64(&serialized, "flow_cases_with_incomplete_application", 1);
    assert_json_u64(&serialized, "cohort_cases_with_incomplete_application", 1);
    assert_eq!(total.flow_cases_with_non_exhaustive_search, 0);
    assert_eq!(total.cohort_cases_with_non_exhaustive_search, 0);
    assert!(!total.is_complete());
    Ok(())
}

#[test]
fn omitted_cases_cannot_create_unspent_budget() -> Result<(), Box<dyn Error>> {
    let mut case = l2_workbench::evidence::Case::new();
    let summary = crate::workbench::recover_case(&mut case)?;
    let mut coverage = RecoveryCoverage::default();
    for kind in [RecoveryCaseKind::Flow, RecoveryCaseKind::Cohort] {
        coverage.record(&summary, kind)?;
    }
    assert!(coverage.matches_total(2));

    // An omitted sidecar can hide individual ceilings but cannot change the
    // total when the declared minimum and maximum are equal
    let mut bad = coverage;
    bad.resources.work_bytes_remaining_total += 1;
    assert!(!bad.matches_total(2));
    let mut bad = coverage;
    bad.resources.lineage_work_charged_total = u64::MAX;
    assert!(!bad.matches_total(2));

    // Both extrema must have occurred. With two Cases they fix the exact sum
    let mut bad = coverage;
    bad.resources.depth_limit_per_case.maximum = None;
    assert!(!bad.matches_total(2));
    let mut bad = coverage;
    let maximum = bad
        .resources
        .work_bytes_per_case
        .maximum
        .as_mut()
        .ok_or("missing ceiling")?;
    *maximum += 1;
    assert!(!bad.matches_total(2));
    bad.resources.work_bytes_remaining_total += 1;
    assert!(bad.matches_total(2));
    Ok(())
}

#[test]
fn omitted_cases_must_explain_new_extrema() -> Result<(), Box<dyn Error>> {
    let mut case = l2_workbench::evidence::Case::new();
    let summary = crate::workbench::recover_case(&mut case)?;
    let mut retained = RecoveryCoverage::default();
    for _ in 0..2 {
        retained.record(&summary, RecoveryCaseKind::Flow)?;
    }
    let mut total = retained;
    total.record(&summary, RecoveryCaseKind::Cohort)?;
    let maximum = total
        .resources
        .work_bytes_per_case
        .maximum
        .as_mut()
        .ok_or("missing ceiling")?;
    *maximum += 2;
    total.resources.work_bytes_remaining_total += 2;
    assert!(total.accounts_for_omitted(&retained));

    // The global total is possible for three unknown Cases. The only omitted
    // Case cannot add three when the maximum increased by two
    total.resources.work_bytes_remaining_total += 1;
    assert!(total.matches_total(3));
    assert!(!total.accounts_for_omitted(&retained));
    Ok(())
}
