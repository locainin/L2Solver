use super::super::{
    ArtifactCoverage, EvidenceCoverage, ExportCompletionInputs, RecoveryCoverage,
    export_completion, flow_analysis_complete, tshark_objects, write_reconstruction_omissions,
};
use super::support::clean_full_source_coverage;
use crate::workbench::full_source::{
    FlowAnalysisCoverage, FullSourceCoverage, ReconstructionOmissionCoverage, SourceCoverage,
    SupplementaryPageCoverage,
};
use std::{error::Error, fs::File};

#[test]
fn writes_exact_tcp_fragment_and_unmeasured_range_omission_totals() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("summary.txt");
    let coverage = ReconstructionOmissionCoverage {
        cases: 5,
        cases_with_omissions: 2,
        omitted_tcp_records: 3,
        omitted_fragments: 2,
        omitted_sequence_ranges: 5,
        omitted_tcp_bytes: 23,
        omitted_tcp_observations: 11,
        omitted_fragment_bytes: 13,
        omitted_fragment_observations: 2,
        omitted_state_observations: 7,
        unmeasured_omitted_ranges: 4,
    };
    let mut output = File::create(&path)?;

    write_reconstruction_omissions(&mut output, "Flow", coverage, true)?;

    let summary = std::fs::read_to_string(path)?;
    assert_eq!(
        summary.trim_end(),
        "Flow reconstruction omissions: 3 TCP records, 2 fragments, 5 ranges, 23 TCP byte positions affected by omitted observations, span limits, or rejected ranges, 11 TCP observations, 13 fragment byte positions affected by omitted observations, span limits, or rejected ranges, 2 fragment observations, 7 state observations, 4 unmeasured ranges (in 2 of 5 Cases)"
    );
    Ok(())
}

#[test]
fn supplementary_reconstruction_omissions_make_flow_analysis_incomplete() {
    let mut coverage = FullSourceCoverage {
        source: SourceCoverage {
            source_id: String::new(),
            bytes: 0,
            packet_records: 0,
            supported_transport_records: 0,
            packets_without_supported_transport: 0,
            collection_summary: l2_pcap::CollectionSummary::default(),
        },
        analysis: FlowAnalysisCoverage {
            supplementary_pages: SupplementaryPageCoverage {
                pages: 1,
                reconstruction_omissions: ReconstructionOmissionCoverage {
                    cases: 1,
                    cases_with_omissions: 1,
                    omitted_sequence_ranges: 1,
                    omitted_tcp_bytes: 1,
                    omitted_tcp_observations: 1,
                    ..ReconstructionOmissionCoverage::default()
                },
                ..SupplementaryPageCoverage::default()
            },
            ..FlowAnalysisCoverage::default()
        },
        cohort_reconstruction: ReconstructionOmissionCoverage::default(),
        cohort_analysis: None,
    };

    assert!(!flow_analysis_complete(&coverage));

    coverage
        .analysis
        .supplementary_pages
        .reconstruction_omissions = ReconstructionOmissionCoverage {
        cases: 1,
        ..ReconstructionOmissionCoverage::default()
    };
    assert!(flow_analysis_complete(&coverage));
}

#[test]
fn packets_outside_transport_discovery_do_not_fail_requested_extraction() {
    let mut coverage = clean_full_source_coverage();
    coverage.source.packets_without_supported_transport = 1;

    let completion = export_completion(&ExportCompletionInputs {
        coverage: &coverage,
        artifacts: ArtifactCoverage::default(),
        recovery: &RecoveryCoverage::default(),
        tshark_required: false,
        tshark: &tshark_objects::Collection::default(),
        tshark_error: None,
        blocking_limitations: 0,
        evidence: EvidenceCoverage::default(),
    });

    assert!(completion.complete);
    assert!(completion.incomplete_components.is_empty());
}

#[test]
fn skipped_work_identifies_memory_pressure_and_retry_options() {
    let completion = export_completion(&ExportCompletionInputs {
        coverage: &clean_full_source_coverage(),
        artifacts: ArtifactCoverage::default(),
        recovery: &RecoveryCoverage {
            memory_limited_cases: 2,
            ..RecoveryCoverage::default()
        },
        tshark_required: false,
        tshark: &tshark_objects::Collection::default(),
        tshark_error: None,
        blocking_limitations: 0,
        evidence: EvidenceCoverage::default(),
    });
    assert!(!completion.complete);
    assert!(
        completion
            .incomplete_components
            .iter()
            .any(|part| part.component == "recovery_memory"
                && part.reason.contains("2 cases")
                && part.reason.contains("--refresh"))
    );
}

#[test]
fn optional_tshark_failure_keeps_native_completion_successful() {
    let coverage = clean_full_source_coverage();
    let completion = export_completion(&ExportCompletionInputs {
        coverage: &coverage,
        artifacts: ArtifactCoverage::default(),
        recovery: &RecoveryCoverage::default(),
        tshark_required: false,
        tshark: &tshark_objects::Collection::default(),
        tshark_error: Some("TShark executable not found: tshark"),
        blocking_limitations: 0,
        evidence: EvidenceCoverage::default(),
    });

    assert!(completion.complete);
    assert!(completion.incomplete_components.is_empty());
}

#[test]
fn required_tshark_failure_reports_an_incomplete_component() {
    let coverage = clean_full_source_coverage();
    let completion = export_completion(&ExportCompletionInputs {
        coverage: &coverage,
        artifacts: ArtifactCoverage::default(),
        recovery: &RecoveryCoverage::default(),
        tshark_required: true,
        tshark: &tshark_objects::Collection::default(),
        tshark_error: Some("TShark executable not found: tshark"),
        blocking_limitations: 0,
        evidence: EvidenceCoverage::default(),
    });

    assert!(!completion.complete);
    assert!(completion.incomplete_components.iter().any(|component| {
        component.component == "tshark_export" && component.reason.contains("not found")
    }));
}

#[test]
fn required_tshark_success_allows_native_completion() {
    let coverage = clean_full_source_coverage();
    let collection = tshark_objects::Collection {
        export_status: Some(crate::workbench::ObjectExportStatus::Complete),
        ..tshark_objects::Collection::default()
    };
    let completion = export_completion(&ExportCompletionInputs {
        coverage: &coverage,
        artifacts: ArtifactCoverage::default(),
        recovery: &RecoveryCoverage::default(),
        tshark_required: true,
        tshark: &collection,
        tshark_error: None,
        blocking_limitations: 0,
        evidence: EvidenceCoverage::default(),
    });

    assert!(completion.complete);
    assert!(completion.incomplete_components.is_empty());
}
