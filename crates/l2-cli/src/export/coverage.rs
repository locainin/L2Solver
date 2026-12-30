//! Account for source, search, resource, and extraction completion coverage

mod recovery;

pub use recovery::RecoveryCoverage;
pub(super) use recovery::{PerCaseBudgetRange, RecoveryCaseKind, RecoveryResourceCoverage};

use super::{
    artifact_collection::{ArtifactCoverage, ArtifactLimits},
    evidence::EvidenceCoverage,
    summary::summary_text,
    tshark_objects,
};
use crate::workbench;
use serde::Serialize;
use std::{error::Error, io};

pub(super) struct ExportCompletion {
    pub(super) complete: bool,
    pub(super) incomplete_components: Vec<IncompleteComponent>,
    pub(super) tshark_required: bool,
}

#[derive(Serialize)]
pub(super) struct IncompleteComponent {
    pub(super) component: &'static str,
    pub(super) reason: String,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct DiscoveryCoverage {
    pub(super) scope: &'static str,
    pub(super) status: &'static str,
    pub(super) flow_cases_processed: u64,
    pub(super) limits: ArtifactLimits,
    pub(super) artifacts: ArtifactCoverage,
    pub(super) recovery: RecoveryCoverage,
    pub(super) evidence: EvidenceCoverage,
}

#[derive(Clone, Copy)]
pub(super) struct ExportCompletionInputs<'a> {
    pub(super) coverage: &'a workbench::full_source::FullSourceCoverage,
    pub(super) artifacts: ArtifactCoverage,
    pub(super) recovery: &'a RecoveryCoverage,
    pub(super) tshark_required: bool,
    pub(super) tshark: &'a tshark_objects::Collection,
    pub(super) tshark_error: Option<&'a str>,
    pub(super) blocking_limitations: u64,
    pub(super) evidence: EvidenceCoverage,
}

fn incomplete_if(
    complete: bool,
    component: &'static str,
    reason: impl FnOnce() -> String,
) -> Option<IncompleteComponent> {
    (!complete).then(|| IncompleteComponent {
        component,
        reason: reason(),
    })
}

pub(super) fn export_completion(inputs: &ExportCompletionInputs<'_>) -> ExportCompletion {
    let flags = [
        flow_analysis_complete(inputs.coverage),
        cohort_analysis_complete(inputs.coverage),
        inputs.recovery.is_complete(),
        !inputs.tshark_required || tshark_is_complete(inputs.tshark, inputs.tshark_error),
        inputs.artifacts.references_omitted == 0,
        inputs.evidence.omitted_cases == 0,
        inputs.blocking_limitations == 0,
    ];
    let mut incomplete_components = source_incomplete_components(inputs.coverage);
    incomplete_components.extend(component_omissions(inputs, flags));
    ExportCompletion {
        complete: flags.into_iter().all(|flag| flag),
        incomplete_components,
        tshark_required: inputs.tshark_required,
    }
}

fn component_omissions(
    inputs: &ExportCompletionInputs<'_>,
    [
        flows,
        cohorts,
        recovery_ok,
        tshark_ok,
        artifacts_ok,
        evidence_ok,
        limits_ok,
    ]: [bool; 7],
) -> impl Iterator<Item = IncompleteComponent> {
    let ExportCompletionInputs {
        coverage,
        artifacts,
        recovery,
        tshark,
        tshark_error,
        blocking_limitations,
        evidence,
        ..
    } = *inputs;
    [
        incomplete_if(flows, "flow_analysis", || flow_analysis_reason(coverage)),
        incomplete_if(cohorts, "cohort_analysis", || cohort_analysis_reason(coverage)),
        incomplete_if(recovery.memory_limited_cases == 0, "recovery_memory", || {
            format!(
                "Memory pressure interrupted recovery in {} {}. Retry a workspace with --resume and --jobs 1 or a larger --execution-memory-limit. For a disposable run, use --refresh --jobs 1",
                recovery.memory_limited_cases,
                if recovery.memory_limited_cases == 1 { "case" } else { "cases" }
            )
        }),
        incomplete_if(recovery_ok, "recovery", || {
            format!(
                "{} flow Cases with incomplete Case evidence collection, {} with incomplete discovery input coverage, {} with non-exhaustive search, {} with incomplete rule application, and {} with incomplete report details; {} cohort Cases with incomplete Case evidence collection, {} with incomplete discovery input coverage, {} with non-exhaustive search, {} with incomplete rule application, and {} with incomplete report details; {} framing input runs and {} record input frames omitted, {} total recovery omissions",
                recovery.flow_cases_with_incomplete_case_evidence_collection,
                recovery.flow_cases_with_incomplete_discovery_input_coverage,
                recovery.flow_cases_with_non_exhaustive_search,
                recovery.flow_cases_with_incomplete_application,
                recovery.flow_cases_with_incomplete_report_details,
                recovery.cohort_cases_with_incomplete_case_evidence_collection,
                recovery.cohort_cases_with_incomplete_discovery_input_coverage,
                recovery.cohort_cases_with_non_exhaustive_search,
                recovery.cohort_cases_with_incomplete_application,
                recovery.cohort_cases_with_incomplete_report_details,
                recovery.omitted_framing_input_runs,
                recovery.omitted_record_input_frames,
                recovery.omissions,
            )
        }),
        incomplete_if(tshark_ok, "tshark_export", || {
            tshark_error.map_or_else(
                || format!("{} issue(s), {} object(s) skipped", tshark.issues.len(), tshark.skipped),
                summary_text,
            )
        }),
        incomplete_if(artifacts_ok, "artifact_retention", || {
            format!("{} artifact references omitted", artifacts.references_omitted)
        }),
        incomplete_if(evidence_ok, "case_evidence", || {
            format!(
                "{} of {} Case records omitted from {} ({} compressed bytes omitted; {} byte aggregate budget)",
                evidence.omitted_cases,
                evidence.selected_cases,
                super::evidence::SIDECAR_FILE_NAME,
                evidence.omitted_bytes,
                evidence.budget_bytes
            )
        }),
        incomplete_if(limits_ok, "blocking_limitations", || {
            format!("{blocking_limitations} blocking limitations; see limitations.txt")
        }),
    ]
    .into_iter()
    .flatten()
}

fn flow_analysis_reason(coverage: &workbench::full_source::FullSourceCoverage) -> String {
    let flow_recon_incomplete =
        !reconstruction_is_complete(&flow_reconstruction_coverage(coverage))
            || !reconstruction_is_complete(
                &coverage
                    .analysis
                    .supplementary_pages
                    .reconstruction_omissions,
            );
    let source_incomplete = l2_workbench::capture_collection::reports_incomplete_collection(
        coverage.source.collection_summary,
    );
    format!(
        "{} incomplete flows, {} omitted records, {} range-omission flows, reconstruction_incomplete={}, source_collection_incomplete={}",
        coverage.analysis.incomplete_flows,
        coverage.analysis.omitted_flow_records,
        coverage.analysis.range_omission_flows,
        flow_recon_incomplete,
        source_incomplete
    )
}

fn cohort_analysis_reason(coverage: &workbench::full_source::FullSourceCoverage) -> String {
    coverage.cohort_analysis.map_or_else(
        || String::from("cohort analysis was not run"),
        |cohorts| {
            let recon_incomplete = !reconstruction_is_complete(&coverage.cohort_reconstruction);
            format!(
                "{} incomplete groups, {} split groups, {} incomplete chunks, {} omitted records, {} singleton chunks skipped, {} oversized flows skipped, reconstruction_incomplete={}",
                cohorts.incomplete_groups,
                cohorts.split_groups,
                cohorts.incomplete_chunks,
                cohorts.omitted_records,
                cohorts.singleton_chunks_skipped,
                cohorts.oversized_flows_skipped,
                recon_incomplete
            )
        },
    )
}

pub(super) fn source_collection_drop_counts(
    collection: l2_pcap::CollectionSummary,
) -> [(u64, &'static str, &'static str, &'static str); 6] {
    [
        (
            collection.incomplete_sections,
            "incomplete collection sections",
            "Source reports ",
            " incomplete collection sections",
        ),
        (
            collection.packet_block_packets_dropped,
            "packets reported dropped between obsolete Packet Blocks",
            "Obsolete Packet Blocks report ",
            " packets dropped between captured packets",
        ),
        (
            collection.packet_blocks_with_unavailable_drop_count,
            "obsolete Packet Blocks have unavailable drop counts",
            "",
            " obsolete Packet Blocks have an unavailable drop count",
        ),
        (
            collection.enhanced_packet_packets_dropped.unwrap_or(0),
            "packets reported dropped between enhanced packets",
            "Enhanced Packet Blocks report ",
            " packets dropped between captured packets",
        ),
        (
            collection
                .interface_statistics_interface_dropped
                .unwrap_or(0),
            "interface drops reported in cumulative statistics",
            "Interface Statistics Blocks report ",
            " cumulative interface drops",
        ),
        (
            collection.interface_statistics_os_dropped.unwrap_or(0),
            "operating-system drops reported in cumulative statistics",
            "Interface Statistics Blocks report ",
            " cumulative operating-system drops",
        ),
    ]
}

fn source_incomplete_components(
    coverage: &workbench::full_source::FullSourceCoverage,
) -> Vec<IncompleteComponent> {
    let collection = coverage.source.collection_summary;
    if !l2_workbench::capture_collection::reports_incomplete_collection(collection) {
        return Vec::new();
    }
    let mut reasons: Vec<String> = source_collection_drop_counts(collection)
        .into_iter()
        .filter(|(count, ..)| *count != 0)
        .map(|(count, label, ..)| format!("{count} {label}"))
        .collect();
    if reasons.is_empty() {
        reasons.push("source-declared packet loss".into());
    }
    vec![IncompleteComponent {
        component: "source_collection",
        reason: reasons.join("; "),
    }]
}

pub(super) fn tshark_is_complete(
    collection: &tshark_objects::Collection,
    error: Option<&str>,
) -> bool {
    error.is_none()
        && collection.issues.is_empty()
        && !collection.scan_limit_reached
        && collection.export_status == Some(workbench::ObjectExportStatus::Complete)
}

pub(super) const fn discovery_coverage(
    coverage: &workbench::full_source::FullSourceCoverage,
    artifacts: ArtifactCoverage,
    limits: ArtifactLimits,
    recovery: &RecoveryCoverage,
    tshark_complete: bool,
    evidence: EvidenceCoverage,
) -> DiscoveryCoverage {
    let complete = flow_analysis_complete(coverage)
        && cohort_analysis_complete(coverage)
        && recovery.is_complete()
        && tshark_complete
        && artifacts.references_omitted == 0
        && evidence.omitted_cases == 0;
    DiscoveryCoverage {
        scope: "retained_supported_transport_flow_cases_bounded_unordered_source_scope_ip_pair_cohorts_and_known_tshark_object_types",
        status: if complete { "complete" } else { "partial" },
        flow_cases_processed: coverage.analysis.flows,
        limits,
        artifacts,
        recovery: *recovery,
        evidence,
    }
}

pub(super) const fn flow_analysis_complete(
    coverage: &workbench::full_source::FullSourceCoverage,
) -> bool {
    coverage.analysis.incomplete_flows == 0
        && coverage.analysis.omitted_flow_records == 0
        && coverage.analysis.range_omission_flows == 0
        && reconstruction_is_complete(&flow_reconstruction_coverage(coverage))
        && reconstruction_is_complete(
            &coverage
                .analysis
                .supplementary_pages
                .reconstruction_omissions,
        )
        && !l2_workbench::capture_collection::reports_incomplete_collection(
            coverage.source.collection_summary,
        )
}

pub(super) const fn flow_reconstruction_coverage(
    coverage: &workbench::full_source::FullSourceCoverage,
) -> workbench::full_source::ReconstructionOmissionCoverage {
    workbench::full_source::ReconstructionOmissionCoverage {
        cases: coverage.analysis.flows,
        cases_with_omissions: coverage.analysis.reconstruction_omission_flows,
        omitted_tcp_records: coverage.analysis.omitted_tcp_records,
        omitted_fragments: coverage.analysis.omitted_fragments,
        omitted_sequence_ranges: coverage.analysis.omitted_sequence_ranges,
        omitted_tcp_bytes: coverage.analysis.omitted_tcp_bytes,
        omitted_tcp_observations: coverage.analysis.omitted_tcp_observations,
        omitted_fragment_bytes: coverage.analysis.omitted_fragment_bytes,
        omitted_fragment_observations: coverage.analysis.omitted_fragment_observations,
        unmeasured_omitted_ranges: coverage.analysis.unmeasured_omitted_ranges,
        omitted_state_observations: coverage.analysis.omitted_state_observations,
    }
}

pub(super) const fn reconstruction_is_complete(
    coverage: &workbench::full_source::ReconstructionOmissionCoverage,
) -> bool {
    coverage.omitted_tcp_records == 0
        && coverage.omitted_fragments == 0
        && coverage.omitted_sequence_ranges == 0
        && coverage.omitted_tcp_bytes == 0
        && coverage.omitted_tcp_observations == 0
        && coverage.omitted_fragment_bytes == 0
        && coverage.omitted_fragment_observations == 0
        && coverage.unmeasured_omitted_ranges == 0
        && coverage.omitted_state_observations == 0
}

pub(super) fn retention_limit_names(
    limits: &[l2_workbench::reconstruction::RecordRetentionLimit],
) -> String {
    if limits.is_empty() {
        return String::from("none reported");
    }
    limits
        .iter()
        .map(|limit| match limit {
            l2_workbench::reconstruction::RecordRetentionLimit::Frames => "frames",
            l2_workbench::reconstruction::RecordRetentionLimit::Bytes => "bytes",
            l2_workbench::reconstruction::RecordRetentionLimit::Units => "units",
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) const fn cohort_analysis_complete(
    coverage: &workbench::full_source::FullSourceCoverage,
) -> bool {
    let Some(cohorts) = &coverage.cohort_analysis else {
        return false;
    };
    cohorts.incomplete_groups == 0
        && cohorts.complete_groups == cohorts.multi_flow_groups
        && cohorts.split_groups == 0
        && cohorts.incomplete_chunks == 0
        && cohorts.omitted_records == 0
        && cohorts.singleton_chunks_skipped == 0
        && cohorts.oversized_flows_skipped == 0
        && reconstruction_is_complete(&coverage.cohort_reconstruction)
}

pub(super) fn coverage_add(value: u64, increment: u64) -> Result<u64, Box<dyn Error>> {
    value
        .checked_add(increment)
        .ok_or_else(|| io::Error::other("export recovery coverage count overflow").into())
}
