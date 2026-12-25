//! Account for source, search, resource, and extraction completion coverage

use super::{
    artifact_collection::{ArtifactCoverage, ArtifactLimits},
    evidence::EvidenceCoverage,
    summary::summary_text,
    tshark_objects,
};
use crate::workbench;
use serde::{Deserialize, Serialize};
use std::{error::Error, io};

macro_rules! merge_coverage_counts {
    ($target:ident, $source:ident; $($field:ident),+ $(,)?) => {
        $($target.$field = coverage_add($target.$field, $source.$field)?;)+
    };
}

macro_rules! merge_budget_ranges {
    ($target:ident, $source:ident; $($field:ident),+ $(,)?) => {
        $($target.$field.merge(&$source.$field);)+
    };
}

macro_rules! record_usize_totals {
    ($target:expr, $source:expr; $($dst:ident => $src:expr),+ $(,)?) => {
        $($target.$dst = coverage_add($target.$dst, u64::try_from($src)?)?;)+
    };
}

macro_rules! record_budget_ranges {
    ($target:expr; $($dst:ident => $src:expr),+ $(,)?) => {
        $($target.$dst.record(u64::try_from($src)?);)+
    };
}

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

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoveryCoverage {
    pub(super) flow_cases: u64,
    pub(super) cohort_cases: u64,
    pub(super) flow_cases_with_incomplete_case_evidence_collection: u64,
    pub(super) cohort_cases_with_incomplete_case_evidence_collection: u64,
    pub(super) flow_cases_with_incomplete_discovery_input_coverage: u64,
    pub(super) cohort_cases_with_incomplete_discovery_input_coverage: u64,
    pub(super) flow_cases_with_non_exhaustive_search: u64,
    pub(super) cohort_cases_with_non_exhaustive_search: u64,
    pub(super) flow_cases_with_incomplete_report_details: u64,
    pub(super) cohort_cases_with_incomplete_report_details: u64,
    pub(super) omitted_framing_input_runs: u64,
    pub(super) omitted_record_input_frames: u64,
    #[serde(default)]
    pub(super) record_learning_frames_not_sampled: u64,
    pub(super) candidates: u64,
    pub(super) complete_negative_transform_searches: u64,
    pub(super) validated_artifacts: u64,
    pub(super) omissions: u64,
    pub(super) cycle_skips: u64,
    pub(super) resources: RecoveryResourceCoverage,
}

impl RecoveryCoverage {
    pub(super) fn merge(&mut self, other: &Self) -> Result<(), Box<dyn Error>> {
        let mut merged = *self;
        merge_coverage_counts!(
            merged, other;
            flow_cases, cohort_cases,
            flow_cases_with_incomplete_case_evidence_collection,
            cohort_cases_with_incomplete_case_evidence_collection,
            flow_cases_with_incomplete_discovery_input_coverage,
            cohort_cases_with_incomplete_discovery_input_coverage,
            flow_cases_with_non_exhaustive_search,
            cohort_cases_with_non_exhaustive_search,
            flow_cases_with_incomplete_report_details,
            cohort_cases_with_incomplete_report_details,
            omitted_framing_input_runs, omitted_record_input_frames,
            record_learning_frames_not_sampled, candidates,
            complete_negative_transform_searches, validated_artifacts,
            omissions, cycle_skips,
        );
        merged.resources.merge(&other.resources)?;
        *self = merged;
        Ok(())
    }

    pub(super) fn record(
        &mut self,
        outcome: &workbench::RecoveryRunSummary,
        kind: RecoveryCaseKind,
    ) -> Result<(), Box<dyn Error>> {
        let case_count = match kind {
            RecoveryCaseKind::Flow => &mut self.flow_cases,
            RecoveryCaseKind::Cohort => &mut self.cohort_cases,
        };
        *case_count = coverage_add(*case_count, 1)?;
        self.record_status_counts(outcome, kind)?;
        self.record_discovery_input_omissions(outcome)?;
        record_usize_totals!(
            self, outcome;
            candidates => outcome.candidate_count,
            complete_negative_transform_searches => outcome.complete_negative_transform_searches,
            validated_artifacts => outcome.validated_artifact_count,
            omissions => outcome.omissions().len(),
            cycle_skips => outcome.cycle_skips,
        );
        self.resources.record(&outcome.resources)
    }

    fn record_status_counts(
        &mut self,
        outcome: &workbench::RecoveryRunSummary,
        kind: RecoveryCaseKind,
    ) -> Result<(), Box<dyn Error>> {
        let discovery = outcome.discovery;
        let statuses = [
            outcome.case_evidence_collection_complete,
            discovery.input_coverage_complete,
            discovery.search_exhaustive_within_plan,
            discovery.report_details_complete,
        ];
        let incomplete = match kind {
            RecoveryCaseKind::Flow => [
                &mut self.flow_cases_with_incomplete_case_evidence_collection,
                &mut self.flow_cases_with_incomplete_discovery_input_coverage,
                &mut self.flow_cases_with_non_exhaustive_search,
                &mut self.flow_cases_with_incomplete_report_details,
            ],
            RecoveryCaseKind::Cohort => [
                &mut self.cohort_cases_with_incomplete_case_evidence_collection,
                &mut self.cohort_cases_with_incomplete_discovery_input_coverage,
                &mut self.cohort_cases_with_non_exhaustive_search,
                &mut self.cohort_cases_with_incomplete_report_details,
            ],
        };
        for (count, complete) in incomplete.into_iter().zip(statuses) {
            if !complete {
                *count = coverage_add(*count, 1)?;
            }
        }
        Ok(())
    }

    fn record_discovery_input_omissions(
        &mut self,
        outcome: &workbench::RecoveryRunSummary,
    ) -> Result<(), Box<dyn Error>> {
        for omission in outcome.omissions() {
            let (target, delta) = match omission {
                workbench::RecoveryOmission::FramingDiscoveryInputs { omitted_runs, .. } => {
                    (&mut self.omitted_framing_input_runs, *omitted_runs)
                }
                workbench::RecoveryOmission::RecordDiscoveryInputs { omitted_frames, .. } => {
                    (&mut self.omitted_record_input_frames, *omitted_frames)
                }
                workbench::RecoveryOmission::RecordDiscoveryLearningSample {
                    unsampled_frames,
                    ..
                } => (
                    &mut self.record_learning_frames_not_sampled,
                    *unsampled_frames,
                ),
                _ => continue,
            };
            *target = coverage_add(*target, u64::try_from(delta)?)?;
        }
        Ok(())
    }

    pub(super) const fn is_complete(&self) -> bool {
        self.flow_cases_with_incomplete_case_evidence_collection == 0
            && self.cohort_cases_with_incomplete_case_evidence_collection == 0
            && self.flow_cases_with_incomplete_discovery_input_coverage == 0
            && self.cohort_cases_with_incomplete_discovery_input_coverage == 0
            && self.flow_cases_with_non_exhaustive_search == 0
            && self.cohort_cases_with_non_exhaustive_search == 0
            && self.flow_cases_with_incomplete_report_details == 0
            && self.cohort_cases_with_incomplete_report_details == 0
            && self.omitted_framing_input_runs == 0
            && self.omitted_record_input_frames == 0
            && self.omissions == 0
    }
}

#[derive(Clone, Copy)]
pub(super) enum RecoveryCaseKind {
    Flow,
    Cohort,
}

/// Exact resource budgets and work totals summed across analyzed Cases
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoveryResourceCoverage {
    pub(super) recovery_cases: u64,
    pub(super) input_bytes_per_item_by_case: PerCaseBudgetRange,
    pub(super) output_bytes_per_candidate_by_case: PerCaseBudgetRange,
    pub(super) work_bytes_per_case: PerCaseBudgetRange,
    pub(super) work_bytes_charged_total: u64,
    pub(super) work_bytes_remaining_total: u64,
    pub(super) case_index_work_units_per_case: PerCaseBudgetRange,
    pub(super) case_index_work_units_charged_total: u64,
    pub(super) case_index_work_units_remaining_total: u64,
    pub(super) record_phase_work_per_case: PerCaseBudgetRange,
    pub(super) record_phase_work_charged_total: u64,
    pub(super) record_phase_work_remaining_total: u64,
    pub(super) candidate_task_identity_bytes_per_case: PerCaseBudgetRange,
    pub(super) candidate_task_identity_bytes_charged_total: u64,
    pub(super) candidate_task_identity_bytes_remaining_total: u64,
    pub(super) transform_proposal_identity_bytes_per_case: PerCaseBudgetRange,
    pub(super) transform_proposal_identity_bytes_charged_total: u64,
    pub(super) transform_proposal_identity_bytes_remaining_total: u64,
    pub(super) transform_proposal_associations_per_case: PerCaseBudgetRange,
    pub(super) transform_proposal_associations_charged_total: u64,
    pub(super) transform_proposal_associations_remaining_total: u64,
    pub(super) parent_links_per_case: PerCaseBudgetRange,
    pub(super) parent_links_retained_total: u64,
    pub(super) parent_links_remaining_total: u64,
    pub(super) lineage_work_per_case: PerCaseBudgetRange,
    pub(super) lineage_work_charged_total: u64,
    pub(super) lineage_work_remaining_total: u64,
    pub(super) context_aliases_per_case: PerCaseBudgetRange,
    pub(super) context_aliases_retained_total: u64,
    pub(super) context_aliases_remaining_total: u64,
    pub(super) pending_origin_links_per_case: PerCaseBudgetRange,
    pub(super) pending_origin_links_retained_total: u64,
    pub(super) pending_origin_links_remaining_total: u64,
    pub(super) depth_limit_per_case: PerCaseBudgetRange,
}

impl RecoveryResourceCoverage {
    pub(super) fn has_single_case_ranges(&self) -> bool {
        self.recovery_cases == 1
            && [
                &self.input_bytes_per_item_by_case,
                &self.output_bytes_per_candidate_by_case,
                &self.work_bytes_per_case,
                &self.case_index_work_units_per_case,
                &self.record_phase_work_per_case,
                &self.candidate_task_identity_bytes_per_case,
                &self.transform_proposal_identity_bytes_per_case,
                &self.transform_proposal_associations_per_case,
                &self.parent_links_per_case,
                &self.lineage_work_per_case,
                &self.context_aliases_per_case,
                &self.pending_origin_links_per_case,
                &self.depth_limit_per_case,
            ]
            .into_iter()
            .all(PerCaseBudgetRange::is_single_case)
    }

    fn merge(&mut self, other: &Self) -> Result<(), Box<dyn Error>> {
        let mut merged = *self;
        merge_coverage_counts!(
            merged, other;
            recovery_cases,
            work_bytes_charged_total, work_bytes_remaining_total,
            case_index_work_units_charged_total, case_index_work_units_remaining_total,
            record_phase_work_charged_total, record_phase_work_remaining_total,
            candidate_task_identity_bytes_charged_total,
            candidate_task_identity_bytes_remaining_total,
            transform_proposal_identity_bytes_charged_total,
            transform_proposal_identity_bytes_remaining_total,
            transform_proposal_associations_charged_total,
            transform_proposal_associations_remaining_total,
            parent_links_retained_total, parent_links_remaining_total,
            lineage_work_charged_total, lineage_work_remaining_total,
            context_aliases_retained_total, context_aliases_remaining_total,
            pending_origin_links_retained_total, pending_origin_links_remaining_total,
        );
        merge_budget_ranges!(
            merged, other;
            input_bytes_per_item_by_case, output_bytes_per_candidate_by_case,
            work_bytes_per_case, case_index_work_units_per_case, record_phase_work_per_case,
            candidate_task_identity_bytes_per_case, transform_proposal_identity_bytes_per_case,
            transform_proposal_associations_per_case, parent_links_per_case,
            lineage_work_per_case, context_aliases_per_case,
            pending_origin_links_per_case, depth_limit_per_case,
        );
        *self = merged;
        Ok(())
    }

    fn record(
        &mut self,
        resources: &workbench::RecoveryResourceSummary,
    ) -> Result<(), Box<dyn Error>> {
        self.recovery_cases = coverage_add(self.recovery_cases, 1)?;
        record_budget_ranges!(
            self;
            input_bytes_per_item_by_case => resources.max_input_bytes,
            output_bytes_per_candidate_by_case => resources.max_output_bytes,
            work_bytes_per_case => resources.max_work_bytes,
            case_index_work_units_per_case => resources.max_case_index_work_units,
            record_phase_work_per_case => resources.max_record_phase_work,
            candidate_task_identity_bytes_per_case => resources.max_candidate_task_identity_bytes,
            transform_proposal_identity_bytes_per_case =>
                resources.max_transform_proposal_identity_bytes,
            transform_proposal_associations_per_case =>
                resources.max_transform_proposal_associations,
            parent_links_per_case => resources.max_parent_links,
            lineage_work_per_case => resources.max_lineage_work,
            context_aliases_per_case => resources.max_context_aliases,
            pending_origin_links_per_case => resources.max_pending_origin_links,
            depth_limit_per_case => resources.max_depth,
        );
        record_usize_totals!(
            self, resources;
            work_bytes_charged_total => resources.work_charged_bytes,
            work_bytes_remaining_total => resources.work_remaining_bytes,
            case_index_work_units_charged_total => resources.case_index_work_units_charged,
            case_index_work_units_remaining_total => resources.case_index_work_units_remaining,
            record_phase_work_charged_total => resources.record_phase_work_charged,
            record_phase_work_remaining_total => resources.record_phase_work_remaining,
            candidate_task_identity_bytes_charged_total =>
                resources.candidate_task_identity_bytes_charged,
            candidate_task_identity_bytes_remaining_total =>
                resources.candidate_task_identity_bytes_remaining,
            transform_proposal_identity_bytes_charged_total =>
                resources.transform_proposal_identity_bytes_charged,
            transform_proposal_identity_bytes_remaining_total =>
                resources.transform_proposal_identity_bytes_remaining,
            transform_proposal_associations_charged_total =>
                resources.transform_proposal_associations_charged,
            transform_proposal_associations_remaining_total =>
                resources.transform_proposal_associations_remaining,
            parent_links_retained_total => resources.parent_links_retained,
            parent_links_remaining_total => resources.parent_links_remaining,
            lineage_work_charged_total => resources.lineage_work_charged,
            lineage_work_remaining_total => resources.lineage_work_remaining,
            context_aliases_retained_total => resources.context_aliases_retained,
            context_aliases_remaining_total => resources.context_aliases_remaining,
            pending_origin_links_retained_total => resources.pending_origin_links_retained,
            pending_origin_links_remaining_total => resources.pending_origin_links_remaining,
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PerCaseBudgetRange {
    pub(super) minimum: Option<u64>,
    pub(super) maximum: Option<u64>,
}

impl PerCaseBudgetRange {
    const fn is_single_case(&self) -> bool {
        matches!((self.minimum, self.maximum), (Some(minimum), Some(maximum)) if minimum <= maximum)
    }

    fn merge(&mut self, other: &Self) {
        self.minimum = match (self.minimum, other.minimum) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        };
        self.maximum = match (self.maximum, other.maximum) {
            (Some(left), Some(right)) => Some(left.max(right)),
            (left, right) => left.or(right),
        };
    }

    fn record(&mut self, value: u64) {
        self.minimum = Some(self.minimum.map_or(value, |current| current.min(value)));
        self.maximum = Some(self.maximum.map_or(value, |current| current.max(value)));
    }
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
        incomplete_if(recovery_ok, "recovery", || {
            format!(
                "{} flow Cases with incomplete Case evidence collection, {} with incomplete discovery input coverage, {} with non-exhaustive search, and {} with incomplete report details; {} cohort Cases with incomplete Case evidence collection, {} with incomplete discovery input coverage, {} with non-exhaustive search, and {} with incomplete report details; {} framing input runs and {} record input frames omitted, {} total recovery omissions",
                recovery.flow_cases_with_incomplete_case_evidence_collection,
                recovery.flow_cases_with_incomplete_discovery_input_coverage,
                recovery.flow_cases_with_non_exhaustive_search,
                recovery.flow_cases_with_incomplete_report_details,
                recovery.cohort_cases_with_incomplete_case_evidence_collection,
                recovery.cohort_cases_with_incomplete_discovery_input_coverage,
                recovery.cohort_cases_with_non_exhaustive_search,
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
