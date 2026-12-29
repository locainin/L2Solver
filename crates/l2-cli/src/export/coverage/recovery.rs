//! Recovery and per-case resource coverage counters

use super::coverage_add;
use crate::workbench;
use serde::{Deserialize, Serialize};
use std::error::Error;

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

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::export) struct RecoveryCoverage {
    #[serde(default)]
    pub(in crate::export) memory_limited_cases: u64,
    pub(in crate::export) flow_cases: u64,
    pub(in crate::export) cohort_cases: u64,
    pub(in crate::export) flow_cases_with_incomplete_case_evidence_collection: u64,
    pub(in crate::export) cohort_cases_with_incomplete_case_evidence_collection: u64,
    pub(in crate::export) flow_cases_with_incomplete_discovery_input_coverage: u64,
    pub(in crate::export) cohort_cases_with_incomplete_discovery_input_coverage: u64,
    pub(in crate::export) flow_cases_with_non_exhaustive_search: u64,
    pub(in crate::export) cohort_cases_with_non_exhaustive_search: u64,
    pub(in crate::export) flow_cases_with_incomplete_report_details: u64,
    pub(in crate::export) cohort_cases_with_incomplete_report_details: u64,
    pub(in crate::export) omitted_framing_input_runs: u64,
    pub(in crate::export) omitted_record_input_frames: u64,
    #[serde(default)]
    pub(in crate::export) record_learning_frames_not_sampled: u64,
    pub(in crate::export) candidates: u64,
    pub(in crate::export) complete_negative_transform_searches: u64,
    pub(in crate::export) validated_artifacts: u64,
    pub(in crate::export) omissions: u64,
    pub(in crate::export) cycle_skips: u64,
    pub(in crate::export) resources: RecoveryResourceCoverage,
}

impl RecoveryCoverage {
    pub(in crate::export) fn merge(&mut self, other: &Self) -> Result<(), Box<dyn Error>> {
        let mut merged = *self;
        merge_coverage_counts!(
            merged, other;
            flow_cases, cohort_cases, memory_limited_cases,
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

    pub(in crate::export) fn record(
        &mut self,
        outcome: &workbench::RecoveryRunSummary,
        kind: RecoveryCaseKind,
    ) -> Result<(), Box<dyn Error>> {
        let case_count = match kind {
            RecoveryCaseKind::Flow => &mut self.flow_cases,
            RecoveryCaseKind::Cohort => &mut self.cohort_cases,
        };
        *case_count = coverage_add(*case_count, 1)?;
        if outcome.memory_limited {
            self.memory_limited_cases = coverage_add(self.memory_limited_cases, 1)?;
        }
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

    pub(in crate::export) const fn is_complete(&self) -> bool {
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
            && self.memory_limited_cases == 0
            && self.omissions == 0
    }
}

#[derive(Clone, Copy)]
pub(in crate::export) enum RecoveryCaseKind {
    Flow,
    Cohort,
}

/// Exact resource budgets and work totals summed across analyzed Cases
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::export) struct RecoveryResourceCoverage {
    pub(in crate::export) recovery_cases: u64,
    pub(in crate::export) input_bytes_per_item_by_case: PerCaseBudgetRange,
    pub(in crate::export) output_bytes_per_candidate_by_case: PerCaseBudgetRange,
    pub(in crate::export) work_bytes_per_case: PerCaseBudgetRange,
    pub(in crate::export) work_bytes_charged_total: u64,
    pub(in crate::export) work_bytes_remaining_total: u64,
    pub(in crate::export) case_index_work_units_per_case: PerCaseBudgetRange,
    pub(in crate::export) case_index_work_units_charged_total: u64,
    pub(in crate::export) case_index_work_units_remaining_total: u64,
    pub(in crate::export) record_phase_work_per_case: PerCaseBudgetRange,
    pub(in crate::export) record_phase_work_charged_total: u64,
    pub(in crate::export) record_phase_work_remaining_total: u64,
    pub(in crate::export) candidate_task_identity_bytes_per_case: PerCaseBudgetRange,
    pub(in crate::export) candidate_task_identity_bytes_charged_total: u64,
    pub(in crate::export) candidate_task_identity_bytes_remaining_total: u64,
    pub(in crate::export) transform_proposal_identity_bytes_per_case: PerCaseBudgetRange,
    pub(in crate::export) transform_proposal_identity_bytes_charged_total: u64,
    pub(in crate::export) transform_proposal_identity_bytes_remaining_total: u64,
    pub(in crate::export) transform_proposal_associations_per_case: PerCaseBudgetRange,
    pub(in crate::export) transform_proposal_associations_charged_total: u64,
    pub(in crate::export) transform_proposal_associations_remaining_total: u64,
    pub(in crate::export) parent_links_per_case: PerCaseBudgetRange,
    pub(in crate::export) parent_links_retained_total: u64,
    pub(in crate::export) parent_links_remaining_total: u64,
    pub(in crate::export) lineage_work_per_case: PerCaseBudgetRange,
    pub(in crate::export) lineage_work_charged_total: u64,
    pub(in crate::export) lineage_work_remaining_total: u64,
    pub(in crate::export) context_aliases_per_case: PerCaseBudgetRange,
    pub(in crate::export) context_aliases_retained_total: u64,
    pub(in crate::export) context_aliases_remaining_total: u64,
    pub(in crate::export) pending_origin_links_per_case: PerCaseBudgetRange,
    pub(in crate::export) pending_origin_links_retained_total: u64,
    pub(in crate::export) pending_origin_links_remaining_total: u64,
    pub(in crate::export) depth_limit_per_case: PerCaseBudgetRange,
}

impl RecoveryResourceCoverage {
    pub(in crate::export) fn has_single_case_ranges(&self) -> bool {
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
pub(in crate::export) struct PerCaseBudgetRange {
    pub(in crate::export) minimum: Option<u64>,
    pub(in crate::export) maximum: Option<u64>,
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
