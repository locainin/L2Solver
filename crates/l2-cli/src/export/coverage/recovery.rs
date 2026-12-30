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

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCoverage {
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
    #[serde(default)]
    pub(in crate::export) flow_cases_with_incomplete_application: u64,
    #[serde(default)]
    pub(in crate::export) cohort_cases_with_incomplete_application: u64,
    pub(in crate::export) flow_cases_with_incomplete_report_details: u64,
    pub(in crate::export) cohort_cases_with_incomplete_report_details: u64,
    pub(in crate::export) omitted_framing_input_runs: u64,
    pub(in crate::export) omitted_record_input_frames: u64,
    #[serde(default)]
    pub(in crate::export) unexamined_frame_occurrences: u64,
    #[serde(default)]
    pub(in crate::export) inconclusive_frame_transforms: u64,
    #[serde(default)]
    pub(in crate::export) record_learning_frames_not_sampled: u64,
    #[serde(default)]
    pub(crate) grouped_frame_negatives: u64,
    pub(in crate::export) candidates: u64,
    pub(in crate::export) stages: crate::recovery_ledger::StageLedger,
    // Early version 8 packages predate application receipts with page counts
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) record_applications: Option<crate::recovery_ledger::RecordApplications>,
    pub(in crate::export) complete_negative_transform_searches: u64,
    pub(in crate::export) validated_artifacts: u64,
    pub(in crate::export) omissions: u64,
    pub(in crate::export) cycle_skips: u64,
    pub(in crate::export) resources: RecoveryResourceCoverage,
}

impl RecoveryCoverage {
    pub(crate) fn matches_dispositions(&self, sequence: &str) -> bool {
        u64::try_from(sequence.len()).ok() == self.candidates.checked_mul(2)
            && self.stages.matches_dispositions(sequence)
    }

    pub(crate) const fn frame_counts(&self) -> (u64, u64) {
        (
            self.unexamined_frame_occurrences,
            self.inconclusive_frame_transforms,
        )
    }

    pub(crate) fn matches_total(&self, selected: u64) -> bool {
        self.resources.recovery_cases == selected
            && self.flow_cases.checked_add(self.cohort_cases) == Some(selected)
            && self
                .resources
                .conserves_after(&RecoveryResourceCoverage::default())
            && self.stages.accounts_for(self.candidates)
            && self
                .record_applications
                .is_none_or(|counts| counts.matches_stages(&self.stages))
    }

    // Missing Cases must explain exactly the extra charges and the new extrema
    pub(crate) fn accounts_for_omitted(&self, retained: &Self) -> bool {
        self.resources.conserves_after(&retained.resources)
    }

    pub(crate) fn matches_case(&self, kind: Option<&str>) -> bool {
        let expected = match kind {
            Some("flow" | "flow_page") => (1, 0),
            Some("cohort") => (0, 1),
            _ => return false,
        };
        (self.flow_cases, self.cohort_cases) == expected && self.matches_total(1)
    }

    pub(crate) fn merge(&mut self, other: &Self) -> Result<(), Box<dyn Error>> {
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
            flow_cases_with_incomplete_application,
            cohort_cases_with_incomplete_application,
            flow_cases_with_incomplete_report_details,
            cohort_cases_with_incomplete_report_details,
            omitted_framing_input_runs, omitted_record_input_frames,
            unexamined_frame_occurrences, inconclusive_frame_transforms,
            record_learning_frames_not_sampled, grouped_frame_negatives, candidates,
            complete_negative_transform_searches, validated_artifacts,
            omissions, cycle_skips,
        );
        merged.stages.merge(&other.stages)?;
        if let Some(counts) = other.record_applications {
            merged
                .record_applications
                .get_or_insert_default()
                .merge(counts)?;
        }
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
        self.grouped_frame_negatives = coverage_add(
            self.grouped_frame_negatives,
            outcome.grouped_frame_negatives,
        )?;
        self.stages.merge(&outcome.stages)?;
        self.record_applications
            .get_or_insert_default()
            .merge(outcome.record_applications)?;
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
            !outcome.omissions().iter().any(|omission| {
                matches!(
                    omission,
                    workbench::RecoveryOmission::RelationalTransformAnalysis {
                        application_coverage_complete: Some(false),
                        ..
                    }
                )
            }),
            discovery.report_details_complete,
        ];
        let incomplete = match kind {
            RecoveryCaseKind::Flow => [
                &mut self.flow_cases_with_incomplete_case_evidence_collection,
                &mut self.flow_cases_with_incomplete_discovery_input_coverage,
                &mut self.flow_cases_with_non_exhaustive_search,
                &mut self.flow_cases_with_incomplete_application,
                &mut self.flow_cases_with_incomplete_report_details,
            ],
            RecoveryCaseKind::Cohort => [
                &mut self.cohort_cases_with_incomplete_case_evidence_collection,
                &mut self.cohort_cases_with_incomplete_discovery_input_coverage,
                &mut self.cohort_cases_with_non_exhaustive_search,
                &mut self.cohort_cases_with_incomplete_application,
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
                workbench::RecoveryOmission::FramingMappingRejected { .. } => {
                    (&mut self.omitted_framing_input_runs, 1)
                }
                workbench::RecoveryOmission::FramingDiscoveryInputs { omitted_runs, .. } => {
                    (&mut self.omitted_framing_input_runs, *omitted_runs)
                }
                workbench::RecoveryOmission::PagedFrameAnalysis { deferred, .. } => {
                    (&mut self.unexamined_frame_occurrences, *deferred)
                }
                workbench::RecoveryOmission::FrameTransformLimit { inconclusive, .. } => {
                    (&mut self.inconclusive_frame_transforms, *inconclusive)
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

    pub(crate) const fn is_complete(&self) -> bool {
        self.stages.allows_completion()
            && self.flow_cases_with_incomplete_case_evidence_collection == 0
            && self.cohort_cases_with_incomplete_case_evidence_collection == 0
            && self.flow_cases_with_incomplete_discovery_input_coverage == 0
            && self.cohort_cases_with_incomplete_discovery_input_coverage == 0
            && self.flow_cases_with_non_exhaustive_search == 0
            && self.cohort_cases_with_non_exhaustive_search == 0
            && self.flow_cases_with_incomplete_application == 0
            && self.cohort_cases_with_incomplete_application == 0
            && self.flow_cases_with_incomplete_report_details == 0
            && self.cohort_cases_with_incomplete_report_details == 0
            && self.unexamined_frame_occurrences == 0
            && self.inconclusive_frame_transforms == 0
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
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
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
    fn conserves_after(&self, retained: &Self) -> bool {
        let Some(missing) = self.recovery_cases.checked_sub(retained.recovery_cases) else {
            return false;
        };
        // Every per-Case range contributes one ceiling, whether the Case fit
        // in the sidecar or only its aggregate counters could be retained
        macro_rules! conserved {
            ($(($range:ident, $used:ident, $left:ident)),+ $(,)?) => {
                $(self.$range.added_bounds(retained.$range, missing)
                    .is_some_and(|bounds| {
                        let used = self.$used.checked_sub(retained.$used);
                        let left = self.$left.checked_sub(retained.$left);
                        used.zip(left).is_some_and(|(u, l)| {
                            bounds.contains(&(u128::from(u) + u128::from(l)))
                        })
                    }))&&+
            };
        }
        [
            (
                self.input_bytes_per_item_by_case,
                retained.input_bytes_per_item_by_case,
            ),
            (
                self.output_bytes_per_candidate_by_case,
                retained.output_bytes_per_candidate_by_case,
            ),
            (self.depth_limit_per_case, retained.depth_limit_per_case),
        ]
        .into_iter()
        .all(|(range, prior)| range.added_bounds(prior, missing).is_some())
            && conserved!(
                (
                    work_bytes_per_case,
                    work_bytes_charged_total,
                    work_bytes_remaining_total
                ),
                (
                    case_index_work_units_per_case,
                    case_index_work_units_charged_total,
                    case_index_work_units_remaining_total
                ),
                (
                    record_phase_work_per_case,
                    record_phase_work_charged_total,
                    record_phase_work_remaining_total
                ),
                (
                    candidate_task_identity_bytes_per_case,
                    candidate_task_identity_bytes_charged_total,
                    candidate_task_identity_bytes_remaining_total
                ),
                (
                    transform_proposal_identity_bytes_per_case,
                    transform_proposal_identity_bytes_charged_total,
                    transform_proposal_identity_bytes_remaining_total
                ),
                (
                    transform_proposal_associations_per_case,
                    transform_proposal_associations_charged_total,
                    transform_proposal_associations_remaining_total
                ),
                (
                    parent_links_per_case,
                    parent_links_retained_total,
                    parent_links_remaining_total
                ),
                (
                    lineage_work_per_case,
                    lineage_work_charged_total,
                    lineage_work_remaining_total
                ),
                (
                    context_aliases_per_case,
                    context_aliases_retained_total,
                    context_aliases_remaining_total
                ),
                (
                    pending_origin_links_per_case,
                    pending_origin_links_retained_total,
                    pending_origin_links_remaining_total
                ),
            )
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

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::export) struct PerCaseBudgetRange {
    pub(in crate::export) minimum: Option<u64>,
    pub(in crate::export) maximum: Option<u64>,
}

impl PerCaseBudgetRange {
    fn added_bounds(self, prior: Self, added: u64) -> Option<std::ops::RangeInclusive<u128>> {
        if added == 0 {
            return (self == prior).then_some(0..=0);
        }
        let (min, max) = (self.minimum?, self.maximum?);
        if min > max
            || prior.minimum.is_some_and(|n| n < min)
            || prior.maximum.is_some_and(|n| n > max)
        {
            return None;
        }

        // If an endpoint has changed, one of the added Cases must attain it.
        // With two distinct new endpoints this requires at least two Cases
        let new_min = self.minimum != prior.minimum;
        let new_max = self.maximum != prior.maximum;
        if added == 1 && min != max && new_min && new_max {
            return None;
        }
        // Individual counters fit u64 but their sum and products need not
        let span = u128::from(max - min);
        let lowest = u128::from(added) * u128::from(min) + u128::from(new_max) * span;
        let highest = u128::from(added) * u128::from(max) - u128::from(new_min) * span;
        Some(lowest..=highest)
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

#[cfg(test)]
#[path = "../../../tests/export/coverage/ceilings.rs"]
mod ceiling_tests;
