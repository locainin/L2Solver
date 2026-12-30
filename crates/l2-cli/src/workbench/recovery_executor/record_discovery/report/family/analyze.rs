use super::propose::propose_groups;
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError, RecoveryStage,
    message_family::{
        MAX_SELECTORS, MAX_VALUES, MAX_WORK_UNITS as FAMILY_WORK_LIMIT, reserve_exact_vec,
    },
    record_discovery::{
        RecordDiscoveryContext, RecordFrameInput,
        report::{
            RecordAnalysis, RecordReportOutput, STATUS_HYPOTHESES_FOUND, SessionPartition,
            application_session_count, build_report_body, cohort_work_bound, operational,
            strategy_reports,
        },
    },
    scheduler::PendingRecordAssembly,
};
use l2_workbench::{
    job::{MemoryClass, MemoryError},
    protocol::{
        ByteRange, DEFAULT_MAX_FAMILY_RANGES, RecordSchema, RecordSchemaProposalLimits,
        observation::ObservationCoverage,
    },
    recovery::RecoveryError,
};
use std::mem::size_of;

pub(super) const MAX_GROUPS: usize = 8;
const MAX_FAMILY_MEMORY_BYTES: usize = 128 * 1024 * 1024;
const MAX_GROUP_EXAMPLES: usize = 8;
pub(super) const STAGE: RecoveryStage = RecoveryStage::RecordDiscovery;

#[derive(serde::Serialize)]
pub(in crate::workbench::recovery_executor::record_discovery::report) struct FamilySelection {
    pub(super) selector_range: ByteRange,
    pub(super) selector_value: Vec<u8>,
    #[serde(skip)]
    pub(super) known_values: Vec<Vec<u8>>,
    pub(super) selected_frame_count: usize,
    pub(super) excluded_frame_count: usize,
    pub(super) unassigned_frame_count: usize,
    pub(super) application_complete: bool,
    pub(super) learning_sample_count: usize,
    pub(super) learning_sample_omitted_count: usize,
    pub(super) selector_search_complete: bool,
}

#[derive(Default, serde::Serialize)]
pub(in crate::workbench::recovery_executor::record_discovery::report) struct FamilySearchSummary {
    limits: RecordSchemaProposalLimits,
    discovery: FamilyDiscoveryEvidence,
    reason: Option<&'static str>,
    selectors_retained: usize,
    groups_proposed: usize,
    group_limit_reached: bool,
    groups_examined: usize,
    groups_with_schemas: usize,
    groups_without_candidate_space: usize,
    groups_without_surviving_schemas: usize,
    schema_candidate_evaluations: usize,
    schema_survivor_group_pairs: usize,
    complete_within_limits: bool,
    groups: Vec<FamilyGroupSummary>,
}

#[derive(Default, serde::Serialize)]
pub(super) struct FamilyPartitionEvidence {
    training_count: usize,
    heldout_count: usize,
    training_examples: Vec<FamilyFrameExample>,
    heldout_examples: Vec<FamilyFrameExample>,
    omitted_training_examples: usize,
    omitted_heldout_examples: usize,
}

#[derive(Default, serde::Serialize)]
pub(super) struct FamilyDiscoveryEvidence {
    pub(super) range_pair_limit: usize,
    #[serde(flatten)]
    pub(super) partition: FamilyPartitionEvidence,
    pub(super) omitted_learning_inputs: usize,
    pub(super) omitted_candidate_ranges: usize,
    pub(super) omitted_report_budget_ranges: usize,
    pub(super) omitted_selectors: usize,
    pub(super) observation_coverage: Option<ObservationCoverage>,
}

#[derive(serde::Serialize)]
struct FamilyGroupSummary {
    selector_range: ByteRange,
    selector_value: Vec<u8>,
    #[serde(flatten)]
    partition: FamilyPartitionEvidence,
    application_count: usize,
    result: &'static str,
    reason: Option<&'static str>,
    schema_candidate_evaluations: usize,
    schema_survivors_retained: usize,
}

#[derive(serde::Serialize)]
struct FamilyFrameExample {
    node_id: u64,
    blob_id: String,
}

pub(super) struct FamilyGroup {
    pub(super) context: RecordDiscoveryContext,
    pub(super) partition: SessionPartition,
    pub(super) selection: FamilySelection,
}

pub(super) struct FamilyGroups {
    pub(super) groups: Vec<FamilyGroup>,
    pub(super) incomplete: bool,
    pub(super) selectors_retained: usize,
    pub(super) discovery: FamilyDiscoveryEvidence,
    pub(super) group_limit_reached: bool,
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor::record_discovery::report) fn analyze_message_families(
        &mut self,
        context: &RecordDiscoveryContext,
        uniform: &mut RecordAnalysis,
        limits: RecordSchemaProposalLimits,
    ) -> Result<Vec<RecordReportOutput>, RecoveryExecutionError> {
        if uniform.partition.training_session_nodes.len() < 2 {
            return Ok(skipped(
                uniform,
                limits,
                "insufficient_training_sessions",
                false,
            ));
        }
        let memory_bytes = memory_bound(context, limits)?;
        if memory_bytes > MAX_FAMILY_MEMORY_BYTES {
            return Ok(skipped(
                uniform,
                limits,
                "message_family_memory_limit",
                true,
            ));
        }
        // Reserve temporary and queued data before learning any selectors
        let memory = if let Some(budget) = &self.memory {
            let requested =
                u64::try_from(memory_bytes).map_err(|_| RecoveryError::InvariantFailure)?;
            match budget.try_reserve(MemoryClass::Executor, requested) {
                Ok(lease) => Some(lease),
                Err(MemoryError::Limit { .. } | MemoryError::Pressure { .. }) => {
                    self.memory_limited = true;
                    return Ok(skipped(
                        uniform,
                        limits,
                        "message_family_memory_limit",
                        true,
                    ));
                }
                Err(source) => return Err(operational("family memory admission failed", source)),
            }
        } else {
            None
        };
        if !self.charge_record_case_work(family_work_bound(context)?)? {
            return Ok(skipped(uniform, limits, "message_family_work_limit", true));
        }
        // Keep the uniform report even when a separate family search is incomplete
        let proposal = propose_groups(self.case, context, &uniform.partition, limits)?;
        let (reports, summary) = self.analyze_family_groups(context, uniform, proposal, limits)?;
        if reports.is_empty() {
            uniform.family_memory = memory;
        } else if let Some(lease) = memory {
            self.family_memory
                .try_reserve(1)
                .map_err(|source| operational("family memory lease allocation failed", source))?;
            self.family_memory.push(lease);
        }
        uniform.family_search = Some(summary);
        Ok(reports)
    }

    fn analyze_family_groups(
        &mut self,
        context: &RecordDiscoveryContext,
        uniform: &mut RecordAnalysis,
        proposal: FamilyGroups,
        limits: RecordSchemaProposalLimits,
    ) -> Result<(Vec<RecordReportOutput>, FamilySearchSummary), RecoveryExecutionError> {
        let count = proposal.groups.len();
        let mut summary = FamilySearchSummary {
            limits,
            discovery: proposal.discovery,
            selectors_retained: proposal.selectors_retained,
            groups_proposed: count,
            group_limit_reached: proposal.group_limit_reached,
            complete_within_limits: !proposal.incomplete,
            reason: if proposal.group_limit_reached {
                Some("message_family_group_limit")
            } else {
                proposal.incomplete.then_some("message_family_search_limit")
            },
            groups: reserve_exact_vec(count, STAGE, "family group summary allocation failed")?,
            ..FamilySearchSummary::default()
        };
        if proposal.incomplete {
            mark_incomplete(uniform, "message_family_search_limit");
        }
        let mut reports = reserve_exact_vec(count, STAGE, "family report allocation failed")?;
        for group in proposal.groups {
            if let Some(progress) = &self.job {
                progress.job.check_cancelled()?;
            }
            let bound = cohort_work_bound(&group.context.key, &group.context.inputs, limits, None)
                .ok_or(RecoveryError::InvariantFailure)?;
            let mut group_summary = group_summary(&group)?;
            if !self.charge_record_case_work(bound)? {
                mark_incomplete(uniform, "message_family_work_limit");
                summary.complete_within_limits = false;
                summary.reason = Some("message_family_work_limit");
                group_summary.reason = Some("message_family_work_limit");
                summary.groups.push(group_summary);
                break;
            }
            if let Some(report) = self.analyze_family_group(
                context,
                group,
                group_summary,
                bound,
                limits,
                &mut summary,
            )? {
                reports.push(report);
            }
        }
        Ok((reports, summary))
    }

    fn analyze_family_group(
        &mut self,
        context: &RecordDiscoveryContext,
        group: FamilyGroup,
        mut group_summary: FamilyGroupSummary,
        bound: usize,
        limits: RecordSchemaProposalLimits,
        summary: &mut FamilySearchSummary,
    ) -> Result<Option<RecordReportOutput>, RecoveryExecutionError> {
        let mut analysis = self.analyze_record_cohort(
            &group.context.inputs,
            group.partition,
            limits,
            group.context.omitted_frames > 0,
            false,
        )?;
        summary.groups_examined += 1;
        group_summary.result = analysis.result;
        group_summary.reason = analysis.no_candidate_reason;
        summary.complete_within_limits &=
            analysis.search_exhaustive_within_plan && analysis.report_details_complete;
        // Count work per selected group without retaining more schema arrays
        for discovery in analysis
            .strategies
            .iter()
            .flat_map(strategy_reports)
            .filter_map(|strategy| strategy.discovery.as_ref())
        {
            summary.schema_candidate_evaluations += discovery.examined_combinations;
            summary.schema_survivor_group_pairs += discovery.surviving.len();
            group_summary.schema_candidate_evaluations += discovery.examined_combinations;
            group_summary.schema_survivors_retained += discovery.surviving.len();
        }
        summary.groups.push(group_summary);
        if analysis.result != STATUS_HYPOTHESES_FOUND {
            match analysis.no_candidate_reason {
                Some("no_structural_candidate_space") => {
                    summary.groups_without_candidate_space += 1;
                }
                Some("no_schema_survived_strict_parsing") => {
                    summary.groups_without_surviving_schemas += 1;
                }
                _ => {}
            }
            return Ok(None);
        }
        summary.groups_with_schemas += 1;
        // Compact reports avoid materializing large speculative schema arrays
        analysis.report_details_complete = false;
        analysis.family_selection = Some(group.selection);
        self.inspect_indexed_inputs(context, &group.context, &mut analysis)?;
        summary.complete_within_limits &= analysis.search_exhaustive_within_plan;
        if let Some(item) = summary.groups.last_mut() {
            item.application_count += analysis.indexed.selected;
        }
        let report = build_report_body(&group.context, &analysis, bound, true)?;
        let bytes = serde_json::to_vec(&report)
            .map_err(|source| operational("family report serialization failed", source))?;
        Ok(Some(RecordReportOutput {
            context: group.context,
            bytes,
            analysis,
            work_bound_bytes: bound,
        }))
    }
}

pub(super) fn partition_evidence<'a>(
    training_count: usize,
    heldout_count: usize,
    training: impl Iterator<Item = &'a RecordFrameInput>,
    heldout: impl Iterator<Item = &'a RecordFrameInput>,
) -> Result<FamilyPartitionEvidence, RecoveryExecutionError> {
    let take_examples = |inputs: &mut dyn Iterator<Item = &'a RecordFrameInput>| {
        let mut examples = reserve_exact_vec(
            MAX_GROUP_EXAMPLES,
            STAGE,
            "family frame example allocation failed",
        )?;
        examples.extend(
            inputs
                .take(MAX_GROUP_EXAMPLES)
                .map(|input| FamilyFrameExample {
                    node_id: input.node_id,
                    blob_id: input.blob_id.clone(),
                }),
        );
        Ok::<_, RecoveryExecutionError>(examples)
    };
    let mut training = training;
    let mut heldout = heldout;
    Ok(FamilyPartitionEvidence {
        training_count,
        heldout_count,
        training_examples: take_examples(&mut training)?,
        heldout_examples: take_examples(&mut heldout)?,
        omitted_training_examples: training_count.saturating_sub(MAX_GROUP_EXAMPLES),
        omitted_heldout_examples: heldout_count.saturating_sub(MAX_GROUP_EXAMPLES),
    })
}

fn group_summary(group: &FamilyGroup) -> Result<FamilyGroupSummary, RecoveryExecutionError> {
    let training_count = group.partition.training_count;
    let (training, heldout) = group
        .context
        .inputs
        .split_at_checked(training_count)
        .ok_or(RecoveryError::InvariantFailure)?;
    Ok(FamilyGroupSummary {
        selector_range: group.selection.selector_range,
        selector_value: group.selection.selector_value.clone(),
        partition: partition_evidence(
            training_count,
            heldout.len(),
            training.iter(),
            heldout.iter(),
        )?,
        application_count: group.context.application_inputs.len(),
        result: "not_examined",
        reason: None,
        schema_candidate_evaluations: 0,
        schema_survivors_retained: 0,
    })
}

const fn mark_incomplete(analysis: &mut RecordAnalysis, reason: &'static str) {
    analysis.search_exhaustive_within_plan = false;
    analysis.strategy_omission = Some(reason);
}

fn skipped(
    analysis: &mut RecordAnalysis,
    limits: RecordSchemaProposalLimits,
    reason: &'static str,
    incomplete: bool,
) -> Vec<RecordReportOutput> {
    if incomplete {
        mark_incomplete(analysis, reason);
    }
    analysis.family_search = Some(FamilySearchSummary {
        limits,
        discovery: FamilyDiscoveryEvidence {
            range_pair_limit: DEFAULT_MAX_FAMILY_RANGES,
            ..FamilyDiscoveryEvidence::default()
        },
        reason: Some(reason),
        ..FamilySearchSummary::default()
    });
    Vec::new()
}

fn family_work_bound(context: &RecordDiscoveryContext) -> Result<usize, RecoveryExecutionError> {
    // Cover the bounded observation pass and each selector's full-input comparisons
    let comparisons = context
        .application_inputs
        .len()
        .checked_mul(MAX_SELECTORS * MAX_VALUES * 256)
        .ok_or(RecoveryError::InvariantFailure)?;
    FAMILY_WORK_LIMIT
        .checked_add(64 * 64 * 64)
        .and_then(|value| value.checked_add(comparisons))
        .ok_or_else(|| RecoveryError::InvariantFailure.into())
}

fn memory_bound(
    context: &RecordDiscoveryContext,
    limits: RecordSchemaProposalLimits,
) -> Result<usize, RecoveryExecutionError> {
    let frame_bytes = context
        .application_inputs
        .iter()
        .try_fold(0_usize, |sum, input| {
            sum.checked_add(std::mem::size_of_val(input))?
                .checked_add(input.blob_id.len())
        })
        .ok_or(RecoveryError::InvariantFailure)?;
    let schema_entries = limits
        .discovery
        .max_survivors
        .checked_add(limits.discovery.max_falsifications)
        .and_then(|value| value.checked_mul(1024));
    let proposal_entries = limits
        .max_field_checks_per_domain
        .checked_mul(2)
        .and_then(|v| v.checked_add(limits.max_pair_checks))
        .and_then(|v| v.checked_add(limits.max_length_checks))
        .and_then(|v| v.checked_mul(512));
    let survivors = limits
        .discovery
        .max_survivors
        .min(limits.discovery.max_candidates);
    let input_ids = context
        .application_inputs
        .len()
        .checked_mul(survivors)
        .and_then(|v| v.checked_mul(size_of::<u64>()))
        .and_then(|v| v.checked_mul(2));
    let request_size =
        size_of::<(Vec<u64>, RecordSchema, u64)>() + size_of::<PendingRecordAssembly>();
    let queued_requests = application_session_count(&context.application_inputs)
        .checked_mul(survivors)
        .and_then(|v| v.checked_mul(request_size))
        .and_then(|v| v.checked_mul(2));
    // Include selected descriptors, schema models, report buffers, and pending assembly requests
    frame_bytes
        .checked_mul(4)
        .and_then(|v| v.checked_add(schema_entries?))
        .and_then(|v| v.checked_add(proposal_entries?))
        .and_then(|v| v.checked_add(input_ids?))
        .and_then(|v| v.checked_add(queued_requests?))
        .and_then(|v| v.checked_add(1024 * 1024))
        .and_then(|v| v.checked_mul(MAX_GROUPS))
        .and_then(|v| v.checked_add(2 * 1024 * 1024))
        .ok_or_else(|| RecoveryError::InvariantFailure.into())
}
