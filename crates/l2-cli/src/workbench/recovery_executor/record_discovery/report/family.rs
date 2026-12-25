//! Learn bounded message selectors before reusing strict record discovery

use super::super::super::{
    RecoveryExecutionError, RecoveryStage,
    message_family::{
        MAX_SELECTORS, MAX_VALUES, MAX_WORK_UNITS as FAMILY_WORK_LIMIT, limits as family_limits,
        reserve_exact_vec,
    },
};
use super::super::input::learning_sample;
use super::{
    Executor, RecordAnalysis, RecordDiscoveryContext, RecordFrameInput, RecordReportOutput,
    STATUS_HYPOTHESES_FOUND, SessionPartition, build_report_body, cohort_work_bound, operational,
};
use l2_workbench::{
    evidence::Case,
    job::{MemoryClass, MemoryError},
    protocol::{
        ByteRange, DEFAULT_MAX_FAMILY_RANGES, DEFAULT_MAX_FAMILY_SAMPLES, MAX_PROTOCOL_BYTES,
        MessageContext, MessageFamily, MessageFamilySelector, MessageRole, MessageSample,
        RecordSchema, RecordSchemaProposalLimits, discover_message_families,
        observation::ObservationCoverage,
    },
    recovery::RecoveryError,
};
use std::{mem::size_of, sync::Arc};

const MAX_GROUPS: usize = 8;
const MAX_APPLICATION_FRAMES: usize = 4096;
const MAX_FAMILY_MEMORY_BYTES: usize = 128 * 1024 * 1024;
const MAX_GROUP_EXAMPLES: usize = 8;
const STAGE: RecoveryStage = RecoveryStage::RecordDiscovery;

#[derive(serde::Serialize)]
pub(super) struct FamilySelection {
    selector_range: ByteRange,
    selector_value: Vec<u8>,
    selected_frame_count: usize,
    excluded_frame_count: usize,
    unassigned_frame_count: usize,
    application_complete: bool,
    learning_sample_count: usize,
    learning_sample_omitted_count: usize,
    selector_search_complete: bool,
}

#[derive(Default, serde::Serialize)]
pub(super) struct FamilySearchSummary {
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
struct FamilyPartitionEvidence {
    training_count: usize,
    heldout_count: usize,
    training_examples: Vec<FamilyFrameExample>,
    heldout_examples: Vec<FamilyFrameExample>,
    omitted_training_examples: usize,
    omitted_heldout_examples: usize,
}

#[derive(Default, serde::Serialize)]
struct FamilyDiscoveryEvidence {
    range_pair_limit: usize,
    #[serde(flatten)]
    partition: FamilyPartitionEvidence,
    omitted_learning_inputs: usize,
    omitted_candidate_ranges: usize,
    omitted_report_budget_ranges: usize,
    omitted_selectors: usize,
    observation_coverage: Option<ObservationCoverage>,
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

struct FamilyGroup {
    context: RecordDiscoveryContext,
    partition: SessionPartition,
    selection: FamilySelection,
}

struct FamilyGroups {
    groups: Vec<FamilyGroup>,
    incomplete: bool,
    selectors_retained: usize,
    discovery: FamilyDiscoveryEvidence,
    group_limit_reached: bool,
}

impl Executor<'_> {
    pub(super) fn analyze_message_families(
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
        if context.application_inputs.len() > MAX_APPLICATION_FRAMES {
            return Ok(skipped(uniform, limits, "message_family_input_limit", true));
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
        let (reports, summary) = self.analyze_family_groups(uniform, proposal, limits)?;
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
            let bound = cohort_work_bound(&group.context.key, &group.context.inputs, limits)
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
            if let Some(report) =
                self.analyze_family_group(group, group_summary, bound, limits, &mut summary)?
            {
                reports.push(report);
            }
        }
        Ok((reports, summary))
    }

    fn analyze_family_group(
        &self,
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
            .flat_map(super::strategy_reports)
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

fn partition_evidence<'a>(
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
    let request_size = size_of::<(Vec<u64>, RecordSchema, u64)>()
        + size_of::<super::super::super::scheduler::PendingRecordAssembly>();
    let queued_requests = super::application_session_count(&context.application_inputs)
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

struct FamilyLearning<'a> {
    messages: Vec<MessageSample<'a>>,
    training: Vec<u64>,
    discovery: FamilyDiscoveryEvidence,
    multiple_sessions: bool,
}

fn family_learning<'a>(
    case: &'a Case,
    context: &RecordDiscoveryContext,
    partition: &SessionPartition,
    limits: RecordSchemaProposalLimits,
) -> Result<FamilyLearning<'a>, RecoveryExecutionError> {
    // Keep the original session split while limiting the learning prefix
    let sample = learning_sample(
        &context.inputs,
        DEFAULT_MAX_FAMILY_SAMPLES,
        limits
            .discovery
            .record_limits
            .max_input_bytes
            .min(MAX_PROTOCOL_BYTES),
    )?;
    let training_sessions: std::collections::HashSet<u64> =
        partition.training_session_nodes.iter().copied().collect();
    let mut messages = reserve_exact_vec(sample.len(), STAGE, "family message allocation failed")?;
    let mut training = reserve_exact_vec(sample.len(), STAGE, "family training allocation failed")?;
    let mut training_set = std::collections::HashSet::with_capacity(sample.len());
    let (mut first_session, mut multiple_sessions) = (None, false);
    for input in &sample {
        if training_sessions.contains(&input.session_node_id) {
            training.push(input.node_id);
            training_set.insert(input.node_id);
            match first_session {
                None => first_session = Some(input.session_node_id),
                Some(first) if first != input.session_node_id => multiple_sessions = true,
                Some(_) => {}
            }
        }
        messages.push(MessageSample {
            sample: input.node_id,
            role: MessageRole::Unclassified,
            bytes: frame_bytes(case, input)?,
            context: Some(MessageContext {
                source: context.key.source_id.clone(),
                scope: context.key.scope_json.clone(),
                session: input.session_node_id,
                direction: context.key.direction,
            }),
        });
    }
    let discovery = FamilyDiscoveryEvidence {
        range_pair_limit: DEFAULT_MAX_FAMILY_RANGES,
        partition: partition_evidence(
            training.len(),
            sample.len() - training.len(),
            sample
                .iter()
                .copied()
                .filter(|input| training_set.contains(&input.node_id)),
            sample
                .iter()
                .copied()
                .filter(|input| !training_set.contains(&input.node_id)),
        )?,
        omitted_learning_inputs: context.inputs.len() - sample.len(),
        ..FamilyDiscoveryEvidence::default()
    };
    Ok(FamilyLearning {
        messages,
        training,
        discovery,
        multiple_sessions,
    })
}

fn propose_groups(
    case: &Case,
    context: &RecordDiscoveryContext,
    partition: &SessionPartition,
    limits: RecordSchemaProposalLimits,
) -> Result<FamilyGroups, RecoveryExecutionError> {
    let mut learning = family_learning(case, context, partition, limits)?;
    if !learning.multiple_sessions {
        // A bounded sample cannot support a multi-session selector without two sessions
        return Ok(FamilyGroups {
            groups: Vec::new(),
            incomplete: true,
            selectors_retained: 0,
            discovery: learning.discovery,
            group_limit_reached: false,
        });
    }
    let report = discover_message_families(
        &learning.messages,
        &learning.training,
        family_limits(limits, FAMILY_WORK_LIMIT),
    )
    .map_err(|source| operational("message-family discovery failed", source))?;
    learning.discovery.omitted_candidate_ranges = report.omitted_candidate_ranges;
    learning.discovery.omitted_report_budget_ranges = report.omitted_report_budget_ranges;
    learning.discovery.omitted_selectors = report.omitted_selectors;
    learning.discovery.observation_coverage = Some(report.observation_coverage);
    let (groups, group_limit_reached) = collect_groups(
        case,
        context,
        partition,
        &learning,
        &report.selectors,
        report.complete,
    )?;
    Ok(FamilyGroups {
        groups,
        incomplete: !report.complete
            || learning.discovery.omitted_learning_inputs > 0
            || group_limit_reached,
        selectors_retained: report.selectors.len(),
        discovery: learning.discovery,
        group_limit_reached,
    })
}

fn collect_groups(
    case: &Case,
    context: &RecordDiscoveryContext,
    partition: &SessionPartition,
    learning: &FamilyLearning<'_>,
    selectors: &[MessageFamilySelector],
    report_complete: bool,
) -> Result<(Vec<FamilyGroup>, bool), RecoveryExecutionError> {
    let mut groups = Vec::new();
    let selector_search_complete =
        report_complete && learning.discovery.omitted_learning_inputs == 0;
    let training_set: std::collections::HashSet<u64> = learning.training.iter().copied().collect();
    for selector in selectors {
        // One supported value can still separate data from varied control messages
        let has_other_training_values = selector
            .unassigned
            .iter()
            .any(|observation| training_set.contains(&observation.sample));
        if !selector.training_coverage_complete
            || (selector.families.len() < 2 && !has_other_training_values)
        {
            continue;
        }
        let unassigned = unassigned_count(case, &context.application_inputs, selector)?;
        for family in &selector.families {
            let Some(group) = make_group(
                case,
                context,
                partition,
                selector,
                family,
                unassigned,
                learning.messages.len(),
                selector_search_complete,
            )?
            else {
                continue;
            };
            // Identical full input sets do not need another schema search
            if groups.iter().any(|existing: &FamilyGroup| {
                existing
                    .context
                    .application_inputs
                    .iter()
                    .map(|input| input.node_id)
                    .eq(group
                        .context
                        .application_inputs
                        .iter()
                        .map(|input| input.node_id))
            }) {
                continue;
            }
            if groups.len() == MAX_GROUPS {
                // Only a new cohort can be omitted by the group limit
                return Ok((groups, true));
            }
            groups
                .try_reserve(1)
                .map_err(|source| operational("family group allocation failed", source))?;
            groups.push(group);
        }
    }
    Ok((groups, false))
}

fn frame_bytes<'a>(
    case: &'a Case,
    input: &RecordFrameInput,
) -> Result<&'a [u8], RecoveryExecutionError> {
    let blob = case
        .blob(&input.blob_id)
        .filter(|blob| blob.id == input.blob_id && blob.bytes.len() == input.byte_length)
        .ok_or(RecoveryError::InvariantFailure)?;
    Ok(&blob.bytes)
}

fn unassigned_count(
    case: &Case,
    inputs: &[RecordFrameInput],
    selector: &MessageFamilySelector,
) -> Result<usize, RecoveryExecutionError> {
    let mut unassigned = 0_usize;
    for input in inputs {
        let value = frame_bytes(case, input)?.get(selector.range.start..selector.range.end);
        // A value absent from training stays outside every supported family
        if !value.is_some_and(|bytes| selector.families.iter().any(|family| family.value == bytes))
        {
            unassigned += 1;
        }
    }
    Ok(unassigned)
}

fn filter_inputs(
    case: &Case,
    inputs: &[RecordFrameInput],
    range: ByteRange,
    expected: &[u8],
    allocation_error: &'static str,
) -> Result<Vec<RecordFrameInput>, RecoveryExecutionError> {
    let mut selected = reserve_exact_vec(inputs.len(), STAGE, allocation_error)?;
    for input in inputs {
        if frame_bytes(case, input)?
            .get(range.start..range.end)
            .is_some_and(|value| value == expected)
        {
            selected.push(input.clone());
        }
    }
    Ok(selected)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper constructing one selector-partitioned cohort"
)]
fn make_group(
    case: &Case,
    context: &RecordDiscoveryContext,
    partition: &SessionPartition,
    selector: &MessageFamilySelector,
    family: &MessageFamily,
    unassigned: usize,
    sample_count: usize,
    selector_search_complete: bool,
) -> Result<Option<FamilyGroup>, RecoveryExecutionError> {
    let selected = filter_inputs(
        case,
        &context.inputs,
        selector.range,
        &family.value,
        "family learning input allocation failed",
    )?;
    // Apply the frozen selector to all eligible frames, not just learning samples
    let application = filter_inputs(
        case,
        &context.application_inputs,
        selector.range,
        &family.value,
        "family application input allocation failed",
    )?;
    if selected.is_empty() || application.len() == context.application_inputs.len() {
        return Ok(None);
    }
    let training_sessions: std::collections::HashSet<u64> =
        partition.training_session_nodes.iter().copied().collect();
    let is_training = |input: &RecordFrameInput| training_sessions.contains(&input.session_node_id);
    let mut selected_partition = partition.clone();
    selected_partition.training_count = selected.iter().filter(|input| is_training(input)).count();
    if selected_partition.training_count == 0
        || selected
            .iter()
            .skip(selected_partition.training_count)
            .any(is_training)
    {
        return Err(RecoveryError::InvariantFailure.into());
    }
    let selected_count = application.len();
    Ok(Some(FamilyGroup {
        context: RecordDiscoveryContext {
            key: context.key.clone(),
            omitted_frames: selected_count.saturating_sub(selected.len()),
            inputs: selected,
            application_inputs: Arc::from(application),
            sampling: context.sampling,
            eligibility_omissions: context.eligibility_omissions.clone(),
        },
        partition: selected_partition,
        selection: FamilySelection {
            selector_range: selector.range,
            selector_value: family.value.clone(),
            selected_frame_count: selected_count,
            excluded_frame_count: context.application_inputs.len() - selected_count,
            unassigned_frame_count: unassigned,
            application_complete: unassigned == 0 && selector.omitted_families == 0,
            learning_sample_count: sample_count,
            learning_sample_omitted_count: context.inputs.len() - sample_count,
            selector_search_complete,
        },
    }))
}
