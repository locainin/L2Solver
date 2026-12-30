use super::analyze::{
    FamilyDiscoveryEvidence, FamilyGroup, FamilyGroups, FamilySelection, MAX_GROUPS, STAGE,
    partition_evidence,
};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError,
    message_family::{
        MAX_WORK_UNITS as FAMILY_WORK_LIMIT, limits as family_limits, reserve_exact_vec,
    },
    record_discovery::{
        RecordDiscoveryContext, RecordFrameInput,
        input::learning_sample,
        report::{SessionPartition, operational},
    },
};
use l2_workbench::{
    evidence::Case,
    protocol::{
        ByteRange, DEFAULT_MAX_FAMILY_RANGES, DEFAULT_MAX_FAMILY_SAMPLES, MAX_PROTOCOL_BYTES,
        MessageContext, MessageFamily, MessageFamilySelector, MessageRole, MessageSample,
        RecordSchemaProposalLimits, discover_message_families,
    },
    recovery::RecoveryError,
};
use std::{collections::HashSet, sync::Arc};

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
    let training_sessions: HashSet<u64> =
        partition.training_session_nodes.iter().copied().collect();
    let mut messages = reserve_exact_vec(sample.len(), STAGE, "family message allocation failed")?;
    let mut training = reserve_exact_vec(sample.len(), STAGE, "family training allocation failed")?;
    let mut training_set = HashSet::with_capacity(sample.len());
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

pub(super) fn propose_groups(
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
    let training_set: HashSet<u64> = learning.training.iter().copied().collect();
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
    let training_sessions: HashSet<u64> =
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
            known_values: selector
                .families
                .iter()
                .map(|item| item.value.clone())
                .collect(),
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
