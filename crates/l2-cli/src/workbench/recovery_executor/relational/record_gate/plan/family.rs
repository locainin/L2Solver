use super::super::super::super::{
    RecoveryExecutionError, RecoveryStage,
    message_family::{
        MAX_SELECTORS as MAX_GATE_FAMILY_SELECTORS, MAX_VALUES as MAX_GATE_FAMILY_VALUES,
        cohort_details, context_details, direction_name, encode_hex, has_unassigned_messages,
        limits as family_limits, reserve_exact_vec, training_sample_ids,
    },
};
use super::super::super::{DecodedFrameOutput, check_cancelled, invalid_policy};
use super::super::screen::SchemaObserverOptions;
use super::super::selection::LearningSelection;
use super::super::{GateStatus, SchemaAlternative, SchemaGateReport};
use super::analysis::{AnalysisRequest, analyze_group};
use super::{LearningMessages, SchemaOffsetScope, prepare_schema_limits};
use l2_workbench::{
    job::Job,
    protocol::{
        MessageFamilyReport, MessageRole, MessageSample, RecordInput, RecordSchemaProposalLimits,
        discover_message_families,
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};

const STAGE: RecoveryStage = RecoveryStage::TransformDiscovery;

pub(super) struct FamilyAnalysis {
    pub(super) alternatives: Vec<SchemaAlternative>,
    pub(super) details: Value,
    pub(super) work_bytes: usize,
    pub(super) observation_work_bytes: usize,
    pub(super) work_limited: bool,
    pub(super) has_unassigned_messages: bool,
    pub(super) complete: bool,
}

#[derive(Clone, Copy)]
pub(super) struct FamilyAnalysisRequest<'a> {
    pub(super) frames: &'a [DecodedFrameOutput],
    pub(super) inputs: &'a [RecordInput<'a>],
    pub(super) selection: &'a LearningSelection,
    pub(super) discovery_sessions: &'a BTreeSet<u64>,
    pub(super) base_limits: RecordSchemaProposalLimits,
    pub(super) work_limit: usize,
    pub(super) observer: Option<SchemaObserverOptions<'a>>,
    pub(super) offset_scope: SchemaOffsetScope,
    pub(super) job: Option<&'a Job>,
}

struct FamilyGroup {
    training_ids: BTreeSet<u64>,
    heldout_ids: BTreeSet<u64>,
    frames: Vec<usize>,
    details: Value,
    label: String,
}

struct GroupAnalysis<D> {
    alternatives: Vec<SchemaAlternative>,
    details: D,
    work_bytes: usize,
    work_limited: bool,
    complete: bool,
}

const fn empty_family_analysis(details: Value, work_limited: bool) -> FamilyAnalysis {
    FamilyAnalysis {
        alternatives: Vec::new(),
        details,
        work_bytes: 0,
        observation_work_bytes: 0,
        work_limited,
        has_unassigned_messages: true,
        complete: false,
    }
}

pub(super) fn build_family_analysis(
    request: &FamilyAnalysisRequest<'_>,
) -> Result<FamilyAnalysis, RecoveryExecutionError> {
    if request.work_limit == 0 {
        return Ok(empty_family_analysis(
            json!({"reason": "message_family_work_limit", "work_limit": 0}),
            true,
        ));
    }
    let messages = family_samples(request.frames, request.selection)?;
    let training_ids = training_sample_ids(&messages, |session| {
        request.discovery_sessions.contains(&session)
    });
    let family_report = match discover_message_families(
        &messages,
        &training_ids,
        family_limits(request.base_limits, request.work_limit),
    ) {
        Ok(report) => report,
        Err(error) => {
            return Ok(empty_family_analysis(
                json!({
                    "reason": "message_family_analysis_unavailable",
                    "error": error.to_string(),
                    "training_samples": training_ids.len(),
                }),
                false,
            ));
        }
    };
    finish_family_analysis(request, &family_report, &messages, &training_ids)
}

fn finish_family_analysis(
    request: &FamilyAnalysisRequest<'_>,
    family_report: &MessageFamilyReport,
    messages: &[MessageSample<'_>],
    training_ids: &[u64],
) -> Result<FamilyAnalysis, RecoveryExecutionError> {
    let observation_work_bytes = family_report.observation_coverage.work_units;
    let group_work_limit = request
        .work_limit
        .checked_sub(observation_work_bytes)
        .ok_or_else(|| invalid_policy("family observation work exceeded its allowance"))?;
    let groups = family_groups(family_report, messages, request.selection)?;
    let group_analysis = analyze_family_groups(&groups, request, group_work_limit)?;
    let has_unassigned = has_unassigned_messages(family_report);
    let work_bytes = observation_work_bytes
        .checked_add(group_analysis.work_bytes)
        .ok_or_else(|| invalid_policy("family work count overflowed"))?;
    let complete = request.selection.omitted_messages == 0
        && family_report.complete
        && group_analysis.complete;
    Ok(FamilyAnalysis {
        alternatives: group_analysis.alternatives,
        details: json!({
            "family_analysis": family_report_details(family_report, messages, training_ids),
            "family_groups": group_analysis.details,
            "family_observation_work_bytes": observation_work_bytes,
            "family_schema_work_bytes": group_analysis.work_bytes,
            "family_work_bytes": work_bytes,
            "family_work_limit": request.work_limit,
            "family_search_complete": complete,
            "family_unassigned_messages": has_unassigned,
            "selection_omitted_messages": request.selection.omitted_messages,
        }),
        work_bytes,
        observation_work_bytes,
        work_limited: group_analysis.work_limited
            || family_report.observation_coverage.omitted_work_units > 0,
        has_unassigned_messages: has_unassigned,
        complete,
    })
}

fn analyze_family_groups(
    groups: &[FamilyGroup],
    request: &FamilyAnalysisRequest<'_>,
    group_work_limit: usize,
) -> Result<GroupAnalysis<Vec<Value>>, RecoveryExecutionError> {
    let per_group_budget = group_work_limit / groups.len().max(1);
    let mut alternatives = reserve_exact_vec(
        groups.len().saturating_mul(2),
        STAGE,
        "family schema alternative allocation failed",
    )?;
    let mut group_details = reserve_exact_vec(
        groups.len(),
        STAGE,
        "family schema report allocation failed",
    )?;
    let (mut work_bytes, mut work_limited, mut complete) = (0_usize, false, true);
    for group in groups {
        check_cancelled(request.job)?;
        let remaining_budget = group_work_limit.saturating_sub(work_bytes);
        let group_budget = per_group_budget.min(remaining_budget);
        let group_analysis = analyze_family_group(group, request, group_budget)?;
        let next_work = work_bytes
            .checked_add(group_analysis.work_bytes)
            .ok_or_else(|| invalid_policy("family schema work count overflowed"))?;
        if next_work > group_work_limit {
            work_bytes = group_work_limit;
            complete = false;
            work_limited = true;
            group_details.push(json!({
                "label": group.label,
                "reason": "record_schema_work_limit",
                "family": group.details,
                "requested_work_bytes": group_analysis.work_bytes,
                "remaining_work_bytes": remaining_budget,
            }));
            break;
        }
        work_bytes = next_work;
        work_limited |= group_analysis.work_limited;
        complete &= group_analysis.complete;
        group_details.push(group_analysis.details);
        alternatives.extend(group_analysis.alternatives);
    }
    Ok(GroupAnalysis {
        alternatives,
        details: group_details,
        work_bytes,
        work_limited,
        complete,
    })
}

fn analyze_family_group(
    group: &FamilyGroup,
    request: &FamilyAnalysisRequest<'_>,
    work_limit: usize,
) -> Result<GroupAnalysis<Value>, RecoveryExecutionError> {
    let messages = collect_group_messages(request.frames, group)?;
    let mut retained = reserve_exact_vec(
        group.frames.len(),
        STAGE,
        "family frame index allocation failed",
    )?;
    retained.extend_from_slice(&group.frames);
    let observer = (request.selection.omitted_messages == 0)
        .then_some(request.observer)
        .flatten();
    // Skip schema discovery when omitted learning messages force evaluate_alternative to discard it
    if observer.is_none() {
        let details = json!({
            "label": group.label,
            "family": group.details,
            "reason": "schema_full_application_incomplete",
            "omitted_learning_messages": request.selection.omitted_messages,
            "work_bytes": 0,
            "work_limit": work_limit,
            "search_exhaustive": false,
        });
        let alternative = SchemaAlternative {
            label: format!("{}:fixed_layout", group.label),
            frame_indices: Some(Arc::from(retained)),
            discovery_report: Some(SchemaGateReport {
                surviving: Vec::new(),
                omitted_survivors: 0,
                unexamined_combinations: None,
            }),
            limits: request.base_limits,
            discovery_work_bytes: 0,
            learning_message_count: messages.training.len(),
            heldout_message_count: messages.heldout.len(),
            omitted_learning_messages: request.selection.omitted_messages,
            learning_session_count: messages.training_session_count,
            proposal_search_exhaustive: false,
            status: GateStatus::Pending,
            observed: None,
            details: details.clone(),
        };
        return Ok(GroupAnalysis {
            alternatives: vec![alternative],
            details,
            work_bytes: 0,
            work_limited: false,
            complete: false,
        });
    }
    let analysis_budget = work_limit / 2;
    let limits = prepare_schema_limits(
        request.base_limits,
        request.frames,
        messages.training_indices.as_slice(),
        &messages,
        request.offset_scope,
    )?;
    let analysis = analyze_group(&AnalysisRequest {
        label: &group.label,
        family_details: Some(&group.details),
        frame_indices: Some(Arc::from(retained)),
        messages: &messages,
        inputs: request.inputs,
        limits,
        work_limit,
        analysis_work_limit: analysis_budget,
        observer_work_limit: work_limit.saturating_sub(analysis_budget),
        observer,
        omitted_learning_messages: request.selection.omitted_messages,
        job: request.job,
    })?;
    Ok(GroupAnalysis {
        alternatives: analysis.alternatives,
        details: analysis.details,
        work_bytes: analysis.work_bytes,
        work_limited: analysis.work_limited,
        complete: analysis.exhaustive,
    })
}

fn family_samples<'a>(
    frames: &'a [DecodedFrameOutput],
    selection: &LearningSelection,
) -> Result<Vec<MessageSample<'a>>, RecoveryExecutionError> {
    let mut samples = reserve_exact_vec(
        selection.indices.len(),
        STAGE,
        "family observation sample allocation failed",
    )?;
    for &index in &selection.indices {
        let frame = frames
            .get(index)
            .ok_or_else(|| invalid_policy("family selector references a missing frame"))?;
        samples.push(MessageSample {
            sample: frame.input_node_id,
            role: MessageRole::Unclassified,
            bytes: &frame.bytes,
            context: Some(frame.context.clone()),
        });
    }
    Ok(samples)
}

fn family_groups(
    family_report: &MessageFamilyReport,
    messages: &[MessageSample<'_>],
    selection: &LearningSelection,
) -> Result<Vec<FamilyGroup>, RecoveryExecutionError> {
    let mut groups = Vec::new();
    for (selector_index, selector) in family_report
        .selectors
        .iter()
        .take(MAX_GATE_FAMILY_SELECTORS)
        .enumerate()
        .filter(|(_, selector)| selector.training_coverage_complete)
    {
        for (family_index, family) in selector
            .families
            .iter()
            .take(MAX_GATE_FAMILY_VALUES)
            .enumerate()
        {
            let training_ids: BTreeSet<u64> = family.training_samples.iter().copied().collect();
            let heldout_ids: BTreeSet<u64> = family.heldout_samples.iter().copied().collect();
            let mut frames = reserve_exact_vec(
                training_ids.len().saturating_add(heldout_ids.len()),
                STAGE,
                "family frame selection allocation failed",
            )?;
            for (position, sample) in messages.iter().enumerate() {
                if training_ids.contains(&sample.sample) || heldout_ids.contains(&sample.sample) {
                    frames.push(
                        *selection
                            .indices
                            .get(position)
                            .ok_or_else(|| invalid_policy("family frame index is missing"))?,
                    );
                }
            }
            if training_ids.len() < 2 || frames.len() < training_ids.len() {
                continue;
            }
            groups.push(FamilyGroup {
                training_ids,
                heldout_ids,
                frames,
                details: json!({
                    "selector_range": {"start": selector.range.start, "end": selector.range.end},
                    "selector_value_hex": encode_hex(&family.value),
                    "selector_training_support": family.training_samples,
                    "selector_training_sessions": family.training_sessions,
                    "selector_heldout_support": family.heldout_samples,
                    "selector_heldout_sessions": family.heldout_sessions,
                    "selector_cohort": cohort_details(
                        &selector.cohort.source,
                        &selector.cohort.scope,
                        selector.cohort.direction,
                    ),
                    "unassigned_samples": selector.unassigned.iter().map(|sample| json!({
                        "sample": sample.sample,
                        "reason": sample.reason.as_str(),
                    })).collect::<Vec<_>>(),
                    "omitted_families": selector.omitted_families,
                }),
                label: format!("family_selector_{selector_index}_value_{family_index}"),
            });
        }
    }
    Ok(groups)
}

fn checked_add(
    total: &mut usize,
    delta: usize,
    message: &'static str,
) -> Result<(), RecoveryExecutionError> {
    *total = total
        .checked_add(delta)
        .ok_or_else(|| invalid_policy(message))?;
    Ok(())
}

fn collect_group_messages<'a>(
    frames: &'a [DecodedFrameOutput],
    group: &FamilyGroup,
) -> Result<LearningMessages<'a>, RecoveryExecutionError> {
    let (train_len, held_len) = (group.training_ids.len(), group.heldout_ids.len());
    let mut training = reserve_exact_vec(
        train_len,
        STAGE,
        "family training messages allocation failed",
    )?;
    let mut heldout = reserve_exact_vec(
        held_len,
        STAGE,
        "family held-out messages allocation failed",
    )?;
    let mut training_indices =
        reserve_exact_vec(train_len, STAGE, "family training index allocation failed")?;
    let mut heldout_indices =
        reserve_exact_vec(held_len, STAGE, "family held-out index allocation failed")?;
    let mut training_data_offsets =
        reserve_exact_vec(train_len, STAGE, "family offset allocation failed")?;
    let mut training_sessions = BTreeSet::new();
    let (mut learning_bytes, mut eligible_input_bytes, mut full_input_bytes) = (0, 0, 0);
    for &index in &group.frames {
        let frame = frames
            .get(index)
            .ok_or_else(|| invalid_policy("family group references a missing frame"))?;
        let length = frame.bytes.len();
        checked_add(
            &mut full_input_bytes,
            length,
            "family byte count overflowed",
        )?;
        if group.training_ids.contains(&frame.input_node_id) {
            checked_add(
                &mut learning_bytes,
                length,
                "family training byte count overflowed",
            )?;
            checked_add(
                &mut eligible_input_bytes,
                length,
                "family eligible input count overflowed",
            )?;
            training.push(frame.bytes.as_slice());
            training_indices.push(index);
            training_sessions.insert(frame.context.session);
            if let Some(offset) = frame.preserved_header_end {
                training_data_offsets.push(offset);
            }
        } else if group.heldout_ids.contains(&frame.input_node_id) {
            checked_add(
                &mut eligible_input_bytes,
                length,
                "family eligible input count overflowed",
            )?;
            heldout.push(frame.bytes.as_slice());
            heldout_indices.push(index);
        }
    }
    Ok(LearningMessages {
        training,
        heldout,
        all_training_indices: training_indices.clone(),
        all_heldout_indices: heldout_indices.clone(),
        training_indices,
        heldout_indices,
        training_data_offsets,
        learning_bytes,
        eligible_input_bytes,
        full_input_bytes,
        training_session_count: training_sessions.len(),
    })
}

fn family_report_details(
    report: &MessageFamilyReport,
    samples: &[MessageSample<'_>],
    training_samples: &[u64],
) -> Value {
    let assigned_samples: BTreeSet<u64> = report
        .selectors
        .iter()
        .flat_map(|selector| &selector.families)
        .flat_map(|family| {
            family
                .training_samples
                .iter()
                .chain(&family.heldout_samples)
        })
        .copied()
        .collect();
    let training_set: HashSet<u64> = training_samples.iter().copied().collect();
    let sample_contexts: HashMap<u64, Option<&l2_workbench::protocol::MessageContext>> = samples
        .iter()
        .map(|sample| (sample.sample, sample.context.as_ref()))
        .collect();
    let unassigned_samples: Vec<_> = samples
        .iter()
        .filter(|sample| !assigned_samples.contains(&sample.sample))
        .map(|sample| {
            json!({
                "sample": sample.sample,
                "partition": if training_set.contains(&sample.sample) { "training" } else { "heldout" },
                "reason": "not_assigned_to_retained_family",
                "context": context_details(sample.context.as_ref()),
            })
        })
        .collect();
    json!({
        "selectors_examined": report.selectors.len(),
        "selectors_omitted": report.omitted_selectors,
        "samples_seen": report.samples_seen,
        "training_samples": report.training_samples,
        "heldout_samples": report.heldout_samples,
        "candidate_ranges_omitted": report.omitted_candidate_ranges,
        "report_budget_ranges_omitted": report.omitted_report_budget_ranges,
        "observation_complete": report.observation_coverage.complete,
        "family_analysis_complete": report.complete,
        "unassigned_samples": unassigned_samples,
        "selectors": report.selectors.iter().map(|selector| json!({
            "range": {"start": selector.range.start, "end": selector.range.end},
            "source": selector.cohort.source,
            "scope": selector.cohort.scope,
            "direction": direction_name(selector.cohort.direction),
            "families": selector.families.iter().map(|family| json!({
                "value_hex": encode_hex(&family.value),
                "training_samples": family.training_samples,
                "training_sessions": family.training_sessions,
                "heldout_samples": family.heldout_samples,
                "heldout_sessions": family.heldout_sessions,
            })).collect::<Vec<_>>(),
            "unassigned": selector.unassigned.iter().map(|sample| json!({
                "sample": sample.sample,
                "value_hex": sample.value.as_deref().map(encode_hex),
                "reason": sample.reason.as_str(),
                "context": sample_contexts
                    .get(&sample.sample)
                    .map_or(Value::Null, |context| context_details(*context)),
            })).collect::<Vec<_>>(),
            "training_coverage_complete": selector.training_coverage_complete,
            "omitted_families": selector.omitted_families,
        })).collect::<Vec<_>>(),
    })
}
