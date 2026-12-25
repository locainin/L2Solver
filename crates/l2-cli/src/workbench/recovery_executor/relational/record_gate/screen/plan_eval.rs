use super::super::super::super::RecoveryExecutionError;
use super::super::super::{DecodedFrameOutput, check_cancelled, invalid_policy, operational};
use super::super::checkpoint::structural::{self, StructuralWitness};
use super::super::{
    GateResult, GateStatus, SchemaAlternative, SchemaCandidateOptions, SchemaGateReport,
    SchemaPlan, StructuralAdmission, record_inputs, result,
};
use super::types::{
    SchemaAlternativeEvaluation, SchemaCounters, SchemaEvaluation, SchemaScreenContext,
    WorkLimitHit, all_frame_indices, record_candidate_examined, total_indexed_bytes,
};
use super::verify::evaluate_hypothesis_with_accounting;
#[cfg(test)]
use l2_workbench::protocol::RecordSchemaProposalLimits;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::Job,
    protocol::{RecordInput, RecordSchemaHypothesis, RecordSchemaStrategy},
};
use serde_json::{Value, json};
use std::borrow::Cow;

#[cfg(test)]
pub(in crate::workbench::recovery_executor::relational::record_gate) fn screen_with_schema_plan(
    frames: &[DecodedFrameOutput],
    parser_format: ArtifactValidationFormat,
    artifact_policy: ArtifactValidationPolicy,
    work_limit: usize,
    job: Option<&Job>,
    plan: &SchemaPlan,
    cache_hit: bool,
) -> Result<GateResult, RecoveryExecutionError> {
    screen_with_schema_plan_with_memory(
        frames,
        SchemaCandidateOptions {
            parser_format,
            artifact_policy,
            work_limit,
            job,
            schema_limits: RecordSchemaProposalLimits::default(),
            producer_rule: None,
            structural_admission: None,
        },
        plan,
        cache_hit,
    )
}

pub(in crate::workbench::recovery_executor::relational::record_gate) fn screen_with_schema_plan_with_memory(
    frames: &[DecodedFrameOutput],
    options: SchemaCandidateOptions<'_>,
    plan: &SchemaPlan,
    cache_hit: bool,
) -> Result<GateResult, RecoveryExecutionError> {
    let SchemaCandidateOptions {
        parser_format,
        work_limit,
        job,
        structural_admission,
        ..
    } = options;
    let unchanged_schema_only = all_frames_have_preserved_headers(frames);
    record_candidate_examined(job)?;
    let initial_work = if cache_hit { 0 } else { plan_work_bytes(plan) };
    if initial_work > work_limit {
        return Ok(pending_work_result(
            initial_work,
            work_limit,
            cache_hit,
            plan,
        ));
    }
    let (evaluation, all_alternatives_contradicted) =
        evaluate_plan_alternatives(frames, options, plan, initial_work)?;
    let status = classify_status(
        &evaluation,
        unchanged_schema_only,
        all_alternatives_contradicted,
        plan,
    );
    let structural_evidence = if let (GateStatus::StructurallySupported, Some(admission)) =
        (status, structural_admission)
    {
        structural::capture_evidence(
            frames,
            plan,
            &evaluation.structural_witnesses,
            job,
            Some(admission.memory),
            admission.maximum,
        )?
    } else {
        None
    };
    let mut gate_result = result(
        status,
        evaluation.used_work,
        evaluation_details(
            &evaluation,
            status,
            unchanged_schema_only,
            plan,
            cache_hit,
            parser_format,
        ),
    );
    gate_result.work_limited_at =
        (evaluation.work_limited.is_some() || plan.work_limited).then_some(work_limit);
    gate_result.accepted_schema = evaluation.accepted_schema;
    gate_result.structural_evidence = structural_evidence;
    gate_result.assessment_scope = plan.assessment_scope;
    Ok(gate_result)
}

fn evaluate_plan_alternatives(
    frames: &[DecodedFrameOutput],
    candidate_options: SchemaCandidateOptions<'_>,
    plan: &SchemaPlan,
    initial_work: usize,
) -> Result<(SchemaEvaluation, bool), RecoveryExecutionError> {
    let SchemaCandidateOptions {
        parser_format,
        artifact_policy,
        work_limit,
        job,
        structural_admission,
        ..
    } = candidate_options;
    let inputs = record_inputs(frames)?;
    let mut evaluation = SchemaEvaluation {
        used_work: initial_work,
        work_limited: plan.work_limited.then_some(WorkLimitHit),
        ..SchemaEvaluation::default()
    };
    if plan.alternatives.is_empty() {
        evaluation.pending = true;
    }
    let options = PlanScreenOptions {
        inputs: &inputs,
        parser_format,
        artifact_policy,
        work_limit,
        job,
        structural_admission: structural_admission.copied(),
    };
    let mut all_alternatives_contradicted = true;
    for alternative in &plan.alternatives {
        if alternative.status != GateStatus::Contradicted {
            all_alternatives_contradicted = false;
        }
        if evaluate_alternative(frames, alternative, &options, &mut evaluation)? {
            break;
        }
    }
    Ok((evaluation, all_alternatives_contradicted))
}

struct PlanScreenOptions<'a> {
    inputs: &'a [RecordInput<'a>],
    parser_format: ArtifactValidationFormat,
    artifact_policy: ArtifactValidationPolicy,
    work_limit: usize,
    job: Option<&'a Job>,
    structural_admission: Option<StructuralAdmission<'a>>,
}

fn evaluate_alternative(
    frames: &[DecodedFrameOutput],
    alternative: &SchemaAlternative,
    options: &PlanScreenOptions<'_>,
    evaluation: &mut SchemaEvaluation,
) -> Result<bool, RecoveryExecutionError> {
    check_cancelled(options.job)?;
    let before = (evaluation.counts, evaluation.used_work);
    let Some(report) = alternative.discovery_report.as_ref() else {
        return evaluate_unreported_alternative(alternative, before.0, evaluation);
    };
    if alternative.omitted_learning_messages > 0 && alternative.observed.is_none() {
        record_incomplete_application(alternative, evaluation);
        return Ok(false);
    }
    let frame_indices = alternative_frame_indices(frames, alternative)?;
    let full_input_bytes = total_indexed_bytes(frames, &frame_indices)?;
    let context = SchemaScreenContext {
        frames,
        inputs: options.inputs,
        frame_indices: frame_indices.as_slice(),
        limits: alternative.limits,
        parser_format: options.parser_format,
        artifact_policy: options.artifact_policy,
        work_limit: options.work_limit,
        job: options.job,
        structural_admission: options.structural_admission,
        full_input_bytes,
    };
    let strategy = if alternative.label.ends_with(":repeated_boundaries") {
        RecordSchemaStrategy::RepeatedBoundaries
    } else {
        RecordSchemaStrategy::FixedLayout
    };
    let alt_result: Cow<'_, SchemaAlternativeEvaluation> =
        if let Some(observed) = alternative.observed.as_ref() {
            accumulate_observed_evaluation(evaluation, observed);
            Cow::Borrowed(observed)
        } else {
            Cow::Owned(evaluate_surviving_schemas(
                &context, strategy, report, evaluation,
            )?)
        };
    if evaluation.accepted_schema.is_none() {
        evaluation
            .accepted_schema
            .clone_from(&alt_result.accepted_schema);
    }
    let alternative_pending = alt_result.pending
        || report.omitted_survivors > 0
        || report
            .unexamined_combinations
            .is_some_and(|count| count > 0)
        || !alternative.proposal_search_exhaustive;
    evaluation.pending |= alternative_pending;
    if alt_result.work_limited {
        evaluation.work_limited = Some(WorkLimitHit);
    }
    // One corroborated schema is positive structural evidence even when other schemas remain unexamined
    record_structural_support(alternative, &alt_result, evaluation)?;
    let alternative_status = alternative_status(alternative, &alt_result, alternative_pending);
    evaluation.alternatives.push(alternative_details(
        alternative,
        report,
        &alt_result,
        before,
        evaluation,
        alternative_status,
    ));
    Ok(evaluation.counts.exact_artifact_matches > before.0.exact_artifact_matches)
}

fn evaluate_unreported_alternative(
    alternative: &SchemaAlternative,
    before: SchemaCounters,
    evaluation: &mut SchemaEvaluation,
) -> Result<bool, RecoveryExecutionError> {
    let Some(observed) = alternative.observed.as_ref() else {
        record_missing_report(alternative, evaluation);
        return Ok(false);
    };
    accumulate_observed_evaluation(evaluation, observed);
    if evaluation.accepted_schema.is_none() {
        evaluation
            .accepted_schema
            .clone_from(&observed.accepted_schema);
    }
    evaluation.pending = true;
    record_structural_support(alternative, observed, evaluation)?;
    let status = alternative_status(alternative, observed, true);
    let delta = evaluation.counts.delta(before);
    evaluation.alternatives.push(json!({
        "label":alternative.label,
        "status":status.as_str(),
        "reason":"record_schema_analysis_incomplete",
        "schemas_checked":delta.schemas_checked,
        "schemas_structurally_supported":delta.surviving_schemas,
        "exact_artifact_matches":delta.exact_artifact_matches,
        "parser_omissions":delta.parser_omissions,
        "strict_survivors_observed":observed.strict_survivors_seen,
        "artifact_validating_survivor_ordinal":observed.exact_artifact_survivor_ordinal,
        "work_bytes":alternative.discovery_work_bytes,
        "analysis":alternative.details,
    }));
    Ok(delta.exact_artifact_matches > 0)
}

fn record_missing_report(alternative: &SchemaAlternative, evaluation: &mut SchemaEvaluation) {
    evaluation.pending |= alternative.status == GateStatus::Pending;
    evaluation.alternatives.push(json!({
        "label":alternative.label,
        "training_message_count":alternative.learning_message_count,
        "held_out_message_count":alternative.heldout_message_count,
        "omitted_training_messages":alternative.omitted_learning_messages,
        "training_sessions":alternative.learning_session_count,
        "details":alternative.details,
    }));
}

fn record_incomplete_application(
    alternative: &SchemaAlternative,
    evaluation: &mut SchemaEvaluation,
) {
    evaluation.pending = true;
    evaluation.alternatives.push(json!({
        "label":alternative.label,
        "status":GateStatus::Pending.as_str(),
        "reason":"schema_full_application_incomplete",
        "omitted_training_messages":alternative.omitted_learning_messages,
        "training_message_count":alternative.learning_message_count,
        "held_out_message_count":alternative.heldout_message_count,
        "training_sessions":alternative.learning_session_count,
    }));
}

fn record_structural_support(
    alternative: &SchemaAlternative,
    result: &SchemaAlternativeEvaluation,
    evaluation: &mut SchemaEvaluation,
) -> Result<(), RecoveryExecutionError> {
    if result.survives {
        if let Some(witness) = &result.structural_witness {
            evaluation
                .structural_witnesses
                .try_reserve(1)
                .map_err(|error| operational("structural witness allocation failed", error))?;
            let mut witness = witness.clone();
            witness.family = alternative.frame_indices.is_some();
            evaluation.structural_witnesses.push(witness);
        }
        if alternative.frame_indices.is_none() {
            evaluation.uniform_structural_support = true;
        } else {
            evaluation.family_structural_support = true;
        }
    }
    Ok(())
}

fn alternative_details(
    alternative: &SchemaAlternative,
    report: &SchemaGateReport,
    result: &SchemaAlternativeEvaluation,
    before: (SchemaCounters, usize),
    evaluation: &SchemaEvaluation,
    status: GateStatus,
) -> Value {
    let delta = evaluation.counts.delta(before.0);
    json!({
        "label":alternative.label,
        "status":status.as_str(),
        "schemas_checked":delta.schemas_checked,
        "schemas_structurally_supported":delta.surviving_schemas,
        "underdetermined_schemas":delta.underdetermined_schemas,
        "variable_length_schemas":delta.variable_length_schemas,
        "coherent_sequence_schemas":delta.coherent_sequence_schemas,
        "sequence_conflict_schemas":delta.sequence_conflict_schemas,
        "exact_artifact_matches":delta.exact_artifact_matches,
        "parser_omissions":delta.parser_omissions,
        "omitted_schema_survivors":report.omitted_survivors,
        "strict_survivors_observed":result.strict_survivors_seen,
        "artifact_validating_survivor_ordinal":result.exact_artifact_survivor_ordinal,
        "work_bytes":alternative.observed.as_ref().map_or_else(
            || evaluation.used_work.saturating_sub(before.1),
            |observed| observed.work_bytes,
        ),
        "training_message_count":alternative.learning_message_count,
        "held_out_message_count":alternative.heldout_message_count,
        "omitted_training_messages":alternative.omitted_learning_messages,
        "training_sessions":alternative.learning_session_count,
    })
}

const fn accumulate_observed_evaluation(
    evaluation: &mut SchemaEvaluation,
    observed: &SchemaAlternativeEvaluation,
) {
    evaluation.counts = evaluation.counts.add(observed.counts);
    if observed.work_limited {
        evaluation.work_limited = Some(WorkLimitHit);
    }
    evaluation.pending |= observed.pending;
}

const fn alternative_status(
    alternative: &SchemaAlternative,
    evaluation: &SchemaAlternativeEvaluation,
    pending: bool,
) -> GateStatus {
    if evaluation.counts.exact_artifact_matches > 0 {
        GateStatus::ArtifactValidated
    } else if evaluation.survives {
        GateStatus::StructurallySupported
    } else if pending {
        GateStatus::Pending
    } else {
        alternative.status
    }
}

fn plan_work_bytes(plan: &SchemaPlan) -> usize {
    plan.alternatives
        .iter()
        .map(|alternative| alternative.discovery_work_bytes)
        .fold(plan.observation_work_bytes, usize::saturating_add)
}

fn pending_work_result(
    requested_work: usize,
    work_limit: usize,
    cache_hit: bool,
    plan: &SchemaPlan,
) -> GateResult {
    let mut result = result(
        GateStatus::Pending,
        work_limit,
        json!({
            "reason":"record_schema_work_limit",
            "schema_plan_cache_hit":cache_hit,
            "schema_work_bytes":requested_work,
            "work_limit":work_limit,
            "schema_plan":plan.details,
        }),
    );
    result.work_limited_at = Some(work_limit);
    result.assessment_scope = plan.assessment_scope;
    result
}

fn all_frames_have_preserved_headers(frames: &[DecodedFrameOutput]) -> bool {
    !frames.is_empty()
        && frames.iter().all(|frame| {
            frame
                .preserved_header_end
                .is_some_and(|prefix_end| prefix_end > 0)
        })
}

fn alternative_frame_indices(
    frames: &[DecodedFrameOutput],
    alternative: &SchemaAlternative,
) -> Result<Vec<usize>, RecoveryExecutionError> {
    if let Some(indices) = &alternative.frame_indices {
        if indices.iter().any(|&index| frames.get(index).is_none()) {
            return Err(invalid_policy(
                "record gate alternative references a missing frame",
            ));
        }
        return Ok(indices.to_vec());
    }
    all_frame_indices(frames.len())
}

fn evaluate_surviving_schemas(
    context: &SchemaScreenContext<'_>,
    strategy: RecordSchemaStrategy,
    report: &SchemaGateReport,
    evaluation: &mut SchemaEvaluation,
) -> Result<SchemaAlternativeEvaluation, RecoveryExecutionError> {
    let mut alternative = SchemaAlternativeEvaluation::default();
    for (index, hypothesis) in report.surviving.iter().enumerate() {
        check_cancelled(context.job)?;
        let result = evaluate_hypothesis_with_accounting(
            context,
            hypothesis,
            &mut evaluation.used_work,
            true,
            Some(strategy),
        )?;
        if result.evidence.is_supported() && alternative.structural_witness.is_none() {
            alternative.structural_witness = capture_structural_witness(context, hypothesis)?;
        }
        evaluation.counts.record_hypothesis(&result);
        alternative.counts.record_hypothesis(&result);
        alternative.survives |= result.evidence.is_supported();
        if result.work_limited {
            evaluation.work_limited = Some(WorkLimitHit);
        }
        alternative.work_limited |= result.work_limited;
        evaluation.pending |= result.pending;
        alternative.pending |= result.pending;
        if result.exact_artifact_matches > 0 {
            alternative.accepted_schema = result.accepted_schema;
            break;
        }
        if evaluation.used_work >= context.work_limit && index + 1 < report.surviving.len() {
            evaluation.pending = true;
            evaluation.work_limited = Some(WorkLimitHit);
            alternative.pending = true;
            alternative.work_limited = true;
            break;
        }
    }
    Ok(alternative)
}

pub(super) fn capture_structural_witness(
    context: &SchemaScreenContext<'_>,
    hypothesis: &RecordSchemaHypothesis,
) -> Result<Option<StructuralWitness>, RecoveryExecutionError> {
    let Some(admission) = context.structural_admission else {
        return Ok(None);
    };
    structural::capture_witness(
        &hypothesis.schema,
        context.frame_indices,
        Some(admission.memory),
        admission.maximum,
    )
}

const fn classify_status(
    evaluation: &SchemaEvaluation,
    unchanged_schema_only: bool,
    all_alternatives_contradicted: bool,
    plan: &SchemaPlan,
) -> GateStatus {
    // Exact parser evidence wins; unchanged headers alone can never falsify a transform
    if evaluation.counts.exact_artifact_matches > 0 {
        GateStatus::ArtifactValidated
    } else if unchanged_schema_only {
        GateStatus::Pending
    } else if evaluation.uniform_structural_support
        || (evaluation.family_structural_support
            && !plan.has_unassigned_family_messages
            && plan.family_search_complete)
    {
        GateStatus::StructurallySupported
    } else if evaluation.counts.parser_omissions > 0
        || evaluation.pending
        || plan.has_unassigned_family_messages
        || !plan.family_search_complete
        || !all_alternatives_contradicted
    {
        GateStatus::Pending
    } else {
        GateStatus::Contradicted
    }
}

fn evaluation_details(
    evaluation: &SchemaEvaluation,
    status: GateStatus,
    unchanged_schema_only: bool,
    plan: &SchemaPlan,
    cache_hit: bool,
    parser_format: ArtifactValidationFormat,
) -> Value {
    let family_unassigned_sample_details = plan
        .details
        .get("family")
        .and_then(|family| family.get("family_analysis"))
        .and_then(|analysis| analysis.get("unassigned_samples"))
        .cloned()
        .unwrap_or(Value::Null);
    let reason = if unchanged_schema_only && evaluation.counts.exact_artifact_matches == 0 {
        "clear_header_schema_only"
    } else if status == GateStatus::Pending
        && evaluation.counts.underdetermined_schemas > 0
        && evaluation.counts.exact_artifact_matches == 0
    {
        "record_corroboration_missing"
    } else {
        status.as_str()
    };
    json!({
        "reason":reason,
        "assessment_scope":plan.assessment_scope.as_str(),
        "schema_only_constraints":unchanged_schema_only,
        "schema_alternatives":evaluation.alternatives,
        "schemas_checked":evaluation.counts.schemas_checked,
        "underdetermined_schemas":evaluation.counts.underdetermined_schemas,
        "schema_survivors":evaluation.counts.surviving_schemas,
        "schema_search_exhaustive":plan.family_search_complete,
        "family_unassigned_messages":plan.has_unassigned_family_messages,
        "schema_plan_cache_hit":cache_hit,
        "exact_artifact_matches":evaluation.counts.exact_artifact_matches,
        "parser_omissions":evaluation.counts.parser_omissions,
        "work_bytes":evaluation.used_work,
        "parser_format":format!("{parser_format:?}"),
        "family_unassigned_sample_details":family_unassigned_sample_details,
    })
}
