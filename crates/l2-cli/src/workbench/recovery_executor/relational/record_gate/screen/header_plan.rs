use super::super::super::super::RecoveryExecutionError;
use super::super::super::{
    DecodedFrameOutput, check_cancelled, invalid_policy, operational, reserve_exact,
};
use super::super::header::{HeaderSchemaModel, HeaderSchemaPlan};
use super::super::{
    GateResult, GateStatus, SchemaOffsetScope, record_inputs, result, total_input_bytes,
};
use super::types::{
    AcceptedRecordSchema, CandidateInspection, SchemaAlternativeEvaluation, SchemaScreenContext,
    accepted_record_schema, all_frame_indices, record_candidate_examined, reserve_schema_work,
};
use super::verify::inspect_candidate_bytes;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::Job,
    protocol::{
        BoundRecordAssemblyPlan, HeaderParseTemplate, RecordAssemblyModelStatus, RecordParseReport,
        RecordSchemaHypothesis, RecordSchemaProposalLimits, RecordSchemaStrategy,
    },
};
use serde_json::{Value, json};
use std::borrow::Cow;

pub(in crate::workbench::recovery_executor::relational::record_gate) fn screen_with_header_plan(
    frames: &[DecodedFrameOutput],
    parser_format: ArtifactValidationFormat,
    artifact_policy: ArtifactValidationPolicy,
    limits: RecordSchemaProposalLimits,
    work_limit: usize,
    job: Option<&Job>,
    plan: &HeaderSchemaPlan,
) -> Result<GateResult, RecoveryExecutionError> {
    record_candidate_examined(job)?;
    let full_input_bytes = total_input_bytes(frames)?;
    let inputs = record_inputs(frames)?;
    let frame_indices = all_frame_indices(frames.len())?;
    let context = SchemaScreenContext {
        frames,
        inputs: &inputs,
        frame_indices: &frame_indices,
        limits,
        parser_format,
        artifact_policy,
        work_limit,
        job,
        structural_admission: None,
        full_input_bytes,
    };
    let evaluation = evaluate_header_models(&context, plan)?;

    let status = if evaluation.exact_artifact_matches > 0 {
        GateStatus::ArtifactValidated
    } else {
        GateStatus::Pending
    };
    let mut gate_result = result(
        status,
        evaluation.used_work,
        json!({
            "reason":if evaluation.exact_artifact_matches == 0 { "cached_partial_models_require_fresh_inference" } else { status.as_str() },
            "assessment_scope":"cached_partial_models",
            "schema_plan_cache_hit":false,
            "header_schema_plan_cache_hit":true,
            "header_schema_models":plan.assembly_plan.model_count(),
            "header_schema_models_attempted":evaluation.models_attempted,
            "header_schema_models_checked":evaluation.schemas_checked,
            "header_schema_models_omitted":plan.omitted_models,
            "header_schema_rebind_rejections":evaluation.rebind_rejections,
            "header_schema_assembly_rejections":evaluation.assembly_rejections,
            "header_schema_models_deferred_for_work":evaluation.models_deferred_for_work,
            "header_schema_prefix_bytes_checked":evaluation.prefix_bytes_checked,
            "header_schema_shared_input_checks":evaluation.shared_input_checks,
            "header_schema_model_input_checks":evaluation.model_input_checks,
            "header_schema_layout_membership_checks":evaluation.layout_membership_checks,
            "header_schema_layouts_materialized":evaluation.layouts_materialized,
            "header_schema_layout_reuses":evaluation.layout_reuses,
            "schema_alternatives":evaluation.alternatives,
            "exact_artifact_matches":evaluation.exact_artifact_matches,
            "parser_omissions":evaluation.parser_omissions,
            "work_bytes":evaluation.used_work,
            "work_limit":work_limit,
            "pending":evaluation.pending,
            "full_inference_fallback_work_bytes":0,
        }),
    );
    gate_result.work_limited_at = evaluation.work_limited.then_some(work_limit);
    gate_result.assessment_scope = SchemaOffsetScope::PreservedHeader;
    gate_result.accepted_schema = evaluation.accepted_schema;
    let needs_full_inference = gate_result.needs_full_inference();
    if let Some(details) = gate_result.details.as_object_mut() {
        details.insert(
            "full_inference_deferred".to_owned(),
            Value::Bool(needs_full_inference),
        );
    }
    Ok(gate_result)
}

#[derive(Default)]
struct HeaderPlanEvaluation {
    used_work: usize,
    schemas_checked: usize,
    models_attempted: usize,
    rebind_rejections: usize,
    assembly_rejections: usize,
    models_deferred_for_work: usize,
    prefix_bytes_checked: usize,
    shared_input_checks: usize,
    model_input_checks: usize,
    layout_membership_checks: usize,
    layouts_materialized: usize,
    layout_reuses: usize,
    exact_artifact_matches: usize,
    parser_omissions: usize,
    work_limited: bool,
    pending: bool,
    accepted_schema: Option<AcceptedRecordSchema>,
    alternatives: Vec<Value>,
}

struct BoundHeaderEvaluation<'plan, 'input> {
    bound: BoundRecordAssemblyPlan<'plan, 'input>,
    layout_inspections: Vec<Option<CandidateInspection>>,
    result: HeaderPlanEvaluation,
}

impl BoundHeaderEvaluation<'_, '_> {
    const fn defer_for_work(&mut self, total_models: usize, model_index: usize) {
        self.result.pending = true;
        self.result.work_limited = true;
        self.result.models_deferred_for_work = total_models.saturating_sub(model_index);
    }
}

fn evaluate_header_models(
    context: &SchemaScreenContext<'_>,
    plan: &HeaderSchemaPlan,
) -> Result<HeaderPlanEvaluation, RecoveryExecutionError> {
    let assembly_plan = &plan.assembly_plan;
    if context.work_limit == 0 {
        return Ok(HeaderPlanEvaluation {
            pending: true,
            work_limited: true,
            models_deferred_for_work: assembly_plan.model_count(),
            ..HeaderPlanEvaluation::default()
        });
    }
    let inputs = context.inputs;
    let bound = assembly_plan
        .bind(inputs)
        .map_err(|source| operational("record gate header plan bind failed", source))?;
    let mut layout_inspections = reserve_exact(
        assembly_plan.layout_count(),
        "header layout inspection allocation failed",
    )?;
    layout_inspections.resize(assembly_plan.layout_count(), None::<CandidateInspection>);
    let mut result = HeaderPlanEvaluation {
        prefix_bytes_checked: bound.stats().prefix_bytes_checked,
        shared_input_checks: bound.stats().shared_input_checks,
        model_input_checks: bound.stats().model_input_checks,
        layout_membership_checks: bound.stats().layout_membership_checks,
        ..HeaderPlanEvaluation::default()
    };
    let bind_work = result
        .prefix_bytes_checked
        .checked_add(result.shared_input_checks)
        .and_then(|work| work.checked_add(result.model_input_checks))
        .and_then(|work| work.checked_add(result.layout_membership_checks))
        .ok_or_else(|| invalid_policy("record gate header bind work overflowed"))?;
    if !reserve_schema_work(&mut result.used_work, bind_work, context.work_limit)? {
        // Bind already performed work, so charge up to the available limit instead of leaving zero
        result.used_work = context.work_limit;
        result.pending = true;
        result.work_limited = true;
        result.models_deferred_for_work = assembly_plan.model_count();
        return Ok(result);
    }
    result
        .alternatives
        .try_reserve_exact(1)
        .map_err(|source| operational("header schema result allocation failed", source))?;
    let mut state = BoundHeaderEvaluation {
        bound,
        layout_inspections,
        result,
    };
    for model_index in 0..assembly_plan.model_count() {
        if evaluate_header_model(context, plan, &mut state, model_index)? {
            break;
        }
    }
    Ok(state.result)
}

fn evaluate_header_model(
    context: &SchemaScreenContext<'_>,
    plan: &HeaderSchemaPlan,
    state: &mut BoundHeaderEvaluation<'_, '_>,
    model_index: usize,
) -> Result<bool, RecoveryExecutionError> {
    check_cancelled(context.job)?;
    state.result.models_attempted = state.result.models_attempted.saturating_add(1);
    match state.bound.model_status(model_index) {
        Some(RecordAssemblyModelStatus::Ready) => {}
        Some(_) => {
            state.result.rebind_rejections = state.result.rebind_rejections.saturating_add(1);
            state.result.pending = true;
            return Ok(false);
        }
        None => return Err(invalid_policy("record gate header model is missing")),
    }
    let Some(group_count) = state.bound.model_group_count(model_index) else {
        return Err(invalid_policy("ready record gate model has no group count"));
    };
    if group_count == 0 {
        state.result.assembly_rejections = state.result.assembly_rejections.saturating_add(1);
        state.result.pending = true;
        return Ok(false);
    }
    state.result.schemas_checked = state.result.schemas_checked.saturating_add(1);
    let model_work_start = state.result.used_work;
    let mut candidate_matches = 0_usize;
    let mut model_pending = false;
    for group_index in 0..group_count {
        let Some(inspection) =
            evaluate_header_group(context, plan, state, model_index, group_index)?
        else {
            return Ok(true);
        };
        state.result.pending |= inspection.pending;
        candidate_matches =
            candidate_matches.saturating_add(usize::from(inspection.exact_artifact_match));
        if inspection.pending {
            model_pending = true;
            break;
        }
    }
    state.result.exact_artifact_matches = state
        .result
        .exact_artifact_matches
        .saturating_add(candidate_matches);
    if candidate_matches > 0 {
        state.result.alternatives.push(json!({
            "label":"header_only:fixed_layout",
            "status":GateStatus::ArtifactValidated.as_str(),
            "schema_model_ordinal":model_index.saturating_add(1),
            "exact_artifact_matches":candidate_matches,
            "header_model_bytes":plan.assembly_plan.retained_bytes(),
            "work_bytes":state.result.used_work.saturating_sub(model_work_start),
        }));
        return Ok(true);
    }
    Ok(model_pending)
}

fn evaluate_header_group(
    context: &SchemaScreenContext<'_>,
    plan: &HeaderSchemaPlan,
    state: &mut BoundHeaderEvaluation<'_, '_>,
    model_index: usize,
    group_index: usize,
) -> Result<Option<CandidateInspection>, RecoveryExecutionError> {
    let layout_id = state
        .bound
        .layout_id(model_index, group_index)
        .ok_or_else(|| invalid_policy("record gate model layout is missing"))?;
    let Some(inspection) = inspect_header_layout(context, plan, state, model_index, layout_id)?
    else {
        return Ok(None);
    };

    if inspection.exact_artifact_match && state.result.accepted_schema.is_none() {
        if !reserve_schema_work(
            &mut state.result.used_work,
            context.full_input_bytes,
            context.work_limit,
        )? {
            state.defer_for_work(plan.assembly_plan.model_count(), model_index);
            return Ok(Some(CandidateInspection {
                pending: true,
                // A match cannot be reused until its complete receipt is retained
                exact_artifact_match: false,
                ..inspection
            }));
        }
        let receipt = state
            .bound
            .group_receipt(model_index, group_index)
            .map_err(|source| operational("record gate group receipt failed", source))?;
        let schema = plan
            .assembly_plan
            .model_schema(model_index)
            .cloned()
            .ok_or_else(|| invalid_policy("accepted record gate schema is missing"))?;
        state.result.accepted_schema = Some(accepted_record_schema(
            context,
            schema,
            RecordSchemaStrategy::FixedLayout,
            receipt,
            None,
        )?);
    }
    Ok(Some(inspection))
}

fn inspect_header_layout(
    context: &SchemaScreenContext<'_>,
    plan: &HeaderSchemaPlan,
    state: &mut BoundHeaderEvaluation<'_, '_>,
    model_index: usize,
    layout_id: usize,
) -> Result<Option<CandidateInspection>, RecoveryExecutionError> {
    if let Some(inspection) = state.layout_inspections.get(layout_id).copied().flatten() {
        state.result.layout_reuses = state.result.layout_reuses.saturating_add(1);
        return Ok(Some(inspection));
    }
    let output_length = state
        .bound
        .layout_output_length(layout_id)
        .ok_or_else(|| invalid_policy("record gate layout length is missing"))?;
    let copy_and_hash_work = output_length
        .checked_mul(2)
        .ok_or_else(|| invalid_policy("record gate layout work overflowed"))?;
    if !reserve_schema_work(
        &mut state.result.used_work,
        copy_and_hash_work,
        context.work_limit,
    )? {
        state.defer_for_work(plan.assembly_plan.model_count(), model_index);
        return Ok(None);
    }
    let materialized = state
        .bound
        .materialize(layout_id)
        .map_err(|source| operational("record gate layout materialization failed", source))?;
    state.result.layouts_materialized = state.result.layouts_materialized.saturating_add(1);
    let candidate_bytes = materialized.bytes();
    let inspection =
        inspect_candidate_bytes(candidate_bytes, context, &mut state.result.used_work)?;
    state.result.work_limited |= inspection.work_limited.is_some();
    state.result.parser_omissions = state
        .result
        .parser_omissions
        .saturating_add(usize::from(inspection.parser_omission));
    if let Some(slot) = state.layout_inspections.get_mut(layout_id) {
        *slot = Some(inspection);
    }
    Ok(Some(inspection))
}

pub(super) fn capture_header_model(
    context: &SchemaScreenContext<'_>,
    hypothesis: &RecordSchemaHypothesis,
    reports: &[Cow<'_, RecordParseReport>],
    observer_work: &mut usize,
    evaluation: &mut SchemaAlternativeEvaluation,
) -> Result<Option<HeaderSchemaModel>, RecoveryExecutionError> {
    let inputs = context.inputs;
    if inputs.len() != context.frames.len()
        || context.frame_indices.len() != context.frames.len()
        || context
            .frame_indices
            .iter()
            .copied()
            .ne(0..context.frames.len())
        || reports.len() != context.frame_indices.len()
    {
        return Ok(None);
    }

    let mut estimated_bytes = std::mem::size_of::<HeaderSchemaModel>()
        .saturating_add(context.frames.len() * std::mem::size_of::<(usize, HeaderParseTemplate)>());
    for (frame_index, report) in context.frame_indices.iter().zip(reports) {
        let frame = context
            .frames
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("record gate header model frame is missing"))?;
        let Some(prefix_end) = frame.preserved_header_end else {
            return Ok(None);
        };
        if prefix_end == 0 || report.schema() != &hypothesis.schema {
            return Ok(None);
        }
        estimated_bytes = estimated_bytes
            .saturating_add(std::mem::size_of::<HeaderParseTemplate>())
            .saturating_add(prefix_end)
            .saturating_add(report.metadata_bytes());
    }
    let max_report_bytes = context.limits.discovery.record_limits.max_report_bytes;
    if estimated_bytes > max_report_bytes {
        return Ok(None);
    }
    // Skip work charging and template cloning when the cumulative header model budget is full
    if estimated_bytes > max_report_bytes.saturating_sub(evaluation.header_model_bytes) {
        evaluation.header_models_omitted = evaluation.header_models_omitted.saturating_add(1);
        return Ok(None);
    }
    // Header templates copy exact prefixes and parser metadata only after the shared gate reserves the cost
    if !reserve_schema_work(observer_work, estimated_bytes, context.work_limit)? {
        evaluation.work_limited = true;
        return Ok(None);
    }

    let mut templates = Vec::new();
    if templates.try_reserve_exact(context.frames.len()).is_err() {
        return Ok(None);
    }
    for (frame_index, report) in context.frame_indices.iter().zip(reports) {
        let frame = context
            .frames
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("record gate header template frame is missing"))?;
        let prefix_end = frame
            .preserved_header_end
            .ok_or_else(|| invalid_policy("record gate header template lost its prefix"))?;
        let input = inputs
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("record gate header template input is missing"))?;
        let Ok(Some(template)) =
            report.header_only_template(input, prefix_end, context.limits.discovery.record_limits)
        else {
            return Ok(None);
        };
        templates.push((*frame_index, template));
    }
    Ok(Some(HeaderSchemaModel::with_templates(
        hypothesis.schema.clone(),
        context.limits.discovery.record_limits,
        templates,
    )?))
}
