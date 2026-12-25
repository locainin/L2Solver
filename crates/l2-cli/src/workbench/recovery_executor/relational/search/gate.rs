use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError,
    relational::{
        DecodedFrameOutput, GateAssessment, MAX_RETAINED_RELATIONAL_APPLICATIONS,
        RAW_RUN_FRAMING_RULE, StoredSample,
        application::{DecodedFrameContext, SampleIndex, decoded_payload_frames_indexed},
        checked_output_sha256, invalid_policy,
        record_gate::{
            GateResult, GateStatus, SchemaCandidateOptions, SchemaPlanCache, StructuralAdmission,
        },
        reserve_exact,
    },
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::{Job, MemoryBudget},
    protocol::{
        HoldoutBasis, RecordSchemaProposalLimits, RelationalAppliedOutput,
        RelationalCandidateEvaluation, RelationalEvaluationError, RelationalParserScope,
        RelationalRecordSample, RelationalTransformCandidate, RelationalTransformEvaluationContext,
        RelationalTransformReport, RelationalTransformStatus,
    },
};

// Gate checks consume the same frozen outputs used by retained candidates
pub(in crate::workbench::recovery_executor::relational) struct CandidateGate<'a> {
    samples: &'a [RelationalRecordSample<'a>],
    stored_samples: &'a [StoredSample],
    sample_index: Option<SampleIndex>,
    raw_directional_run: bool,
    pub(in crate::workbench::recovery_executor::relational) schema_plan_cache: SchemaPlanCache,
    schema_limits: RecordSchemaProposalLimits,
    artifact_policy: ArtifactValidationPolicy,
    job: Option<&'a Job>,
    pub(super) structural_admission: Option<StructuralAdmission<'a>>,
}

impl<'a> CandidateGate<'a> {
    pub(in crate::workbench::recovery_executor::relational) fn for_cohort(
        executor: &Executor<'_>,
        context: &'a super::super::RelationalDiscoveryContext,
        samples: &'a [RelationalRecordSample<'a>],
        job: Option<&'a Job>,
    ) -> Result<Self, RecoveryExecutionError> {
        let mut gate = Self::new(
            samples,
            &context.samples,
            context.key.framing_rule_json == RAW_RUN_FRAMING_RULE,
            executor.policy.record_schema_proposal_limits,
            executor.policy.artifact_validation_policy,
            job,
        );
        gate.sample_index = Some(SampleIndex::build(samples, &context.samples)?);
        Ok(gate)
    }

    pub(in crate::workbench::recovery_executor::relational) fn new(
        samples: &'a [RelationalRecordSample<'a>],
        stored_samples: &'a [StoredSample],
        raw_directional_run: bool,
        schema_limits: RecordSchemaProposalLimits,
        artifact_policy: ArtifactValidationPolicy,
        job: Option<&'a Job>,
    ) -> Self {
        Self {
            samples,
            stored_samples,
            sample_index: None,
            raw_directional_run,
            schema_plan_cache: SchemaPlanCache::default(),
            schema_limits,
            artifact_policy,
            job,
            structural_admission: None,
        }
    }

    pub(in crate::workbench::recovery_executor::relational) const fn with_structural_admission(
        mut self,
        memory: &'a MemoryBudget,
        maximum: usize,
    ) -> Self {
        self.structural_admission = Some(StructuralAdmission { memory, maximum });
        self
    }

    pub(in crate::workbench::recovery_executor::relational) fn evaluate(
        &mut self,
        evaluation_context: &RelationalTransformEvaluationContext<'_>,
        candidate: &RelationalTransformCandidate,
        discovery_outputs: &[RelationalAppliedOutput],
        heldout_outputs: &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<GateAssessment>, RecoveryExecutionError> {
        if let Some(status) = initial_gate_status(candidate) {
            return Ok(RelationalCandidateEvaluation {
                priority: status.priority(),
                work_bytes: 0,
                assessment: GateAssessment {
                    status,
                    details: serde_json::json!({"reason":"candidate_did_not_require_across_session_gate"}),
                    accepted_schema: None,
                    structural_evidence: None,
                    assessment_scope: None,
                    work_limited_at: None,
                },
            });
        }
        let frames = self.frames_for_candidate(candidate, discovery_outputs, heldout_outputs)?;
        let report = empty_gate_report(evaluation_context);
        // Framed-message screens share the cohort budget; raw directional runs keep their allocation
        let screen_work_limit = if self.raw_directional_run {
            evaluation_context.work_bytes_remaining
        } else {
            evaluation_context.work_bytes_remaining / MAX_RETAINED_RELATIONAL_APPLICATIONS
        };
        let gate = self.schema_plan_cache.screen_candidate(
            &frames,
            &report,
            SchemaCandidateOptions {
                parser_format: candidate.rule.parser_format,
                schema_limits: self.schema_limits,
                artifact_policy: self.artifact_policy,
                work_limit: screen_work_limit,
                job: self.job,
                producer_rule: Some(&candidate.rule),
                structural_admission: self.structural_admission.as_ref(),
            },
        )?;
        Ok(RelationalCandidateEvaluation {
            priority: gate.status.priority(),
            work_bytes: gate.work_bytes,
            assessment: GateAssessment {
                status: gate.status,
                details: gate.details,
                accepted_schema: gate.accepted_schema,
                structural_evidence: gate.structural_evidence,
                assessment_scope: Some(gate.assessment_scope),
                work_limited_at: gate.work_limited_at,
            },
        })
    }

    pub(in crate::workbench::recovery_executor::relational) fn screen_full_inference(
        &self,
        frames: &[DecodedFrameOutput],
        report: &RelationalTransformReport,
        parser_format: ArtifactValidationFormat,
        work_limit: usize,
    ) -> Result<GateResult, RecoveryExecutionError> {
        SchemaPlanCache::screen_full_inference(
            frames,
            report,
            SchemaCandidateOptions {
                parser_format,
                schema_limits: self.schema_limits,
                artifact_policy: self.artifact_policy,
                work_limit,
                job: self.job,
                producer_rule: None,
                structural_admission: self.structural_admission.as_ref(),
            },
        )
    }

    fn frames_for_candidate(
        &mut self,
        candidate: &RelationalTransformCandidate,
        discovery_outputs: &[RelationalAppliedOutput],
        heldout_outputs: &[RelationalAppliedOutput],
    ) -> Result<Vec<DecodedFrameOutput>, RecoveryExecutionError> {
        if self.sample_index.is_none() {
            self.sample_index = Some(SampleIndex::build(self.samples, self.stored_samples)?);
        }
        let sample_index = self.sample_index.as_ref();
        let output_count = discovery_outputs
            .len()
            .checked_add(heldout_outputs.len())
            .ok_or_else(|| invalid_policy("relational evaluated output count overflowed"))?;
        let mut ordered_outputs = reserve_exact(
            output_count,
            "relational evaluated output allocation failed",
        )?;
        ordered_outputs.extend(discovery_outputs.iter().chain(heldout_outputs));
        ordered_outputs.sort_unstable_by_key(|output| output.session_order);
        let expected_session_orders = ordered_outputs
            .iter()
            .map(|output| output.session_order)
            .collect::<Vec<_>>();
        let frame_context = DecodedFrameContext {
            samples: self.samples,
            stored_samples: self.stored_samples,
            candidate_index: 0,
            expected_session_orders: &expected_session_orders,
            raw_directional_run: self.raw_directional_run,
            job: self.job,
        };
        let mut frames = Vec::new();
        for output in ordered_outputs {
            let output_sha256 = checked_output_sha256(candidate, output)?;
            frames.extend(decoded_payload_frames_indexed(
                &frame_context,
                sample_index,
                output,
                &candidate.rule,
                output_sha256,
            )?);
        }
        Ok(frames)
    }
}

pub(in crate::workbench::recovery_executor::relational) fn initial_gate_status(
    candidate: &RelationalTransformCandidate,
) -> Option<GateStatus> {
    match candidate.status {
        RelationalTransformStatus::HeldoutConstraintsSatisfied
            if candidate.rule.parser_scope == RelationalParserScope::EachSession =>
        {
            Some(GateStatus::ArtifactValidated)
        }
        RelationalTransformStatus::AwaitingAcrossSessionValidation => None,
        RelationalTransformStatus::DiscoveryOnlyHypothesis
        | RelationalTransformStatus::UnresolvedOnBudget
        | RelationalTransformStatus::HeldoutConstraintsSatisfied => Some(GateStatus::Pending),
        RelationalTransformStatus::ContradictedByHeldoutSession
        | RelationalTransformStatus::DiscoveryContradicted => Some(GateStatus::Contradicted),
    }
}

pub(in crate::workbench::recovery_executor::relational) fn empty_gate_report(
    evaluation_context: &RelationalTransformEvaluationContext<'_>,
) -> RelationalTransformReport {
    RelationalTransformReport {
        split_basis: HoldoutBasis::CompleteSessions,
        discovery_sessions: evaluation_context.discovery_sessions.to_vec(),
        heldout_sessions: evaluation_context.heldout_sessions.to_vec(),
        candidates: Vec::new(),
        equivalent_candidate_aliases: 0,
        candidates_examined: 0,
        omitted_candidates: 0,
        omitted_candidates_exact: true,
        candidate_limit_remaining: 0,
        locator_candidates_examined: 0,
        prefix_probe_hypotheses_examined: 0,
        prefix_probes_examined: 0,
        prefix_probe_cache_reuses: 0,
        prefix_probe_candidates_with_novelty: 0,
        prefix_probe_work_bytes: 0,
        prefix_probe_complete: true,
        locator_candidate_limit_remaining: 0,
        work_bytes: 0,
        work_bytes_remaining: evaluation_context.work_bytes_remaining,
        search_exhaustive_within_plan: false,
        search_limits: Vec::new(),
        search_limit: None,
    }
}

pub(in crate::workbench::recovery_executor::relational) const fn records_history(
    executor: &Executor<'_>,
) -> bool {
    executor.policy.relational_incremental_plan.is_some()
        && executor
            .relational_samples
            .incremental_metadata_stop
            .is_none()
}

pub(in crate::workbench::recovery_executor::relational) fn evaluation_error(
    error: RelationalEvaluationError<RecoveryExecutionError>,
) -> RecoveryExecutionError {
    match error {
        RelationalEvaluationError::Search(error) => error.into(),
        RelationalEvaluationError::Evaluator(error) => error,
        RelationalEvaluationError::EvaluatorWorkLimit { .. } => {
            invalid_policy("relational record gate exceeded its shared work budget")
        }
        _ => invalid_policy("relational candidate evaluation failed unexpectedly"),
    }
}
