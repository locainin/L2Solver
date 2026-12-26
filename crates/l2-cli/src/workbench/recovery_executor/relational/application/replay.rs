use super::super::record_gate::{GateStatus, SchemaOffsetScope};
use super::super::search::CandidateGate;
use super::super::{
    AppliedOutput, DecodedFrameOutput, GateAssessment, MAX_RETAINED_RELATIONAL_APPLICATIONS,
    RAW_RUN_FRAMING_RULE, RecoveryExecutionError, RelationalDiscoveryContext,
    RetainedRelationalRule, check_cancelled, checked_output_sha256, invalid_policy, reserve_exact,
};
use super::frames::{decoded_payload_frames_indexed, validate_accepted_record_schema};
use super::types::{
    AcrossSessionCandidate, AggregateValidation, AppliedCandidates, CandidateApplication,
    DecodedFrameContext, SampleIndex, fallback_skipped_details, is_supported_status,
};
use l2_workbench::{
    artifact::ArtifactValidationPolicy,
    job::{Counter, Job},
    protocol::{
        RelationalAppliedOutput, RelationalCandidateOutputs, RelationalFitStatus,
        RelationalParserScope, RelationalRecordSample, RelationalRetainedEvaluation,
        RelationalTransformCandidate, RelationalTransformPlan, RelationalTransformReport,
        apply_relational_transform_rule,
    },
    recovery::RecoveryError,
    sha256,
};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

impl<'a> CandidateApplication<'a> {
    pub(in crate::workbench::recovery_executor::relational) fn new(
        context: &'a RelationalDiscoveryContext,
        samples: &'a [RelationalRecordSample<'a>],
        search_plan: &'a RelationalTransformPlan,
        artifact_validation_policy: ArtifactValidationPolicy,
        cohort_work_budget: usize,
        report: &RelationalTransformReport,
        job: Option<&'a Job>,
    ) -> Result<Self, RecoveryExecutionError> {
        let maximum_materialized_rules = search_plan
            .limits
            .max_retained_candidates
            .min(MAX_RETAINED_RELATIONAL_APPLICATIONS);
        let supported_rules = report
            .candidates
            .iter()
            .filter(|candidate| is_supported_status(candidate.status))
            .count();
        let retained_rules = reserve_exact(
            maximum_materialized_rules,
            "retained relational rule allocation failed",
        )?;
        let sample_index = SampleIndex::build(samples, &context.samples)?;
        Ok(Self {
            context,
            samples,
            sample_index,
            samples_by_session: None,
            search_plan,
            artifact_validation_policy,
            cohort_work_budget,
            replay_work_remaining: cohort_work_budget.saturating_sub(report.work_bytes),
            job,
            supported_rules,
            attempted_rule_count: 0,
            qualified_rule_count: 0,
            aggregate_parser_checks: Vec::new(),
            application_evidence_checks: Vec::new(),
            application_unresolved: !context.input_coverage_complete,
            retained_rules,
            structural_evidence: Vec::new(),
            retained_frame_bytes: 0,
            aliases: HashSet::new(),
            decoded_aliases: HashSet::new(),
        })
    }

    pub(in crate::workbench::recovery_executor::relational) fn apply(
        mut self,
        report: &RelationalTransformReport,
        evaluations: Vec<RelationalRetainedEvaluation<GateAssessment>>,
        gate: &CandidateGate<'_>,
    ) -> Result<AppliedCandidates, RecoveryExecutionError> {
        if evaluations.len() != report.candidates.len() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        for (candidate_index, (candidate, evaluation)) in
            report.candidates.iter().zip(evaluations).enumerate()
        {
            self.apply_candidate(candidate_index, candidate, report, evaluation, gate)?;
        }
        self.retained_rules
            .sort_unstable_by_key(|rule| rule.candidate_index);
        let applied_rules = self.retained_rules.len();
        let retained_rules = std::mem::take(&mut self.retained_rules);
        let mut outputs = Vec::new();
        let mut decoded_frames = Vec::new();
        let mut accepted_schemas = reserve_exact(
            retained_rules.len(),
            "accepted relational schema allocation failed",
        )?;
        for mut rule in retained_rules {
            outputs.append(&mut rule.outputs);
            decoded_frames.append(&mut rule.decoded_frames);
            if let Some(accepted) = rule.accepted_schema.take() {
                accepted_schemas.push((rule.candidate_index, accepted));
            }
        }
        let replay_used = self
            .cohort_work_budget
            .saturating_sub(report.work_bytes)
            .saturating_sub(self.replay_work_remaining);
        let used_work = report
            .work_bytes
            .checked_add(replay_used)
            .ok_or_else(|| invalid_policy("relational work count overflowed"))?;
        let reason = if self.application_unresolved {
            Some("aggregate_application_unresolved")
        } else if self.qualified_rule_count > applied_rules
            || self.attempted_rule_count < self.supported_rules
        {
            Some("supported_rule_application_limit")
        } else {
            None
        };
        Ok(AppliedCandidates {
            outputs,
            decoded_frames,
            accepted_schemas,
            structural_evidence: self.structural_evidence,
            aggregate_parser_checks: self.aggregate_parser_checks,
            application_evidence_checks: self.application_evidence_checks,
            supported_rules: self.supported_rules,
            applied_rules,
            used_work,
            reason,
        })
    }

    fn apply_candidate(
        &mut self,
        candidate_index: usize,
        candidate: &RelationalTransformCandidate,
        report: &RelationalTransformReport,
        evaluation: RelationalRetainedEvaluation<GateAssessment>,
        gate: &CandidateGate<'_>,
    ) -> Result<(), RecoveryExecutionError> {
        if !is_supported_status(candidate.status) {
            return Ok(());
        }
        self.attempted_rule_count += 1;
        check_cancelled(self.job)?;
        let candidate_outputs = self.replay_candidate_outputs(candidate, evaluation.outputs)?;
        let assessment = evaluation.assessment;
        match candidate.rule.parser_scope {
            RelationalParserScope::EachSession => {
                if assessment.accepted_schema.is_some() {
                    return Err(RecoveryError::InvariantFailure.into());
                }
                self.apply_each_session(
                    candidate_index,
                    candidate,
                    candidate_outputs,
                    &assessment.details,
                )
            }
            RelationalParserScope::AcrossSessions => self.apply_across_sessions(
                candidate_index,
                candidate,
                candidate_outputs,
                assessment,
                report,
                gate,
            ),
        }
    }

    fn ensure_samples_by_session(&mut self) {
        if self.samples_by_session.is_some() {
            return;
        }
        let mut grouped = HashMap::<u64, Vec<RelationalRecordSample<'a>>>::new();
        for sample in self.samples {
            grouped
                .entry(sample.context.session)
                .or_default()
                .push(sample.clone());
        }
        self.samples_by_session = Some(grouped);
    }

    fn replay_session_output(
        &self,
        candidate: &RelationalTransformCandidate,
        session: u64,
        captured_outputs: &mut Option<Vec<RelationalAppliedOutput>>,
    ) -> Result<Option<RelationalAppliedOutput>, RecoveryExecutionError> {
        if let Some(captured) = captured_outputs {
            if !self.samples.iter().any(|s| s.context.session == session) {
                return Ok(None);
            }
            let position = captured
                .iter()
                .position(|output| output.session.session == session)
                .ok_or(RecoveryError::InvariantFailure)?;
            return Ok(Some(captured.remove(position)));
        }
        let Some(session_samples) = self
            .samples_by_session
            .as_ref()
            .and_then(|grouped| grouped.get(&session))
        else {
            return Ok(None);
        };
        apply_relational_transform_rule(
            session_samples,
            &candidate.rule,
            self.search_plan.limits,
            self.replay_work_remaining,
        )
        .map(Some)
        .map_err(Into::into)
    }

    fn replay_candidate_outputs(
        &mut self,
        candidate: &RelationalTransformCandidate,
        captured_outputs: Option<RelationalCandidateOutputs>,
    ) -> Result<Vec<RelationalAppliedOutput>, RecoveryExecutionError> {
        // Replay every retained output against its frozen length and digest
        let expected_check_status = match candidate.rule.parser_scope {
            RelationalParserScope::EachSession => RelationalFitStatus::ConstraintsSatisfied,
            RelationalParserScope::AcrossSessions => {
                RelationalFitStatus::TransformConstraintsSatisfied
            }
        };
        let all_checks = candidate
            .discovery
            .checks
            .iter()
            .chain(&candidate.heldout.checks);
        let mut captured_outputs = captured_outputs.map(|outputs| {
            let mut captured = outputs.discovery;
            captured.extend(outputs.heldout);
            captured.sort_unstable_by_key(|output| output.session_order);
            captured
        });
        if captured_outputs.is_none() {
            self.ensure_samples_by_session();
        }
        let mut candidate_outputs = Vec::new();
        for check in all_checks {
            if check.status != expected_check_status {
                return Err(invalid_policy(
                    "supported relational candidate contains an unexpected session check",
                ));
            }
            check_cancelled(self.job)?;
            let Some(applied) = self.replay_session_output(
                candidate,
                check.session.session,
                &mut captured_outputs,
            )?
            else {
                continue;
            };
            if check.output_length != Some(applied.bytes.len())
                || check.output_sha256.as_deref() != Some(sha256(&applied.bytes).as_str())
            {
                return Err(invalid_policy(
                    "relational rule replay did not match its frozen check",
                ));
            }
            if captured_outputs.is_none() {
                self.replay_work_remaining = self
                    .replay_work_remaining
                    .checked_sub(applied.work_bytes)
                    .ok_or_else(|| invalid_policy("relational replay exceeded admitted work"))?;
            }
            candidate_outputs.push(applied);
        }
        if captured_outputs
            .as_ref()
            .is_some_and(|captured| !captured.is_empty())
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(candidate_outputs)
    }

    fn apply_each_session(
        &mut self,
        candidate_index: usize,
        candidate: &RelationalTransformCandidate,
        candidate_outputs: Vec<RelationalAppliedOutput>,
        gate_details: &Value,
    ) -> Result<(), RecoveryExecutionError> {
        let mut candidate_applied = false;
        let mut candidate_retained_outputs = reserve_exact(
            candidate_outputs.len(),
            "relational output allocation failed",
        )?;
        let mut candidate_aliases = reserve_exact(
            candidate_outputs.len(),
            "relational output allocation failed",
        )?;
        for applied in candidate_outputs {
            let session_id = applied.session.session;
            let session_order = applied.session_order;
            let seed_sample = applied.seed_sample;
            // Reuse the frozen SHA-256 already validated during replay_candidate_outputs
            let digest = checked_output_sha256(candidate, &applied)?.to_owned();
            let alias = (vec![session_id], digest.clone());
            if !self.aliases.contains(&alias) && !candidate_aliases.contains(&alias) {
                candidate_aliases.push(alias);
                candidate_retained_outputs.push(AppliedOutput {
                    candidate_index,
                    value: applied,
                    sha256: digest,
                    parser_format: candidate.rule.parser_format,
                    session_ids: vec![session_id],
                    session_orders: vec![session_order],
                    seed_samples: vec![seed_sample],
                });
            }
            candidate_applied = true;
        }
        if candidate_applied {
            self.qualified_rule_count = self.qualified_rule_count.saturating_add(1);
            let retained = RetainedRelationalRule {
                candidate_index,
                evidence_priority: GateStatus::ArtifactValidated.priority(),
                outputs: candidate_retained_outputs,
                decoded_frames: Vec::new(),
                accepted_schema: None,
                decoded_alias: None,
                aggregate_aliases: candidate_aliases,
            };
            let actually_retained = self.commit_retained_rule(retained)?;
            self.application_evidence_checks.push(json!({
                "candidate_index":candidate_index,
                "status":GateStatus::ArtifactValidated.as_str(),
                "artifact_validated":actually_retained,
                "structurally_supported":actually_retained,
                "reason":"exact_each_session_parser_constraints_satisfied",
                "details":gate_details,
                "accepted_record_schema":Value::Null,
            }));
        }
        Ok(())
    }

    fn apply_across_sessions(
        &mut self,
        candidate_index: usize,
        candidate: &RelationalTransformCandidate,
        mut candidate_outputs: Vec<RelationalAppliedOutput>,
        mut gate_assessment: GateAssessment,
        report: &RelationalTransformReport,
        gate: &CandidateGate<'_>,
    ) -> Result<(), RecoveryExecutionError> {
        candidate_outputs.sort_by_key(|output| output.session_order);
        let expected_session_orders = candidate_outputs
            .iter()
            .map(|output| output.session_order)
            .collect::<Vec<_>>();
        let (candidate_frames, output_digests) = self.decoded_candidate_frames(
            candidate_index,
            candidate,
            &candidate_outputs,
            &expected_session_orders,
        )?;
        let aggregate_validation =
            self.validate_aggregate(candidate_index, candidate, &candidate_outputs)?;
        let fallback_required = gate_assessment.needs_full_inference(self.replay_work_remaining);
        let (exact_aggregate_output, aggregate_alias) = match aggregate_validation {
            AggregateValidation::Validated { output, alias } => {
                // Keep ArtifactValidated even when the aggregate bytes match a prior alias
                gate_assessment.status = GateStatus::ArtifactValidated;
                gate_assessment.assessment_scope = Some(SchemaOffsetScope::CompleteInput);
                if fallback_required {
                    gate_assessment.details = fallback_skipped_details(
                        &gate_assessment.details,
                        "aggregate_artifact_validated",
                    );
                }
                (output.map(|output| *output), alias)
            }
            AggregateValidation::NotValidated => {
                self.apply_deferred_full_inference(
                    candidate,
                    &candidate_frames,
                    report,
                    &mut gate_assessment,
                    gate,
                )?;
                (None, None)
            }
        };
        if let Some(accepted) = &gate_assessment.accepted_schema {
            validate_accepted_record_schema(
                candidate_index,
                &candidate_frames,
                accepted,
                |_, frame| Ok(Cow::Owned(sha256(&frame.bytes))),
            )?;
        }
        let (candidate_status, candidate_priority) =
            self.initial_candidate_status(&gate_assessment)?;
        self.retain_across_session_candidate(AcrossSessionCandidate {
            candidate_index,
            rule: &candidate.rule,
            outputs: &candidate_outputs,
            output_digests,
            frames: candidate_frames,
            assessment: gate_assessment,
            status: candidate_status,
            priority: if candidate_status == GateStatus::ArtifactValidated {
                GateStatus::ArtifactValidated.priority()
            } else {
                candidate_priority
            },
            exact_aggregate_output,
            aggregate_alias,
        })
    }

    fn apply_deferred_full_inference(
        &mut self,
        candidate: &RelationalTransformCandidate,
        candidate_frames: &[DecodedFrameOutput],
        report: &RelationalTransformReport,
        assessment: &mut GateAssessment,
        gate: &CandidateGate<'_>,
    ) -> Result<(), RecoveryExecutionError> {
        if !assessment.needs_full_inference(self.replay_work_remaining) {
            return Ok(());
        }
        let previous_work_limit = assessment.work_limited_at;
        let primary_details = std::mem::take(&mut assessment.details);
        if self.replay_work_remaining == 0 {
            assessment.details =
                fallback_skipped_details(&primary_details, "application_work_limit");
            return Ok(());
        }
        let admitted_work = self.replay_work_remaining;
        let fallback = gate.screen_full_inference(
            candidate_frames,
            report,
            candidate.rule.parser_format,
            self.replay_work_remaining,
        )?;
        if fallback.work_bytes > self.replay_work_remaining {
            return Err(invalid_policy(
                "deferred relational inference exceeded admitted application work",
            ));
        }
        self.replay_work_remaining -= fallback.work_bytes;
        assessment.status = fallback.status;
        assessment.accepted_schema = fallback.accepted_schema;
        assessment.structural_evidence = fallback.structural_evidence;
        assessment.assessment_scope = Some(SchemaOffsetScope::CompleteInput);
        assessment.work_limited_at = fallback.work_limited_at;
        assessment.details = json!({
            "primary_assessment":primary_details,
            "full_inference_fallback":{
                "attempted":true,
                "previous_work_limit":previous_work_limit,
                "admitted_work_bytes":admitted_work,
                "work_bytes":fallback.work_bytes,
                "assessment":fallback.details,
            }
        });
        Ok(())
    }

    fn initial_candidate_status(
        &mut self,
        gate_assessment: &GateAssessment,
    ) -> Result<(GateStatus, u8), RecoveryExecutionError> {
        let status = gate_assessment.status;
        if status == GateStatus::Pending {
            self.application_unresolved = true;
        } else if status == GateStatus::Contradicted
            && let Some(job) = self.job
        {
            job.increment(Counter::CandidatesRejected, 1)?;
        }
        Ok((status, status.priority()))
    }

    fn decoded_candidate_frames(
        &self,
        candidate_index: usize,
        candidate: &RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        expected_session_orders: &[u64],
    ) -> Result<(Vec<DecodedFrameOutput>, Vec<String>), RecoveryExecutionError> {
        let frame_context = DecodedFrameContext {
            samples: self.samples,
            stored_samples: &self.context.samples,
            candidate_index,
            expected_session_orders,
            raw_directional_run: self.context.key.framing_rule_json == RAW_RUN_FRAMING_RULE,
            job: self.job,
        };
        let mut candidate_frames = Vec::new();
        let mut output_digests = reserve_exact(
            candidate_outputs.len(),
            "relational output allocation failed",
        )?;
        for applied in candidate_outputs {
            let output_sha256 = checked_output_sha256(candidate, applied)?;
            output_digests.push(output_sha256.to_owned());
            candidate_frames.extend(decoded_payload_frames_indexed(
                &frame_context,
                Some(&self.sample_index),
                applied,
                &candidate.rule,
                output_sha256,
            )?);
        }
        Ok((candidate_frames, output_digests))
    }
}
