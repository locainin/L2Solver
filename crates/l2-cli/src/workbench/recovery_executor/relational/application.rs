use super::record_gate::{
    AcceptedFrameIdentity, AcceptedRecordSchema, GateStatus, SchemaOffsetScope,
};
use super::search::CandidateGate;
use super::{
    AppliedOutput, DecodedFrameOutput, GateAssessment, MAX_RETAINED_RELATIONAL_APPLICATIONS,
    RelationalDiscoveryContext, RetainedRelationalRule, StoredSample, check_cancelled,
    checked_output_sha256, invalid_policy, operational, reserve_exact,
};
use l2_workbench::{
    artifact::{ArtifactStructure, ArtifactValidationOutcome, ArtifactValidationPolicy},
    job::{Counter, Job},
    protocol::{
        ByteRange, RecordSchemaStrategy, RelationalAppliedOutput, RelationalCandidateOutputs,
        RelationalOutputMapping, RelationalParserScope, RelationalRecordSample,
        RelationalRetainedEvaluation, RelationalTransformPlan, RelationalTransformReport,
        RelationalTransformRule, apply_relational_transform_rule,
    },
    recovery::RecoveryError,
    sha256,
};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, HashSet},
};

pub(super) struct AppliedCandidates {
    pub(super) outputs: Vec<AppliedOutput>,
    pub(super) decoded_frames: Vec<DecodedFrameOutput>,
    pub(super) accepted_schemas: Vec<(usize, AcceptedRecordSchema)>,
    pub(super) structural_evidence: Vec<(usize, super::record_gate::StructuralEvidence)>,
    pub(super) aggregate_parser_checks: Vec<Value>,
    pub(super) application_evidence_checks: Vec<Value>,
    pub(super) supported_rules: usize,
    pub(super) applied_rules: usize,
    pub(super) used_work: usize,
    pub(super) reason: Option<&'static str>,
}

struct AcrossSessionCandidate<'a> {
    candidate_index: usize,
    rule: &'a RelationalTransformRule,
    outputs: &'a [RelationalAppliedOutput],
    output_digests: Vec<String>,
    frames: Vec<DecodedFrameOutput>,
    assessment: GateAssessment,
    status: GateStatus,
    priority: u8,
    exact_aggregate_output: Option<AppliedOutput>,
    aggregate_alias: Option<(Vec<u64>, String)>,
}

enum AggregateValidation {
    NotValidated,
    Validated {
        output: Option<Box<AppliedOutput>>,
        alias: Option<(Vec<u64>, String)>,
    },
}

enum RetainOutcome {
    Rejected,
    Retained(Vec<RetainedRelationalRule>),
}

pub(super) struct SampleIndex {
    by_node_id: HashMap<u64, (usize, usize)>,
}

impl SampleIndex {
    pub(super) fn build(
        samples: &[RelationalRecordSample<'_>],
        stored_samples: &[StoredSample],
    ) -> Result<Self, super::RecoveryExecutionError> {
        let mut stored_positions = HashMap::new();
        stored_positions
            .try_reserve(stored_samples.len())
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        for (stored_index, stored) in stored_samples.iter().enumerate() {
            stored_positions
                .entry(stored.node_id)
                .or_insert(stored_index);
        }
        let mut by_node_id = HashMap::new();
        by_node_id
            .try_reserve(samples.len())
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        for (sample_index, sample) in samples.iter().enumerate() {
            if let Some(&stored_index) = stored_positions.get(&sample.sample) {
                by_node_id
                    .entry(sample.sample)
                    .or_insert((sample_index, stored_index));
            }
        }
        Ok(Self { by_node_id })
    }
}

pub(super) struct DecodedFrameContext<'a> {
    pub(super) samples: &'a [RelationalRecordSample<'a>],
    pub(super) stored_samples: &'a [StoredSample],
    pub(super) candidate_index: usize,
    pub(super) expected_session_orders: &'a [u64],
    pub(super) raw_directional_run: bool,
    pub(super) job: Option<&'a Job>,
}

pub(super) struct AggregateOutput {
    pub(super) bytes: Vec<u8>,
    pub(super) payload_mappings: Vec<RelationalOutputMapping>,
    pub(super) seed_samples: Vec<u64>,
    pub(super) session_ids: Vec<u64>,
    pub(super) session_orders: Vec<u64>,
    pub(super) session_work: usize,
}

struct DecodedFrameBytes {
    bytes: Vec<u8>,
    payload_range: l2_workbench::protocol::ByteRange,
    preserved_header_end: Option<usize>,
    stream_offset: usize,
}

type DecodedOutputMappingKey = (u64, usize, usize, usize, usize);
pub(super) type DecodedAliasKey = (Vec<DecodedOutputMappingKey>, Vec<String>, String);

pub(super) struct CandidateApplication<'a> {
    context: &'a RelationalDiscoveryContext,
    samples: &'a [RelationalRecordSample<'a>],
    sample_index: SampleIndex,
    samples_by_session: Option<HashMap<u64, Vec<RelationalRecordSample<'a>>>>,
    search_plan: &'a RelationalTransformPlan,
    artifact_validation_policy: ArtifactValidationPolicy,
    cohort_work_budget: usize,
    replay_work_remaining: usize,
    job: Option<&'a Job>,
    supported_rules: usize,
    attempted_rule_count: usize,
    qualified_rule_count: usize,
    aggregate_parser_checks: Vec<Value>,
    application_evidence_checks: Vec<Value>,
    application_unresolved: bool,
    retained_rules: Vec<RetainedRelationalRule>,
    structural_evidence: Vec<(usize, super::record_gate::StructuralEvidence)>,
    retained_frame_bytes: usize,
    aliases: HashSet<(Vec<u64>, String)>,
    decoded_aliases: HashSet<DecodedAliasKey>,
}

const fn is_supported_status(status: l2_workbench::protocol::RelationalTransformStatus) -> bool {
    matches!(
        status,
        l2_workbench::protocol::RelationalTransformStatus::HeldoutConstraintsSatisfied
            | l2_workbench::protocol::RelationalTransformStatus::AwaitingAcrossSessionValidation
    )
}

fn fallback_skipped_details(primary: &Value, reason: &'static str) -> Value {
    json!({
        "primary_assessment":primary,
        "full_inference_fallback":{
            "attempted":false,
            "reason":reason,
            "work_bytes":0,
        }
    })
}

fn total_frame_bytes(
    frames: &[DecodedFrameOutput],
) -> Result<usize, super::RecoveryExecutionError> {
    frames
        .iter()
        .try_fold(0_usize, |total, frame| total.checked_add(frame.bytes.len()))
        .ok_or_else(|| invalid_policy("retained relational frame size overflowed"))
}

impl<'a> CandidateApplication<'a> {
    pub(super) fn new(
        context: &'a RelationalDiscoveryContext,
        samples: &'a [RelationalRecordSample<'a>],
        search_plan: &'a RelationalTransformPlan,
        artifact_validation_policy: ArtifactValidationPolicy,
        cohort_work_budget: usize,
        report: &RelationalTransformReport,
        job: Option<&'a Job>,
    ) -> Result<Self, super::RecoveryExecutionError> {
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

    pub(super) fn apply(
        mut self,
        report: &RelationalTransformReport,
        evaluations: Vec<RelationalRetainedEvaluation<GateAssessment>>,
        gate: &CandidateGate<'_>,
    ) -> Result<AppliedCandidates, super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        report: &RelationalTransformReport,
        evaluation: RelationalRetainedEvaluation<GateAssessment>,
        gate: &CandidateGate<'_>,
    ) -> Result<(), super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        session: u64,
        captured_outputs: &mut Option<Vec<RelationalAppliedOutput>>,
    ) -> Result<Option<RelationalAppliedOutput>, super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        captured_outputs: Option<RelationalCandidateOutputs>,
    ) -> Result<Vec<RelationalAppliedOutput>, super::RecoveryExecutionError> {
        // Replay every retained output against its frozen length and digest
        let expected_check_status = match candidate.rule.parser_scope {
            RelationalParserScope::EachSession => {
                l2_workbench::protocol::RelationalFitStatus::ConstraintsSatisfied
            }
            RelationalParserScope::AcrossSessions => {
                l2_workbench::protocol::RelationalFitStatus::TransformConstraintsSatisfied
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_outputs: Vec<RelationalAppliedOutput>,
        gate_details: &Value,
    ) -> Result<(), super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        mut candidate_outputs: Vec<RelationalAppliedOutput>,
        mut gate_assessment: GateAssessment,
        report: &RelationalTransformReport,
        gate: &CandidateGate<'_>,
    ) -> Result<(), super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_frames: &[DecodedFrameOutput],
        report: &RelationalTransformReport,
        assessment: &mut GateAssessment,
        gate: &CandidateGate<'_>,
    ) -> Result<(), super::RecoveryExecutionError> {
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
    ) -> Result<(GateStatus, u8), super::RecoveryExecutionError> {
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
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        expected_session_orders: &[u64],
    ) -> Result<(Vec<DecodedFrameOutput>, Vec<String>), super::RecoveryExecutionError> {
        let frame_context = DecodedFrameContext {
            samples: self.samples,
            stored_samples: &self.context.samples,
            candidate_index,
            expected_session_orders,
            raw_directional_run: self.context.key.framing_rule_json == super::RAW_RUN_FRAMING_RULE,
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

    // Across-session validation checks the joined bytes as one exact artifact
    fn validate_aggregate(
        &mut self,
        candidate_index: usize,
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
    ) -> Result<AggregateValidation, super::RecoveryExecutionError> {
        let aggregate_length = candidate_outputs
            .iter()
            .try_fold(0_usize, |total, output| {
                total.checked_add(output.bytes.len())
            })
            .ok_or_else(|| invalid_policy("relational aggregate output length overflowed"))?;
        if aggregate_length > self.search_plan.limits.max_total_bytes {
            self.record_aggregate_budget_failure(
                candidate_index,
                candidate,
                candidate_outputs,
                aggregate_length,
                "unresolved_on_aggregate_byte_limit",
                Some(self.search_plan.limits.max_total_bytes),
            );
            return Ok(AggregateValidation::NotValidated);
        }
        if aggregate_length > self.replay_work_remaining {
            self.record_aggregate_budget_failure(
                candidate_index,
                candidate,
                candidate_outputs,
                aggregate_length,
                "unresolved_on_aggregate_work_limit",
                None,
            );
            return Ok(AggregateValidation::NotValidated);
        }
        let aggregate = concatenate_outputs(candidate_outputs, aggregate_length, self.job)?;
        self.validate_aggregate_bytes(candidate_index, candidate, candidate_outputs, aggregate)
    }

    fn record_aggregate_budget_failure(
        &mut self,
        candidate_index: usize,
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate_length: usize,
        status: &'static str,
        maximum: Option<usize>,
    ) {
        self.application_unresolved = true;
        let mut check = json!({
            "candidate_index":candidate_index,
            "parser_format":format!("{:?}", candidate.rule.parser_format),
            "parser_scope":"across_sessions",
            "sessions":candidate_outputs.iter().map(|output| output.session.session).collect::<Vec<_>>(),
            "length":aggregate_length,
            "status":status,
        });
        if let Some(object) = check.as_object_mut() {
            if let Some(maximum) = maximum {
                object.insert("maximum".to_owned(), json!(maximum));
            } else {
                object.insert(
                    "remaining_work_bytes".to_owned(),
                    json!(self.replay_work_remaining),
                );
            }
        }
        self.aggregate_parser_checks.push(check);
    }

    fn validate_aggregate_bytes(
        &mut self,
        candidate_index: usize,
        candidate: &l2_workbench::protocol::RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate: AggregateOutput,
    ) -> Result<AggregateValidation, super::RecoveryExecutionError> {
        let aggregate_length = aggregate.bytes.len();
        let parser_work_limit = self
            .replay_work_remaining
            .checked_sub(aggregate_length)
            .ok_or_else(|| invalid_policy("relational parser work limit underflowed"))?;
        let validator = aggregate_validator(
            self.artifact_validation_policy,
            aggregate_length,
            parser_work_limit,
        )?;
        let validation = validator.validate_as(candidate.rule.parser_format, &aggregate.bytes);
        let zip_expansion_work = match &validation {
            ArtifactValidationOutcome::Validated {
                structure: ArtifactStructure::Zip(report),
                ..
            } => report.expanded_work_byte_count,
            _ => 0,
        };
        let parser_work = aggregate_length
            .checked_add(zip_expansion_work)
            .ok_or_else(|| invalid_policy("relational parser work overflowed"))?;
        self.replay_work_remaining = self
            .replay_work_remaining
            .checked_sub(parser_work)
            .ok_or_else(|| invalid_policy("relational parser exceeded admitted work"))?;
        let (accepted, validation_status) = match &validation {
            ArtifactValidationOutcome::Validated { range, .. }
                if range.offset == 0 && range.length == aggregate_length =>
            {
                (true, "validated_exact_range")
            }
            ArtifactValidationOutcome::Validated { .. } => (false, "validated_non_exact_range"),
            ArtifactValidationOutcome::BoundaryUnproven { .. } => (false, "boundary_unproven"),
            ArtifactValidationOutcome::Rejected { .. } => (false, "rejected"),
            ArtifactValidationOutcome::Unsupported { .. } => (false, "unsupported"),
            ArtifactValidationOutcome::Omitted { .. } => (false, "omitted_on_parser_budget"),
        };
        let digest = sha256(&aggregate.bytes);
        self.aggregate_parser_checks.push(json!({
            "candidate_index":candidate_index,
            "parser_format":format!("{:?}", candidate.rule.parser_format),
            "parser_scope":"across_sessions",
            "sessions":aggregate.session_ids,
            "length":aggregate_length,
            "sha256":&digest,
            "parser_work_bytes":parser_work,
            "status":validation_status,
            "accepted":accepted,
            "result":format!("{validation:?}"),
        }));
        if accepted {
            return self.make_aggregate_output(
                candidate_index,
                candidate.rule.parser_format,
                candidate_outputs,
                aggregate,
                digest,
            );
        }
        self.record_aggregate_rejection(&validation)?;
        Ok(AggregateValidation::NotValidated)
    }

    fn record_aggregate_rejection(
        &mut self,
        validation: &ArtifactValidationOutcome,
    ) -> Result<(), super::RecoveryExecutionError> {
        let parser_unresolved = matches!(validation, ArtifactValidationOutcome::Omitted { .. });
        self.application_unresolved |= parser_unresolved;
        if let Some(job) = self.job
            && !parser_unresolved
        {
            job.increment(Counter::CandidatesRejected, 1)?;
        }
        Ok(())
    }

    fn make_aggregate_output(
        &self,
        candidate_index: usize,
        parser_format: l2_workbench::artifact::ArtifactValidationFormat,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate: AggregateOutput,
        digest: String,
    ) -> Result<AggregateValidation, super::RecoveryExecutionError> {
        let Some(first) = candidate_outputs.first() else {
            return Err(invalid_policy(
                "supported relational rule produced no session outputs",
            ));
        };
        let alias = (aggregate.session_ids.clone(), digest.clone());
        if self.aliases.contains(&alias) {
            return Ok(AggregateValidation::Validated {
                output: None,
                alias: None,
            });
        }
        let work_bytes = aggregate
            .session_work
            .checked_add(aggregate.bytes.len())
            .ok_or_else(|| invalid_policy("relational aggregate work overflowed"))?;
        Ok(AggregateValidation::Validated {
            output: Some(Box::new(AppliedOutput {
                candidate_index,
                value: RelationalAppliedOutput {
                    session: first.session.clone(),
                    session_order: first.session_order,
                    seed_sample: first.seed_sample,
                    payload_mappings: aggregate.payload_mappings,
                    bytes: aggregate.bytes,
                    parser_validation_deferred: false,
                    work_bytes,
                },
                sha256: digest,
                parser_format,
                session_ids: aggregate.session_ids,
                session_orders: aggregate.session_orders,
                seed_samples: aggregate.seed_samples,
            })),
            alias: Some(alias),
        })
    }

    fn retain_across_session_candidate(
        &mut self,
        candidate: AcrossSessionCandidate<'_>,
    ) -> Result<(), super::RecoveryExecutionError> {
        let AcrossSessionCandidate {
            candidate_index,
            rule,
            outputs,
            output_digests,
            frames,
            mut assessment,
            status,
            priority,
            exact_aggregate_output,
            aggregate_alias,
        } = candidate;
        let accepted_schema = assessment.accepted_schema;
        if status == GateStatus::StructurallySupported
            && let Some(evidence) = assessment.structural_evidence.take()
        {
            self.structural_evidence
                .try_reserve(1)
                .map_err(|error| operational("structural evidence allocation failed", error))?;
            self.structural_evidence.push((candidate_index, evidence));
        }
        let keep_decoded_frames = should_retain_rule(status, self.context.input_coverage_complete);
        // Duplicate aliases keep the evidence graph bounded while preserving rank
        let decoded_alias = (
            outputs
                .iter()
                .flat_map(|output| {
                    output.payload_mappings.iter().map(|mapping| {
                        (
                            mapping.sample,
                            mapping.source_range.start,
                            mapping.source_range.end,
                            mapping.output_range.start,
                            mapping.output_range.end,
                        )
                    })
                })
                .collect::<Vec<_>>(),
            output_digests,
            format!("{:?}", rule.parser_format),
        );
        let has_unique_decoded_alias =
            keep_decoded_frames && !self.decoded_aliases.contains(&decoded_alias);
        let candidate_retained_frames = if has_unique_decoded_alias || accepted_schema.is_some() {
            frames
        } else {
            Vec::new()
        };
        let accepted_schema_json = accepted_schema.as_ref().map(accepted_record_schema_json);
        let actually_retained = if candidate_retained_frames.is_empty() {
            false
        } else {
            self.qualified_rule_count = self.qualified_rule_count.saturating_add(1);
            let candidate_retained_outputs = exact_aggregate_output.into_iter().collect();
            let retained = RetainedRelationalRule {
                candidate_index,
                evidence_priority: priority,
                outputs: candidate_retained_outputs,
                decoded_frames: candidate_retained_frames,
                accepted_schema,
                decoded_alias: has_unique_decoded_alias.then_some(decoded_alias),
                aggregate_aliases: aggregate_alias.into_iter().collect(),
            };
            self.commit_retained_rule(retained)?
        };
        self.application_evidence_checks.push(json!({
            "candidate_index":candidate_index,
            "status":status.as_str(),
            "artifact_validated":actually_retained && status == GateStatus::ArtifactValidated,
            "structurally_supported":actually_retained && status == GateStatus::StructurallySupported,
            "details":assessment.details,
            "accepted_record_schema":accepted_schema_json,
        }));
        Ok(())
    }

    fn commit_retained_rule(
        &mut self,
        retained: RetainedRelationalRule,
    ) -> Result<bool, super::RecoveryExecutionError> {
        let decoded_alias = retained.decoded_alias.clone();
        let aggregate_aliases = retained.aggregate_aliases.clone();
        let maximum_materialized_rules = self
            .search_plan
            .limits
            .max_retained_candidates
            .min(MAX_RETAINED_RELATIONAL_APPLICATIONS);
        let RetainOutcome::Retained(evicted) = retain_relational_rule(
            &mut self.retained_rules,
            &mut self.retained_frame_bytes,
            maximum_materialized_rules,
            self.search_plan.limits.max_total_bytes,
            retained,
        )?
        else {
            return Ok(false);
        };
        for removed in evicted {
            if let Some(alias) = removed.decoded_alias {
                self.decoded_aliases.remove(&alias);
            }
            for alias in removed.aggregate_aliases {
                self.aliases.remove(&alias);
            }
            // Clear retention flags on evicted report entries so they match actual retained outputs
            for check in &mut self.application_evidence_checks {
                if check
                    .get("candidate_index")
                    .and_then(Value::as_u64)
                    .and_then(|id| usize::try_from(id).ok())
                    == Some(removed.candidate_index)
                    && let Some(fields) = check.as_object_mut()
                {
                    fields.insert("artifact_validated".to_owned(), Value::Bool(false));
                    fields.insert("structurally_supported".to_owned(), Value::Bool(false));
                }
            }
        }
        if let Some(alias) = decoded_alias {
            self.decoded_aliases.insert(alias);
        }
        for alias in aggregate_aliases {
            self.aliases.insert(alias);
        }
        Ok(true)
    }
}

pub(super) fn concatenate_outputs(
    outputs: &[RelationalAppliedOutput],
    aggregate_length: usize,
    job: Option<&Job>,
) -> Result<AggregateOutput, super::RecoveryExecutionError> {
    check_cancelled(job)?;
    let mut bytes = reserve_exact(
        aggregate_length,
        "relational aggregate output allocation failed",
    )?;
    let mapping_count = outputs
        .iter()
        .try_fold(0_usize, |total, output| {
            total.checked_add(output.payload_mappings.len())
        })
        .ok_or_else(|| invalid_policy("relational payload mapping count overflowed"))?;
    let mut payload_mappings = reserve_exact(
        mapping_count,
        "relational payload mapping allocation failed",
    )?;
    let mut seed_samples =
        reserve_exact(outputs.len(), "relational aggregate seed allocation failed")?;
    let mut session_ids = reserve_exact(
        outputs.len(),
        "relational aggregate session allocation failed",
    )?;
    let mut session_orders = reserve_exact(
        outputs.len(),
        "relational aggregate order allocation failed",
    )?;
    let mut session_work = 0_usize;
    for applied in outputs {
        validate_output_mappings(&applied.payload_mappings, applied.bytes.len(), job)?;
        let aggregate_offset = bytes.len();
        bytes.extend_from_slice(&applied.bytes);
        append_aggregate_mappings(
            &mut payload_mappings,
            aggregate_offset,
            &applied.payload_mappings,
            job,
        )?;
        seed_samples.push(applied.seed_sample);
        session_ids.push(applied.session.session);
        session_orders.push(applied.session_order);
        session_work = session_work
            .checked_add(applied.work_bytes)
            .ok_or_else(|| invalid_policy("relational session work overflowed"))?;
    }
    Ok(AggregateOutput {
        bytes,
        payload_mappings,
        seed_samples,
        session_ids,
        session_orders,
        session_work,
    })
}

fn validate_output_mappings(
    mappings: &[RelationalOutputMapping],
    output_length: usize,
    job: Option<&Job>,
) -> Result<(), super::RecoveryExecutionError> {
    let mut next_output_start = 0_usize;
    let mut samples = HashSet::new();
    check_cancelled(job)?;
    samples
        .try_reserve(mappings.len())
        .map_err(|source| operational("relational mapping index allocation failed", source))?;
    for (index, mapping) in mappings.iter().enumerate() {
        if index.is_multiple_of(256) {
            check_cancelled(job)?;
        }
        let source_length = mapping
            .source_range
            .end
            .checked_sub(mapping.source_range.start)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mapped_output_length = mapping
            .output_range
            .end
            .checked_sub(mapping.output_range.start)
            .ok_or(RecoveryError::InvariantFailure)?;
        if mapping.sample == 0
            || !samples.insert(mapping.sample)
            || source_length == 0
            || source_length != mapped_output_length
            || mapping.output_range.start != next_output_start
            || mapping.output_range.end > output_length
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        next_output_start = mapping.output_range.end;
    }
    if mappings.is_empty() || next_output_start != output_length {
        return Err(RecoveryError::InvariantFailure.into());
    }
    Ok(())
}

fn append_aggregate_mappings(
    mappings: &mut Vec<RelationalOutputMapping>,
    aggregate_offset: usize,
    applied_mappings: &[RelationalOutputMapping],
    job: Option<&Job>,
) -> Result<(), super::RecoveryExecutionError> {
    for (index, mapping) in applied_mappings.iter().enumerate() {
        if index.is_multiple_of(256) {
            check_cancelled(job)?;
        }
        let output_range = mapping.output_range;
        mappings.push(RelationalOutputMapping {
            sample: mapping.sample,
            source_range: mapping.source_range,
            output_range: ByteRange {
                start: aggregate_offset
                    .checked_add(output_range.start)
                    .ok_or_else(|| invalid_policy("relational payload offset overflowed"))?,
                end: aggregate_offset
                    .checked_add(output_range.end)
                    .ok_or_else(|| invalid_policy("relational payload offset overflowed"))?,
            },
        });
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn decoded_payload_frames(
    context: &DecodedFrameContext<'_>,
    applied: &RelationalAppliedOutput,
    rule: &RelationalTransformRule,
    transformed_output_sha256: &str,
) -> Result<Vec<DecodedFrameOutput>, super::RecoveryExecutionError> {
    decoded_payload_frames_indexed(context, None, applied, rule, transformed_output_sha256)
}

pub(super) fn decoded_payload_frames_indexed(
    context: &DecodedFrameContext<'_>,
    sample_index: Option<&SampleIndex>,
    applied: &RelationalAppliedOutput,
    rule: &RelationalTransformRule,
    transformed_output_sha256: &str,
) -> Result<Vec<DecodedFrameOutput>, super::RecoveryExecutionError> {
    validate_output_mappings(&applied.payload_mappings, applied.bytes.len(), context.job)?;
    let mut frames = reserve_exact(
        applied.payload_mappings.len(),
        "decoded relational frame allocation failed",
    )?;
    for mapping in &applied.payload_mappings {
        check_cancelled(context.job)?;
        let (sample, stored) = if let Some(index) = sample_index {
            let &(sample_pos, stored_pos) = index
                .by_node_id
                .get(&mapping.sample)
                .ok_or(RecoveryError::InvariantFailure)?;
            (
                context
                    .samples
                    .get(sample_pos)
                    .ok_or(RecoveryError::InvariantFailure)?,
                context
                    .stored_samples
                    .get(stored_pos)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
        } else {
            (
                context
                    .samples
                    .iter()
                    .find(|sample| sample.sample == mapping.sample)
                    .ok_or(RecoveryError::InvariantFailure)?,
                context
                    .stored_samples
                    .iter()
                    .find(|stored| stored.node_id == mapping.sample)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
        };
        if sample.context.source != applied.session.source
            || sample.context.scope != applied.session.scope
            || sample.context.session != applied.session.session
            || sample.context.direction != rule.payload_locator.direction
            || sample.context != stored.context
            || sample.session_order != applied.session_order
            || stored.session_order != applied.session_order
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let transformed = applied
            .bytes
            .get(mapping.output_range.start..mapping.output_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        let decoded = materialize_decoded_frame_bytes(
            sample.bytes,
            stored.stream_offset,
            transformed,
            mapping.source_range,
            context.raw_directional_run,
        )?;
        frames.push(DecodedFrameOutput {
            context: sample.context.clone(),
            input_node_id: sample.sample,
            seed_sample: applied.seed_sample,
            session_order: applied.session_order,
            transformed_output_sha256: transformed_output_sha256.to_owned(),
            direction_node_id: stored.direction_node_id,
            episode_node_id: stored.episode_node_id,
            stream_offset: decoded.stream_offset,
            candidate_index: context.candidate_index,
            parser_format: rule.parser_format,
            expected_session_orders: context.expected_session_orders.to_vec(),
            payload_range: decoded.payload_range,
            preserved_header_end: decoded.preserved_header_end,
            bytes: decoded.bytes,
        });
    }
    Ok(frames)
}

fn materialize_decoded_frame_bytes(
    sample_bytes: &[u8],
    stream_offset: usize,
    transformed: &[u8],
    source_range: ByteRange,
    raw_directional_run: bool,
) -> Result<DecodedFrameBytes, super::RecoveryExecutionError> {
    // Raw runs have no observed header; framed records keep their original header
    if raw_directional_run {
        let source_payload = sample_bytes
            .get(source_range.start..source_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mut bytes = reserve_exact(
            source_payload.len(),
            "decoded relational frame allocation failed",
        )?;
        bytes.extend_from_slice(transformed);
        let payload_end = bytes.len();
        let stream_offset = stream_offset
            .checked_add(source_range.start)
            .ok_or_else(|| invalid_policy("decoded stream offset overflowed"))?;
        Ok(DecodedFrameBytes {
            bytes,
            payload_range: ByteRange {
                start: 0,
                end: payload_end,
            },
            preserved_header_end: None,
            stream_offset,
        })
    } else {
        let mut bytes = reserve_exact(
            sample_bytes.len(),
            "decoded relational frame allocation failed",
        )?;
        bytes.extend_from_slice(sample_bytes);
        let destination = bytes
            .get_mut(source_range.start..source_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        destination.copy_from_slice(transformed);
        Ok(DecodedFrameBytes {
            bytes,
            payload_range: source_range,
            preserved_header_end: Some(source_range.start),
            stream_offset,
        })
    }
}

const fn candidate_outranks(
    candidate: &RetainedRelationalRule,
    existing: &RetainedRelationalRule,
) -> bool {
    candidate.evidence_priority > existing.evidence_priority
        || (candidate.evidence_priority == existing.evidence_priority
            && candidate.candidate_index < existing.candidate_index)
}

fn retain_relational_rule(
    retained: &mut Vec<RetainedRelationalRule>,
    retained_frame_bytes: &mut usize,
    maximum_rules: usize,
    maximum_frame_bytes: usize,
    candidate: RetainedRelationalRule,
) -> Result<RetainOutcome, super::RecoveryExecutionError> {
    if maximum_rules == 0 {
        return Ok(RetainOutcome::Rejected);
    }
    let candidate_frame_bytes = total_frame_bytes(&candidate.decoded_frames)?;
    if candidate_frame_bytes > maximum_frame_bytes {
        return Ok(RetainOutcome::Rejected);
    }
    if retained.len() < maximum_rules
        && candidate_frame_bytes <= maximum_frame_bytes.saturating_sub(*retained_frame_bytes)
    {
        *retained_frame_bytes = retained_frame_bytes
            .checked_add(candidate_frame_bytes)
            .ok_or_else(|| invalid_policy("retained relational frame size overflowed"))?;
        retained
            .try_reserve(1)
            .map_err(|source| operational("retained relational rule allocation failed", source))?;
        retained.push(candidate);
        return Ok(RetainOutcome::Retained(Vec::new()));
    }
    // Evict strictly weaker rules weakest-first until both slot and byte budgets admit candidate
    let mut weaker = retained
        .iter()
        .enumerate()
        .filter(|(_, existing)| candidate_outranks(&candidate, existing))
        .map(|(index, existing)| {
            (
                index,
                existing.evidence_priority,
                Reverse(existing.candidate_index),
            )
        })
        .collect::<Vec<_>>();
    weaker.sort_unstable_by_key(|&(_, priority, reverse_index)| (priority, reverse_index));
    let mut to_evict = Vec::new();
    let mut evicted_bytes = 0_usize;
    let mut fits = false;
    for (index, _, _) in weaker {
        let existing = retained.get(index).ok_or(RecoveryError::InvariantFailure)?;
        evicted_bytes = evicted_bytes
            .checked_add(total_frame_bytes(&existing.decoded_frames)?)
            .ok_or_else(|| invalid_policy("retained relational frame size overflowed"))?;
        to_evict.push(index);
        let remaining_rules = retained.len().saturating_sub(to_evict.len());
        let available_bytes = maximum_frame_bytes
            .saturating_sub(*retained_frame_bytes)
            .saturating_add(evicted_bytes);
        if remaining_rules < maximum_rules && candidate_frame_bytes <= available_bytes {
            fits = true;
            break;
        }
    }
    if !fits {
        return Ok(RetainOutcome::Rejected);
    }
    to_evict.sort_unstable_by(|left, right| right.cmp(left));
    let mut evicted = Vec::with_capacity(to_evict.len());
    for index in to_evict {
        evicted.push(retained.swap_remove(index));
    }
    *retained_frame_bytes = retained_frame_bytes
        .checked_sub(evicted_bytes)
        .and_then(|total| total.checked_add(candidate_frame_bytes))
        .ok_or_else(|| invalid_policy("retained relational frame size overflowed"))?;
    retained.push(candidate);
    Ok(RetainOutcome::Retained(evicted))
}

pub(super) fn validate_accepted_record_schema<'digest>(
    candidate_index: usize,
    frames: &[DecodedFrameOutput],
    accepted: &AcceptedRecordSchema,
    mut frame_digest: impl FnMut(
        usize,
        &DecodedFrameOutput,
    ) -> Result<Cow<'digest, str>, super::RecoveryExecutionError>,
) -> Result<(), super::RecoveryExecutionError> {
    if accepted.frame_indices.is_empty()
        || accepted.frame_indices.len() != accepted.frame_identities.len()
        || accepted.artifact_receipt.output_length.is_none()
        || accepted.artifact_receipt.output_sha256.is_none()
    {
        return Err(invalid_policy(
            "accepted record schema has incomplete frame or artifact evidence",
        ));
    }
    let mut previous_index = None;
    for (frame_index, identity) in accepted
        .frame_indices
        .iter()
        .copied()
        .zip(&accepted.frame_identities)
    {
        if previous_index.is_some_and(|previous| previous >= frame_index) {
            return Err(invalid_policy(
                "accepted record schema frame membership is not strictly ordered",
            ));
        }
        let frame = frames
            .get(frame_index)
            .ok_or_else(|| invalid_policy("accepted record schema references a missing frame"))?;
        // A fresh record parse can supply the same identity without another byte pass
        let frame_bytes_sha256 = frame_digest(frame_index, frame)?;
        validate_accepted_frame_identity(
            identity,
            frame,
            frame_index,
            frame.bytes.len(),
            &frame_bytes_sha256,
        )?;
        if frame.candidate_index != candidate_index
            || frame.parser_format != accepted.artifact_format
        {
            return Err(invalid_policy(
                "accepted record schema does not match its frozen candidate",
            ));
        }
        previous_index = Some(frame_index);
    }
    if accepted
        .artifact_receipt
        .parts
        .iter()
        .any(|part| part.input_index >= accepted.frame_indices.len())
    {
        return Err(invalid_policy(
            "accepted artifact receipt references a missing frame",
        ));
    }
    Ok(())
}

pub(super) fn validate_accepted_frame_identity(
    identity: &AcceptedFrameIdentity,
    frame: &DecodedFrameOutput,
    frame_index: usize,
    frame_byte_length: usize,
    frame_bytes_sha256: &str,
) -> Result<(), super::RecoveryExecutionError> {
    if identity.frame_index != frame_index
        || identity.input_node_id != frame.input_node_id
        || identity.context != frame.context
        || identity.session_order != frame.session_order
        || identity.stream_offset != frame.stream_offset
        || identity.frame_byte_length != frame_byte_length
        || identity.frame_byte_length != frame.bytes.len()
        || identity.frame_bytes_sha256 != frame_bytes_sha256
    {
        return Err(invalid_policy(
            "accepted record schema frame identity changed before materialization",
        ));
    }
    Ok(())
}

pub(super) fn accepted_record_schema_json(accepted: &AcceptedRecordSchema) -> Value {
    let strategy = match accepted.strategy {
        RecordSchemaStrategy::FixedLayout => "fixed_layout",
        RecordSchemaStrategy::RepeatedBoundaries => "repeated_boundaries",
    };
    json!({
        "schema":&accepted.schema,
        "strategy":strategy,
        "frame_indices":accepted.frame_indices,
        "frame_identities":&accepted.frame_identities,
        "artifact_receipt":&accepted.artifact_receipt,
        "artifact_format":format!("{:?}", accepted.artifact_format),
    })
}

pub(super) const fn should_retain_rule(status: GateStatus, input_coverage_complete: bool) -> bool {
    match status {
        GateStatus::ArtifactValidated => true,
        GateStatus::StructurallySupported => input_coverage_complete,
        GateStatus::Pending | GateStatus::Contradicted => false,
    }
}

pub(in crate::workbench::recovery_executor) fn aggregate_validator(
    mut policy: ArtifactValidationPolicy,
    input_length: usize,
    zip_expansion_budget: usize,
) -> Result<l2_workbench::artifact::ArtifactValidator, super::RecoveryExecutionError> {
    policy.max_input_bytes = policy.max_input_bytes.min(input_length);
    policy.png_limits.max_input_bytes = policy.png_limits.max_input_bytes.min(input_length);
    policy.zip_limits.max_archive_bytes = policy.zip_limits.max_archive_bytes.min(input_length);
    policy.zip_limits.max_entry_expanded_bytes = policy
        .zip_limits
        .max_entry_expanded_bytes
        .min(zip_expansion_budget.max(1));
    policy.zip_limits.max_total_expanded_bytes = policy
        .zip_limits
        .max_total_expanded_bytes
        .min(zip_expansion_budget);
    l2_workbench::artifact::ArtifactValidator::new(policy)
        .map_err(|source| operational("relational artifact parser policy was rejected", source))
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use crate::workbench::recovery_executor::relational::{
        RelationalCohortKey, RelationalLane, regression_frame, search,
    };
    use l2_workbench::protocol::{
        Direction, RelationalSessionId, RelationalTransformEvaluationContext,
    };
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    fn rule(index: usize, status: GateStatus, frame_bytes: usize) -> RetainedRelationalRule {
        RetainedRelationalRule {
            candidate_index: index,
            evidence_priority: status.priority(),
            outputs: Vec::new(),
            decoded_frames: vec![regression_frame(1, vec![0; frame_bytes])],
            accepted_schema: None,
            decoded_alias: None,
            aggregate_aliases: Vec::new(),
        }
    }

    #[test]
    fn stronger_rule_evicts_weaker_rules_under_byte_budget_before_slot_limit() -> TestResult {
        let (mut retained, mut bytes) = (Vec::new(), 0);
        let weak = rule(0, GateStatus::StructurallySupported, 8);
        assert!(matches!(
            retain_relational_rule(&mut retained, &mut bytes, 8, 10, weak)?,
            RetainOutcome::Retained(_)
        ));
        // A free slot exists, but only eviction can free enough bytes
        let strong = rule(1, GateStatus::ArtifactValidated, 8);
        let RetainOutcome::Retained(evicted) =
            retain_relational_rule(&mut retained, &mut bytes, 8, 10, strong)?
        else {
            return Err("artifact-validated rule was dropped behind a weaker rule".into());
        };
        assert_eq!(evicted.first().map(|rule| rule.candidate_index), Some(0));
        assert_eq!(retained.first().map(|rule| rule.candidate_index), Some(1));
        assert_eq!(bytes, 8);
        Ok(())
    }

    #[test]
    fn weaker_rule_never_evicts_and_multiple_weak_rules_can_be_evicted() -> TestResult {
        let (mut retained, mut bytes) = (Vec::new(), 0);
        for index in 0..2 {
            let weak = rule(index, GateStatus::StructurallySupported, 4);
            retain_relational_rule(&mut retained, &mut bytes, 8, 10, weak)?;
        }
        let weaker = rule(5, GateStatus::Pending, 4);
        assert!(matches!(
            retain_relational_rule(&mut retained, &mut bytes, 8, 10, weaker)?,
            RetainOutcome::Rejected
        ));
        let strong = rule(9, GateStatus::ArtifactValidated, 10);
        let RetainOutcome::Retained(evicted) =
            retain_relational_rule(&mut retained, &mut bytes, 8, 10, strong)?
        else {
            return Err("strong rule needed two evictions".into());
        };
        assert_eq!(evicted.len(), 2);
        assert_eq!((retained.len(), bytes), (1, 10));
        Ok(())
    }

    #[test]
    fn duplicate_aggregate_alias_stays_artifact_validated() -> TestResult {
        let context = RelationalDiscoveryContext {
            lane: RelationalLane::Normal,
            key: RelationalCohortKey {
                source_id: "source".into(),
                scope_json: "scope".into(),
                endpoints_json: "{}".into(),
                direction: Direction::FirstToSecond,
                framing_rule_json: "framed".into(),
                schema_json: "{}".into(),
            },
            sample_node_ids: Vec::new(),
            samples: Vec::new(),
            sessions_available: 2,
            omitted_sessions: 0,
            omitted_samples: 0,
            source_eligibility_omissions: 0,
            input_coverage_complete: true,
        };
        let plan = RelationalTransformPlan::default();
        let report = search::empty_gate_report(&RelationalTransformEvaluationContext {
            discovery_sessions: &[],
            heldout_sessions: &[],
            work_bytes_remaining: 0,
        });
        let mut application = CandidateApplication::new(
            &context,
            &[],
            &plan,
            ArtifactValidationPolicy::default(),
            0,
            &report,
            None,
        )?;
        let output = RelationalAppliedOutput {
            session: RelationalSessionId {
                source: "source".into(),
                scope: "scope".into(),
                session: 1,
            },
            session_order: 1,
            seed_sample: 1,
            payload_mappings: Vec::new(),
            bytes: vec![1, 2, 3],
            parser_validation_deferred: false,
            work_bytes: 3,
        };
        let aggregate = || AggregateOutput {
            bytes: vec![1, 2, 3],
            payload_mappings: Vec::new(),
            seed_samples: vec![1],
            session_ids: vec![1],
            session_orders: vec![1],
            session_work: 3,
        };
        let digest = sha256(&[1, 2, 3]);
        application.aliases.insert((vec![1], digest.clone()));
        let format = l2_workbench::artifact::ArtifactValidationFormat::Png;
        let outcome = application.make_aggregate_output(
            0,
            format,
            std::slice::from_ref(&output),
            aggregate(),
            digest,
        )?;
        // The duplicate keeps its validated status but contributes no second output
        assert!(matches!(
            outcome,
            AggregateValidation::Validated {
                output: None,
                alias: None
            }
        ));
        Ok(())
    }
}
