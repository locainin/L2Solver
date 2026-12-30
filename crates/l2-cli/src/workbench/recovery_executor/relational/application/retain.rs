use super::super::record_gate::GateStatus;
use super::super::{
    AppliedOutput, MAX_RETAINED_RELATIONAL_APPLICATIONS, RecoveryExecutionError,
    RetainedRelationalRule, invalid_policy, operational,
};
use super::frames::{accepted_record_schema_json, aggregate_validator, concatenate_outputs};
use super::types::{
    AcrossSessionCandidate, AggregateOutput, AggregateValidation, CandidateApplication,
    RetainOutcome, total_frame_bytes,
};
use l2_workbench::{
    artifact::{ArtifactStructure, ArtifactValidationFormat, ArtifactValidationOutcome},
    job::Counter,
    protocol::{RelationalAppliedOutput, RelationalTransformCandidate},
    recovery::RecoveryError,
    sha256,
};
use serde_json::{Value, json};
use std::cmp::Reverse;

impl CandidateApplication<'_> {
    // Across-session validation checks the joined bytes as one exact artifact
    pub(super) fn validate_aggregate(
        &mut self,
        candidate_index: usize,
        candidate: &RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
    ) -> Result<AggregateValidation, RecoveryExecutionError> {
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
        candidate: &RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate_length: usize,
        status: &'static str,
        maximum: Option<usize>,
    ) {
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
        candidate: &RelationalTransformCandidate,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate: AggregateOutput,
    ) -> Result<AggregateValidation, RecoveryExecutionError> {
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
        &self,
        validation: &ArtifactValidationOutcome,
    ) -> Result<(), RecoveryExecutionError> {
        let parser_unresolved = matches!(validation, ArtifactValidationOutcome::Omitted { .. });
        if let Some(job) = self.job
            && !parser_unresolved
        {
            job.increment(Counter::CandidatesRejected, 1)?;
        }
        Ok(())
    }

    pub(super) fn make_aggregate_output(
        &self,
        candidate_index: usize,
        parser_format: ArtifactValidationFormat,
        candidate_outputs: &[RelationalAppliedOutput],
        aggregate: AggregateOutput,
        digest: String,
    ) -> Result<AggregateValidation, RecoveryExecutionError> {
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

    pub(super) fn retain_across_session_candidate(
        &mut self,
        candidate: AcrossSessionCandidate<'_>,
    ) -> Result<(), RecoveryExecutionError> {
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
        let qualified = !candidate_retained_frames.is_empty();
        let actually_retained = if qualified {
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
        } else {
            false
        };
        self.application_evidence_checks.push(json!({
            "candidate_index":candidate_index,
            "status":status.as_str(),
            "retention_limited":qualified && !actually_retained,
            "work_limited_at":assessment.work_limited_at,
            "artifact_validated":actually_retained && status == GateStatus::ArtifactValidated,
            "structurally_supported":actually_retained && status == GateStatus::StructurallySupported,
            "details":assessment.details,
            "accepted_record_schema":accepted_schema_json,
        }));
        Ok(())
    }

    pub(super) fn commit_retained_rule(
        &mut self,
        retained: RetainedRelationalRule,
    ) -> Result<bool, RecoveryExecutionError> {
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
                    fields.insert("retention_limited".to_owned(), Value::Bool(true));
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

const fn candidate_outranks(
    candidate: &RetainedRelationalRule,
    existing: &RetainedRelationalRule,
) -> bool {
    candidate.evidence_priority > existing.evidence_priority
        || (candidate.evidence_priority == existing.evidence_priority
            && candidate.candidate_index < existing.candidate_index)
}

pub(super) fn retain_relational_rule(
    retained: &mut Vec<RetainedRelationalRule>,
    retained_frame_bytes: &mut usize,
    maximum_rules: usize,
    maximum_frame_bytes: usize,
    candidate: RetainedRelationalRule,
) -> Result<RetainOutcome, RecoveryExecutionError> {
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

pub(in crate::workbench::recovery_executor::relational) const fn should_retain_rule(
    status: GateStatus,
    input_coverage_complete: bool,
) -> bool {
    match status {
        GateStatus::ArtifactValidated => true,
        GateStatus::StructurallySupported => input_coverage_complete,
        GateStatus::Pending | GateStatus::Contradicted => false,
    }
}
