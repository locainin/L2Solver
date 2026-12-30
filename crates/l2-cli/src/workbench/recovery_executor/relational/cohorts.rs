use super::{
    application::ApplicationCoverage,
    publication, search,
    types::{
        OUTPUT_KIND, PreparedRelationalCohort, RelationalDiscoveryContext, RelationalLane,
        active_node_id_digest, count_sorted_sessions, invalid_policy, operational, reserve_exact,
    },
};
use crate::workbench::recovery_executor::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
    case_input::try_clone_string,
};
use l2_workbench::{
    protocol::{RelationalTransformLimits, RelationalTransformPlan},
    recovery::{EnqueueOutcome, RecoveryError},
};

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn report_incremental_metadata_omission(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(reason) = self.relational_samples.incremental_metadata_stop.clone() else {
            return Ok(());
        };
        if self.relational_samples.incremental_metadata_reported {
            return Ok(());
        }
        let limit = self
            .policy
            .relational_incremental_plan
            .as_ref()
            .ok_or(RecoveryError::InvariantFailure)?
            .limits
            .max_total_bytes;
        self.omissions.try_reserve(1).map_err(|source| {
            operational("relational metadata omission allocation failed", source)
        })?;
        self.omissions
            .push(RecoveryOmission::RelationalIncrementalMetadata { limit, reason });
        self.relational_samples.incremental_metadata_reported = true;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn omit_unsearched_incremental_cohorts(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(plan) = &self.policy.relational_incremental_plan else {
            return Ok(());
        };
        self.omissions
            .try_reserve(self.relational_samples.incremental_cohorts.len())
            .map_err(|source| operational("relational omission allocation failed", source))?;
        for cohort in &mut self.relational_samples.incremental_cohorts {
            if cohort.evidence_limit_reported {
                continue;
            }
            let active = cohort.sorted_active_samples();
            let mut node_ids =
                reserve_exact(active.len(), "relational omission allocation failed")?;
            node_ids.extend(active.iter().map(|sample| sample.node_id));
            let active_digest = active_node_id_digest(&node_ids);
            if active_digest.is_none() || active_digest == cohort.completed_active_digest {
                continue;
            }
            let source_id = cohort
                .key
                .as_ref()
                .ok_or(RecoveryError::InvariantFailure)?
                .source_id
                .clone();
            let sessions_available = count_sorted_sessions(&active);
            self.omissions
                .push(RecoveryOmission::RelationalTransformAnalysis {
                    source_id,
                    report_node_id: None,
                    application_coverage_complete: None,
                    sessions_available,
                    omitted_sessions: cohort.omitted_sessions,
                    omitted_samples: cohort.omitted_samples,
                    omitted_rules: 0,
                    candidate_limit_remaining: plan.limits.max_candidates,
                    locator_candidate_limit_remaining: plan
                        .limits
                        .max_locator_candidates
                        .saturating_mul(2),
                    work_bytes_remaining: plan
                        .limits
                        .max_work_bytes
                        .min(self.coordinator.remaining_work_bytes()),
                    input_coverage_complete: cohort.input_coverage_complete,
                    search_exhaustive_within_plan: false,
                    report_details_complete: false,
                    reason: Some("incremental_evidence_limit".into()),
                });
            cohort.evidence_limit_reported = true;
        }
        Ok(())
    }

    pub(super) fn relational_session_omission(
        &mut self,
        source_id: &str,
        omitted_sessions: usize,
        omitted_samples: usize,
        input_coverage_complete: bool,
        reason: &'static str,
        limits: RelationalTransformLimits,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .try_reserve(1)
            .map_err(|source| operational("relational omission allocation failed", source))?;
        self.omissions
            .push(RecoveryOmission::RelationalTransformAnalysis {
                source_id: try_clone_string(source_id).map_err(|source| {
                    operational("relational omission source allocation failed", source)
                })?,
                report_node_id: None,
                application_coverage_complete: None,
                sessions_available: 0,
                omitted_sessions,
                omitted_samples,
                omitted_rules: 0,
                candidate_limit_remaining: limits.max_candidates,
                locator_candidate_limit_remaining: limits.max_locator_candidates.saturating_mul(2),
                work_bytes_remaining: limits.max_work_bytes,
                input_coverage_complete,
                search_exhaustive_within_plan: false,
                report_details_complete: true,
                reason: Some(reason.into()),
            });
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn flush_relational_cohorts(
        &mut self,
        lane: RelationalLane,
    ) -> Result<bool, RecoveryExecutionError> {
        let mut scheduled_any = false;
        let task = match lane {
            RelationalLane::Normal => RecoveryTask::RelationalTransformDiscovery,
            RelationalLane::Incremental => RecoveryTask::RelationalTransformDiscoveryIncremental,
        };
        for cohort_index in 0..self.relational_samples.cohorts(lane).len() {
            let Some((active_digest, context)) = ({
                let cohort = self
                    .relational_samples
                    .cohorts_mut(lane)
                    .get_mut(cohort_index)
                    .ok_or(RecoveryError::InvariantFailure)?;
                let key = cohort.key.clone().ok_or(RecoveryError::InvariantFailure)?;
                let active = cohort.sorted_active_samples();
                let mut node_ids =
                    reserve_exact(active.len(), "relational input allocation failed")?;
                node_ids.extend(active.iter().map(|sample| sample.node_id));
                let active_digest = active_node_id_digest(&node_ids);
                if active_digest.is_none() || active_digest == cohort.scheduled_active_digest {
                    None
                } else {
                    let sessions_available = count_sorted_sessions(&active);
                    Some((
                        active_digest,
                        RelationalDiscoveryContext {
                            lane,
                            key,
                            sample_node_ids: node_ids,
                            samples: active,
                            sessions_available,
                            omitted_sessions: cohort.omitted_sessions,
                            omitted_samples: cohort.omitted_samples,
                            source_eligibility_omissions: cohort.source_eligibility_omissions,
                            input_coverage_complete: cohort.input_coverage_complete,
                        },
                    ))
                }
            }) else {
                continue;
            };
            let result = self.coordinator.enqueue_nodes(
                self.case,
                &context.sample_node_ids,
                task.clone(),
            )?;
            let candidate_id = match &result {
                EnqueueOutcome::Queued(id)
                | EnqueueOutcome::Merged(id)
                | EnqueueOutcome::MergedNeedsContext(id)
                | EnqueueOutcome::CycleSkipped { candidate_id: id } => Some(*id),
                EnqueueOutcome::ResourceExhausted { .. } => None,
            };
            self.record_enqueue(result, &task, &context.sample_node_ids)?;
            if let Some(candidate_id) = candidate_id {
                // Record scheduled state only after the coordinator actually admits the cohort
                self.relational_samples
                    .cohorts_mut(lane)
                    .get_mut(cohort_index)
                    .ok_or(RecoveryError::InvariantFailure)?
                    .scheduled_active_digest = active_digest;
                let contexts = self.relational_discoveries.entry(candidate_id).or_default();
                if !contexts.iter().any(|existing| {
                    existing.key == context.key
                        && existing.sample_node_ids == context.sample_node_ids
                }) {
                    contexts.try_reserve(1).map_err(|source| {
                        operational("relational discovery context allocation failed", source)
                    })?;
                    contexts.push(context);
                }
                scheduled_any = true;
            }
        }
        Ok(scheduled_any)
    }

    pub(in crate::workbench::recovery_executor) fn run_relational_transform_discovery(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let contexts = self
            .relational_discoveries
            .get(&candidate_id)
            .cloned()
            .ok_or(RecoveryError::InvariantFailure)?;
        if contexts.is_empty() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let mut work_remaining = self.coordinator.remaining_work_bytes();
        let (_, base_plan) = self.relational_task_plan(candidate_id)?;
        let mut histories = std::mem::take(&mut self.relational_samples.histories);
        let prepared = {
            let job = self.job.as_ref().map(|progress| &progress.job);
            search::prepare_contexts(
                self,
                contexts,
                &base_plan,
                &mut work_remaining,
                &mut histories,
                job,
            )
        };
        self.relational_samples.histories = histories;
        self.publish_prepared_relational(candidate_id, &prepared?, work_remaining)
    }

    pub(in crate::workbench::recovery_executor) fn publish_prepared_relational(
        &mut self,
        candidate_id: RecoveryCandidateId,
        prepared: &[PreparedRelationalCohort],
        work_remaining: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let contexts = self
            .relational_discoveries
            .get(&candidate_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        let origins = contexts
            .iter()
            .flat_map(|context| context.sample_node_ids.iter().copied())
            .collect::<Vec<_>>();
        let (task, _) = self.relational_task_plan(candidate_id)?;
        let total_work = self
            .coordinator
            .remaining_work_bytes()
            .checked_sub(work_remaining)
            .ok_or(RecoveryError::InvariantFailure)?;
        if !self.charge_work(candidate_id, &task, &origins, total_work)? {
            self.discard_unpublished_histories(prepared);
            return Ok(());
        }
        if !self.check_output(
            candidate_id,
            &task,
            &origins,
            prepared_output_bytes(prepared)?,
        )? {
            self.discard_unpublished_histories(prepared);
            return Ok(());
        }
        self.omissions
            .try_reserve(prepared.len())
            .map_err(|source| operational("relational omission allocation failed", source))?;
        let committed = self.case_transaction_and_finish(candidate_id, |case| {
            publication::publish_prepared_cohorts(case, prepared)
        })?;
        self.record_committed_cohorts(prepared);
        self.record_relational_omissions(prepared, &committed.report_node_ids);
        for output_node in committed.output_node_ids {
            self.enqueue_root(output_node, OUTPUT_KIND)?;
        }
        if self.plan.discover_records {
            self.defer_record_schema_group(committed.accepted_record_schemas)?;
        }
        for (key, frames) in committed.decoded_record_inputs {
            self.enqueue_relational_record_discovery(key, frames)?;
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn relational_task_plan(
        &self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(RecoveryTask, RelationalTransformPlan), RecoveryExecutionError> {
        let task = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .task()
            .clone();
        let base_plan = match task {
            RecoveryTask::RelationalTransformDiscovery => {
                self.policy.relational_transform_plan.clone()
            }
            RecoveryTask::RelationalTransformDiscoveryIncremental => self
                .policy
                .relational_incremental_plan
                .clone()
                .ok_or_else(|| invalid_policy("incremental relational plan is unavailable"))?,
            _ => return Err(RecoveryError::InvariantFailure.into()),
        };
        Ok((task, base_plan))
    }

    fn discard_unpublished_histories(&mut self, prepared: &[PreparedRelationalCohort]) {
        for cohort in prepared {
            self.relational_samples
                .histories
                .discard_context(&cohort.context);
        }
    }

    fn record_committed_cohorts(&mut self, prepared: &[PreparedRelationalCohort]) {
        // Only graph-committed rules can suppress their later exact replay
        for cohort in prepared {
            if let Some(stored) = self
                .relational_samples
                .cohorts_mut(cohort.context.lane)
                .iter_mut()
                .find(|stored| stored.key.as_ref() == Some(&cohort.context.key))
            {
                stored.completed_active_digest =
                    active_node_id_digest(&cohort.context.sample_node_ids);
            }
            if let Some(history) = self.relational_samples.histories.published_history(
                &cohort.context,
                self.policy.relational_transform_plan.limits.max_total_bytes,
            ) {
                for rule in &cohort.published_rules {
                    history.register_published_rule(rule);
                }
            }
        }
    }

    fn record_relational_omissions(
        &mut self,
        prepared: &[PreparedRelationalCohort],
        report_node_ids: &[u64],
    ) {
        // Publication creates exactly one report per cohort, in preparation order
        for (cohort, &report_node_id) in prepared.iter().zip(report_node_ids) {
            if cohort.reason.as_deref() == Some("insufficient_independent_sessions")
                && cohort.context.input_coverage_complete
                && cohort.context.omitted_sessions == 0
                && cohort.context.omitted_samples == 0
                && cohort.context.source_eligibility_omissions == 0
            {
                continue;
            }
            if cohort.search_exhaustive_within_plan
                && cohort.report_details_complete
                && cohort.context.input_coverage_complete
                && cohort.context.omitted_sessions == 0
                && cohort.context.omitted_samples == 0
                && cohort.context.source_eligibility_omissions == 0
                && cohort.reason.is_none()
            {
                continue;
            }
            self.omissions
                .push(RecoveryOmission::RelationalTransformAnalysis {
                    source_id: cohort.context.key.source_id.clone(),
                    sessions_available: cohort.context.sessions_available,
                    omitted_sessions: cohort.context.omitted_sessions,
                    omitted_samples: cohort.context.omitted_samples,
                    report_node_id: Some(report_node_id),
                    application_coverage_complete: cohort
                        .application_coverage
                        .map(ApplicationCoverage::complete),
                    omitted_rules: cohort
                        .application_coverage
                        .map_or(0, |coverage| coverage.retention_limited_rules),
                    candidate_limit_remaining: cohort.candidate_limit_remaining,
                    locator_candidate_limit_remaining: cohort.locator_candidate_limit_remaining,
                    work_bytes_remaining: cohort.work_bytes_remaining,
                    input_coverage_complete: cohort.context.input_coverage_complete,
                    search_exhaustive_within_plan: cohort.search_exhaustive_within_plan,
                    report_details_complete: cohort.report_details_complete,
                    reason: cohort.reason.clone(),
                });
        }
    }
}

fn prepared_output_bytes(
    prepared: &[PreparedRelationalCohort],
) -> Result<usize, RecoveryExecutionError> {
    let report_bytes = prepared
        .iter()
        .try_fold(0_usize, |total, cohort| {
            total.checked_add(cohort.report_bytes.len())
        })
        .ok_or_else(|| invalid_policy("relational report byte count overflowed"))?;
    prepared
        .iter()
        .flat_map(|cohort| &cohort.outputs)
        .try_fold(report_bytes, |total, output| {
            total.checked_add(output.value.bytes.len())
        })
        .and_then(|total| {
            prepared
                .iter()
                .flat_map(|cohort| &cohort.decoded_frames)
                .try_fold(total, |total, frame| total.checked_add(frame.bytes.len()))
        })
        .ok_or_else(|| invalid_policy("relational output byte count overflowed"))
}

#[cfg(test)]
mod regression_tests {
    use super::super::scheduler_tests::{add_cohort_views, simple_cohort};
    use super::super::types::{StoredSample, active_node_id_digest, count_sorted_sessions};
    use super::*;
    use crate::workbench::recovery_executor::{RecoveryPlan, normal_policy, test_support};
    use l2_workbench::protocol::{Direction, MessageContext};
    use serde_json::Value;
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn changed_active_membership_with_equal_count_is_rescheduled() -> TestResult {
        let mut case = l2_workbench::evidence::Case::new();
        let (key, samples) = simple_cohort(&mut case, 1)?;
        let node = case.add_bytes_node("frame", &[1, 3, 0xa5, 0x5a], Vec::new(), Value::Null)?;
        let mut replacement = samples.first().ok_or("missing sample")?.clone();
        replacement.node_id = node;
        replacement.context.session = 3;
        replacement.session_order = 3;
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
        add_cohort_views(&mut executor, key, &samples, &samples);
        assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
        assert!(!executor.flush_relational_cohorts(RelationalLane::Normal)?);
        // One session drops out and a new one arrives, keeping the active count at two
        let cohort = executor
            .relational_samples
            .cohorts
            .first_mut()
            .ok_or("missing cohort")?;
        cohort.incomplete_sessions.insert(1);
        cohort.samples.push(replacement);
        assert!(executor.flush_relational_cohorts(RelationalLane::Normal)?);
        Ok(())
    }

    #[test]
    fn sorted_session_count_matches_distinct_sessions() {
        let sample = |session| StoredSample {
            node_id: session,
            context: MessageContext {
                source: String::new(),
                scope: String::new(),
                session,
                direction: Direction::FirstToSecond,
            },
            session_order: session,
            direction_node_id: 0,
            episode_node_id: 0,
            stream_offset: 0,
        };
        assert_eq!(count_sorted_sessions(&[]), 0);
        assert_eq!(
            count_sorted_sessions(&[sample(1), sample(1), sample(2), sample(4)]),
            3
        );
        assert_eq!(active_node_id_digest(&[]), None);
        assert_ne!(
            active_node_id_digest(&[1, 2]),
            active_node_id_digest(&[2, 3])
        );
    }
}
