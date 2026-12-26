use super::super::super::model::{
    RelationalEvaluationError, RelationalFit, RelationalFitStatus, RelationalRecordSample,
    RelationalSearchLimit, RelationalTransformCandidate, RelationalTransformError,
    RelationalTransformEvaluationContext, RelationalTransformLimits, RelationalTransformRule,
    RelationalTransformStatus,
};
use super::super::{
    history::{RelationalReplayHistory, ReplayDisposition},
    locator::LocatorCandidate,
    replay::{EvaluatedSplit, SplitHashMode, candidate_status, empty_fit, evaluate_split},
};
use super::SearchContext;
use super::retention::{retain_candidate, stop_for_work_limit};
use super::state::{
    CandidateEvaluator, CandidateOutcome, CandidateParameters, CandidateRetention, PreparedSearch,
    SearchState, checked_inc, make_rule,
};
use crate::job::{Counter, Job, Phase};

impl SearchContext<'_, '_> {
    pub(super) fn try_candidate<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        history: Option<&mut RelationalReplayHistory>,
        seed_locator: &LocatorCandidate,
        payload_locator: &LocatorCandidate,
        parameters: CandidateParameters,
        evaluator: &mut F,
    ) -> Result<CandidateOutcome, RelationalEvaluationError<E>> {
        if let Some(job) = self.job {
            job.check_cancelled()
                .map_err(RelationalTransformError::from)?;
        }
        let rule = make_rule(seed_locator, payload_locator, parameters, self.plan);
        if let Some(disposition) = history.as_deref().and_then(|history| history.lookup(&rule)) {
            let count = match disposition {
                ReplayDisposition::Rejected => &mut search.history_reused_rejections,
                ReplayDisposition::Published => &mut search.history_reused_published,
            };
            checked_inc(count, 1, "relational history reuse count overflowed")?;
            return Ok(CandidateOutcome::Continue);
        }
        if search.candidates_examined >= self.active_candidate_limit {
            if self.active_candidate_limit < self.plan.limits.max_candidates {
                return Ok(CandidateOutcome::StopPhase { evaluated: false });
            }
            search.stop(RelationalSearchLimit::CandidateCount);
            checked_inc(
                &mut search.omitted_candidates,
                1,
                "omitted relational candidate count overflowed",
            )?;
            search.omitted_candidates_exact = false;
            return Ok(CandidateOutcome::StopSearch);
        }
        if let Some(job) = self.job {
            job.record_work(Phase::TransformDiscovery, Counter::CandidatesExamined, 1)
                .map_err(RelationalTransformError::from)?;
        }
        search.candidates_examined += 1;
        self.evaluate_candidate(search, history, rule, evaluator)
    }

    fn evaluate_candidate<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        history: Option<&mut RelationalReplayHistory>,
        rule: RelationalTransformRule,
        evaluator: &mut F,
    ) -> Result<CandidateOutcome, RelationalEvaluationError<E>> {
        let discovery_evaluation = evaluate_split(
            self.samples,
            &self.prepared.discovery_groups,
            Some(&self.prepared.discovery_indexes),
            &rule,
            self.active_limits(),
            &mut search.work_bytes,
            self.settings.capture_outputs_for_evaluator,
            SplitHashMode::DeferUntilSupported,
        )?;
        let discovery_unresolved_on_budget =
            discovery_evaluation.fit.status == RelationalFitStatus::UnresolvedOnBudget;
        if discovery_evaluation.fit.supported_sessions.is_empty() {
            if discovery_evaluation.fit.status == RelationalFitStatus::Contradicted
                && discovery_evaluation.fit.unresolved_sessions.is_empty()
                && search.work_bytes < self.active_work_limit
            {
                search.record_rejection(history, &rule)?;
            }
            if discovery_evaluation.fit.status == RelationalFitStatus::Contradicted
                && let Some(job) = self.job
            {
                job.increment(Counter::CandidatesRejected, 1)
                    .map_err(RelationalTransformError::from)?;
            }
            if self.active_work_limit < self.plan.limits.max_work_bytes
                && (discovery_unresolved_on_budget || search.work_bytes >= self.active_work_limit)
            {
                return Ok(CandidateOutcome::StopPhase {
                    evaluated: !discovery_unresolved_on_budget,
                });
            }
            if discovery_unresolved_on_budget
                || search.work_bytes >= self.plan.limits.max_work_bytes
            {
                stop_for_work_limit(search, true)?;
            }
            if search.work_bytes >= self.active_work_limit {
                return Ok(CandidateOutcome::StopSearch);
            }
            return Ok(CandidateOutcome::Continue);
        }
        if discovery_unresolved_on_budget
            && self.active_work_limit == self.plan.limits.max_work_bytes
        {
            search.stop(RelationalSearchLimit::WorkBytes);
            search.omitted_candidates_exact = false;
        }
        self.evaluate_supported_candidate(search, history, rule, discovery_evaluation, evaluator)
    }

    fn evaluate_supported_candidate<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        history: Option<&mut RelationalReplayHistory>,
        rule: RelationalTransformRule,
        discovery_evaluation: EvaluatedSplit,
        evaluator: &mut F,
    ) -> Result<CandidateOutcome, RelationalEvaluationError<E>> {
        let EvaluatedSplit {
            fit: discovery,
            outputs: discovery_outputs,
        } = discovery_evaluation;
        let heldout_evaluation = evaluate_heldout(
            self.samples,
            self.active_limits(),
            self.prepared,
            search,
            &rule,
            &discovery,
            self.settings.capture_outputs_for_evaluator,
        )?;
        let heldout = heldout_evaluation.fit;
        if heldout.status == RelationalFitStatus::UnresolvedOnBudget
            && self.active_work_limit == self.plan.limits.max_work_bytes
        {
            search.stop(RelationalSearchLimit::WorkBytes);
            search.omitted_candidates_exact = false;
        }
        let status = candidate_status(&discovery, &heldout, self.plan.parser_scope);
        count_rejected_candidate(self.job, status)?;
        let candidate = RelationalTransformCandidate {
            rule,
            discovery,
            heldout,
            status,
        };
        let evaluation_context = RelationalTransformEvaluationContext {
            discovery_sessions: &self.prepared.discovery_sessions,
            heldout_sessions: &self.prepared.heldout_sessions,
            work_bytes_remaining: self.active_work_limit.saturating_sub(search.work_bytes),
        };
        // The callback inspects outputs already produced by this frozen replay
        let evaluation = evaluator
            .evaluate(
                &evaluation_context,
                &candidate,
                &discovery_outputs,
                &heldout_evaluation.outputs,
            )
            .map_err(RelationalEvaluationError::Evaluator)?;
        if evaluation.work_bytes > evaluation_context.work_bytes_remaining {
            return Err(RelationalEvaluationError::EvaluatorWorkLimit {
                requested: evaluation.work_bytes,
                remaining: evaluation_context.work_bytes_remaining,
            });
        }
        // Charge caller-reported screening work before the retention decision
        checked_inc(
            &mut search.work_bytes,
            evaluation.work_bytes,
            "relational evaluator work accounting overflowed",
        )?;
        self.record_contradiction_if_unbounded(search, history, &candidate)?;
        retain_candidate(
            search,
            CandidateRetention {
                candidate,
                evaluation,
                discovery_outputs,
                heldout_outputs: heldout_evaluation.outputs,
                search_order: search.candidates_examined,
            },
            self.plan.limits,
            self.settings,
        )?;
        if search.work_bytes >= self.active_work_limit {
            if self.active_work_limit == self.plan.limits.max_work_bytes {
                stop_for_work_limit(search, false)?;
                return Ok(CandidateOutcome::StopSearch);
            }
            return Ok(CandidateOutcome::StopPhase { evaluated: true });
        }
        Ok(CandidateOutcome::Continue)
    }

    fn record_contradiction_if_unbounded<T>(
        &self,
        search: &mut SearchState<T>,
        history: Option<&mut RelationalReplayHistory>,
        candidate: &RelationalTransformCandidate,
    ) -> Result<(), RelationalTransformError> {
        if matches!(
            candidate.status,
            RelationalTransformStatus::DiscoveryContradicted
                | RelationalTransformStatus::ContradictedByHeldoutSession
        ) && candidate.discovery.unresolved_sessions.is_empty()
            && candidate.heldout.unresolved_sessions.is_empty()
            && search.work_bytes < self.active_work_limit
        {
            search.record_rejection(history, &candidate.rule)?;
        }
        Ok(())
    }

    const fn active_limits(&self) -> RelationalTransformLimits {
        let mut limits = self.plan.limits;
        limits.max_work_bytes = self.active_work_limit;
        limits
    }

    pub(super) fn count_equivalent_candidate_aliases<T>(
        &self,
        search: &mut SearchState<T>,
    ) -> Result<(), RelationalTransformError> {
        let count = self
            .plan
            .seed_orders
            .len()
            .checked_mul(self.plan.counter_resets.len())
            .and_then(|count| count.checked_mul(self.plan.parser_formats.len()))
            .ok_or(RelationalTransformError::InvalidPlan(
                "equivalent relational candidate alias count overflowed",
            ))?;
        checked_inc(
            &mut search.equivalent_candidate_aliases,
            count,
            "equivalent relational candidate alias count overflowed",
        )
    }
}

fn evaluate_heldout<T>(
    samples: &[RelationalRecordSample<'_>],
    limits: RelationalTransformLimits,
    prepared: &PreparedSearch,
    search: &mut SearchState<T>,
    rule: &RelationalTransformRule,
    discovery: &RelationalFit,
    capture_outputs: bool,
) -> Result<EvaluatedSplit, RelationalTransformError> {
    if prepared.heldout_groups.is_empty()
        || !matches!(
            discovery.status,
            RelationalFitStatus::ConstraintsSatisfied
                | RelationalFitStatus::TransformConstraintsSatisfied
        )
    {
        return Ok(EvaluatedSplit {
            fit: empty_fit(RelationalFitStatus::NotEvaluated),
            outputs: Vec::new(),
        });
    }
    evaluate_split(
        samples,
        &prepared.heldout_groups,
        None,
        rule,
        limits,
        &mut search.work_bytes,
        capture_outputs,
        SplitHashMode::Always,
    )
}

fn count_rejected_candidate(
    job: Option<&Job>,
    status: RelationalTransformStatus,
) -> Result<(), RelationalTransformError> {
    if matches!(
        status,
        RelationalTransformStatus::ContradictedByHeldoutSession
            | RelationalTransformStatus::DiscoveryContradicted
    ) && let Some(job) = job
    {
        job.increment(Counter::CandidatesRejected, 1)?;
    }
    Ok(())
}
