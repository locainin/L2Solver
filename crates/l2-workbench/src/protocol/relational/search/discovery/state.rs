use super::super::super::model::{
    RelationalAppliedOutput, RelationalCandidateEvaluation, RelationalCandidateOutputs,
    RelationalCounterReset, RelationalOperationTemplate, RelationalRecordSample,
    RelationalSearchLimit, RelationalSha256CounterXor, RelationalTransformCandidate,
    RelationalTransformError, RelationalTransformEvaluationContext, RelationalTransformPlan,
    RelationalTransformRule, Selector,
};
use super::super::{
    history::RelationalReplayHistory,
    input::{SelectorIndex, SessionGroup},
    locator::{LocatorCandidate, locator_ranges_overlap},
    prefix_cache::PrefixProbeCache,
    probe::PrefixProbeOutcome,
};
use super::cursor;
use crate::protocol::RelationalSessionId;
use std::collections::BTreeSet;

pub(super) const RETAINED_LOCATOR_PAIR_TARGET: usize = 8;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SearchState<T> {
    pub(super) candidates: Vec<RetainedCandidate<T>>,
    pub(super) candidates_examined: usize,
    pub(super) history_reused_rejections: usize,
    pub(super) history_reused_published: usize,
    pub(super) history_recording_omissions: usize,
    pub(super) equivalent_candidate_aliases: usize,
    pub(super) omitted_candidates: usize,
    pub(super) omitted_candidates_exact: bool,
    pub(super) work_bytes: usize,
    pub(super) search_exhaustive: bool,
    pub(super) search_limit: Option<RelationalSearchLimit>,
    pub(super) search_limits: Vec<RelationalSearchLimit>,
    pub(super) locator_candidates_examined: usize,
    pub(super) prefix_probe_hypotheses_examined: usize,
    pub(super) prefix_probes_examined: usize,
    pub(super) prefix_probe_cache_reuses: usize,
    pub(super) prefix_probe_candidates_with_novelty: usize,
    pub(super) prefix_probe_work_bytes: usize,
    pub(super) prefix_probe_complete: bool,
    pub(super) output_bytes_retained: usize,
    pub(super) output_capture_omissions: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum CandidateOutcome {
    Continue,
    StopPhase { evaluated: bool },
    StopSearch,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetainedCandidate<T> {
    #[serde(deserialize_with = "cursor::deserialize_candidate")]
    pub(super) candidate: RelationalTransformCandidate,
    pub(super) priority: u8,
    pub(super) assessment: T,
    #[serde(deserialize_with = "cursor::deserialize_outputs")]
    pub(super) outputs: Option<RelationalCandidateOutputs>,
    pub(super) captured_output_bytes: usize,
    pub(super) output_capture_omitted: bool,
    pub(super) search_order: usize,
}

pub(super) struct CandidateRetention<T> {
    pub(super) candidate: RelationalTransformCandidate,
    pub(super) evaluation: RelationalCandidateEvaluation<T>,
    pub(super) discovery_outputs: Vec<RelationalAppliedOutput>,
    pub(super) heldout_outputs: Vec<RelationalAppliedOutput>,
    pub(super) search_order: usize,
}

#[derive(Clone, Copy)]
pub(super) enum RetentionMode {
    PerLocatorPair,
    EvaluatorPriority,
}

#[derive(Clone, Copy)]
pub(super) struct SearchSettings {
    pub(super) retention_mode: RetentionMode,
    pub(super) max_retained_output_bytes: usize,
    pub(super) capture_outputs_for_evaluator: bool,
}

#[derive(Clone, Copy)]
pub(super) struct CandidateParameters {
    pub(super) operation: RelationalSha256CounterXor,
    pub(super) counter_reset: RelationalCounterReset,
    pub(super) parser_format: crate::artifact::ArtifactValidationFormat,
}

pub(super) trait CandidateEvaluator<T, E> {
    fn evaluate(
        &mut self,
        context: &RelationalTransformEvaluationContext<'_>,
        candidate: &RelationalTransformCandidate,
        discovery_outputs: &[RelationalAppliedOutput],
        heldout_outputs: &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>;
}

impl<T, E, F> CandidateEvaluator<T, E> for F
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    fn evaluate(
        &mut self,
        context: &RelationalTransformEvaluationContext<'_>,
        candidate: &RelationalTransformCandidate,
        discovery_outputs: &[RelationalAppliedOutput],
        heldout_outputs: &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E> {
        self(context, candidate, discovery_outputs, heldout_outputs)
    }
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub(super) struct CandidateId {
    pub(super) seed: usize,
    pub(super) payload: usize,
    pub(super) parameter: usize,
}

pub(super) struct RankedAnchoredCandidate {
    pub(super) id: CandidateId,
    pub(super) novelty: usize,
    pub(super) full_replay_work_bytes: usize,
    pub(super) search_order: usize,
}

pub(super) struct AnchorProbeState {
    pub(super) ranked: Vec<RankedAnchoredCandidate>,
    pub(super) score_cache: PrefixProbeCache,
    pub(super) replay_reserve: usize,
    pub(super) search_order: usize,
    pub(super) last_progress_update: usize,
    pub(super) stopped: bool,
}

#[derive(Clone, Copy)]
pub(super) struct LocatorPair<'a> {
    pub(super) seed_index: usize,
    pub(super) payload_index: usize,
    pub(super) seed_locator: &'a LocatorCandidate,
    pub(super) payload_locator: &'a LocatorCandidate,
}

pub(super) struct InitialPairSearch {
    pub(super) pairs: Vec<(usize, usize)>,
    pub(super) pre_evaluated: BTreeSet<CandidateId>,
}

pub(super) struct PreparedSearch {
    pub(super) discovery_sessions: Vec<RelationalSessionId>,
    pub(super) heldout_sessions: Vec<RelationalSessionId>,
    pub(super) discovery_groups: Vec<SessionGroup>,
    pub(super) heldout_groups: Vec<SessionGroup>,
    pub(super) discovery_indexes: Vec<SelectorIndex>,
    pub(super) common_selectors: Vec<Selector>,
    pub(super) seed_locators: Vec<LocatorCandidate>,
    pub(super) payload_locators: Vec<LocatorCandidate>,
    pub(super) seed_locators_complete: bool,
    pub(super) initial_payloads_complete: bool,
    pub(super) absolute_locators_complete: bool,
}

impl<T> SearchState<T> {
    pub(super) const fn new() -> Self {
        Self {
            candidates: Vec::new(),
            candidates_examined: 0,
            history_reused_rejections: 0,
            history_reused_published: 0,
            history_recording_omissions: 0,
            equivalent_candidate_aliases: 0,
            omitted_candidates: 0,
            omitted_candidates_exact: true,
            work_bytes: 0,
            search_exhaustive: true,
            search_limit: None,
            search_limits: Vec::new(),
            locator_candidates_examined: 0,
            prefix_probe_hypotheses_examined: 0,
            prefix_probes_examined: 0,
            prefix_probe_cache_reuses: 0,
            prefix_probe_candidates_with_novelty: 0,
            prefix_probe_work_bytes: 0,
            prefix_probe_complete: true,
            output_bytes_retained: 0,
            output_capture_omissions: 0,
        }
    }

    pub(super) fn with_candidates<U>(
        self,
        candidates: Vec<RetainedCandidate<U>>,
    ) -> SearchState<U> {
        SearchState {
            candidates,
            candidates_examined: self.candidates_examined,
            history_reused_rejections: self.history_reused_rejections,
            history_reused_published: self.history_reused_published,
            history_recording_omissions: self.history_recording_omissions,
            equivalent_candidate_aliases: self.equivalent_candidate_aliases,
            omitted_candidates: self.omitted_candidates,
            omitted_candidates_exact: self.omitted_candidates_exact,
            work_bytes: self.work_bytes,
            search_exhaustive: self.search_exhaustive,
            search_limit: self.search_limit,
            search_limits: self.search_limits,
            locator_candidates_examined: self.locator_candidates_examined,
            prefix_probe_hypotheses_examined: self.prefix_probe_hypotheses_examined,
            prefix_probes_examined: self.prefix_probes_examined,
            prefix_probe_cache_reuses: self.prefix_probe_cache_reuses,
            prefix_probe_candidates_with_novelty: self.prefix_probe_candidates_with_novelty,
            prefix_probe_work_bytes: self.prefix_probe_work_bytes,
            prefix_probe_complete: self.prefix_probe_complete,
            output_bytes_retained: self.output_bytes_retained,
            output_capture_omissions: self.output_capture_omissions,
        }
    }

    pub(super) fn stop(&mut self, limit: RelationalSearchLimit) {
        self.search_exhaustive = false;
        self.record_limit(limit);
    }

    pub(super) fn record_limit(&mut self, limit: RelationalSearchLimit) {
        if self.search_limit.is_none() {
            self.search_limit = Some(limit);
        }
        if !self.search_limits.contains(&limit) {
            self.search_limits.push(limit);
        }
    }

    pub(super) fn record_rejection(
        &mut self,
        history: Option<&mut RelationalReplayHistory>,
        rule: &RelationalTransformRule,
    ) -> Result<(), RelationalTransformError> {
        if let Some(history) = history
            && !history.record_rejection(rule)
        {
            checked_inc(
                &mut self.history_recording_omissions,
                1,
                "relational history omission count overflowed",
            )?;
        }
        Ok(())
    }

    pub(super) fn record_prefix_reuse(&mut self) -> Result<(), RelationalTransformError> {
        checked_inc(
            &mut self.prefix_probe_cache_reuses,
            1,
            "prefix probe reuse count overflowed",
        )
    }

    pub(super) const fn record_probe_completion(&mut self, outcome: PrefixProbeOutcome) {
        if matches!(
            outcome,
            PrefixProbeOutcome::NotApplicable
                | PrefixProbeOutcome::WorkLimited { .. }
                | PrefixProbeOutcome::Incomplete { .. }
        ) {
            self.prefix_probe_complete = false;
        }
    }
}

pub(super) fn checked_inc(
    slot: &mut usize,
    amount: usize,
    msg: &'static str,
) -> Result<(), RelationalTransformError> {
    *slot = slot
        .checked_add(amount)
        .ok_or(RelationalTransformError::InvalidPlan(msg))?;
    Ok(())
}

pub(super) fn reserve_vec<T>(
    values: &mut Vec<T>,
    additional: usize,
) -> Result<(), RelationalTransformError> {
    values
        .try_reserve(additional)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

pub(super) fn reserve_exact_vec<T>(
    values: &mut Vec<T>,
    additional: usize,
) -> Result<(), RelationalTransformError> {
    values
        .try_reserve_exact(additional)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

pub(super) fn candidate_parameters(
    plan: &RelationalTransformPlan,
) -> Result<Vec<CandidateParameters>, RelationalTransformError> {
    let mut parameters = Vec::new();
    let mut position = cursor::ParameterPosition::default();
    while parameters.len() < plan.limits.max_candidates {
        match position.next(plan)? {
            Some(cursor::ParameterAction::Candidate(_, parameter)) => {
                reserve_vec(&mut parameters, 1)?;
                parameters.push(parameter);
            }
            Some(cursor::ParameterAction::Alias) => {}
            None => break,
        }
    }
    if parameters.is_empty() {
        return Err(RelationalTransformError::InvalidPlan(
            "relational candidate parameter domain is empty",
        ));
    }
    Ok(parameters)
}

pub(super) fn make_rule(
    seed_locator: &LocatorCandidate,
    payload_locator: &LocatorCandidate,
    parameters: CandidateParameters,
    plan: &RelationalTransformPlan,
) -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: seed_locator.locator.clone(),
        payload_locator: payload_locator.locator.clone(),
        operation: RelationalOperationTemplate::Sha256CounterXor(parameters.operation),
        counter_reset: parameters.counter_reset,
        parser_format: parameters.parser_format,
        parser_scope: plan.parser_scope,
    }
}

pub(super) fn locator_pair_overlaps(
    samples: &[RelationalRecordSample<'_>],
    indexes: &[SelectorIndex],
    pair: LocatorPair<'_>,
) -> bool {
    locator_ranges_overlap(
        samples,
        indexes,
        &pair.seed_locator.selector,
        &pair.payload_locator.selector,
        &pair.seed_locator.locator,
        &pair.payload_locator.locator,
    )
}
