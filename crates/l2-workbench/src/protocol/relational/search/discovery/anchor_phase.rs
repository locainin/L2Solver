use super::super::super::model::{
    RelationalByteRangeLocator, RelationalEvaluationError, RelationalSearchLimit,
    RelationalTransformError, Selector,
};
use super::super::{
    anchor::{AnchoredPayloadSearch, anchored_payload_locators},
    history::RelationalReplayHistory,
    locator::{LocatorCandidate, payload_locators},
    prefix_cache::PrefixProbeCache,
    probe::{PrefixProbeOutcome, maximum_full_candidate_work},
    replay::{PrefixAdmission, PrefixPreparation},
};
use super::SearchContext;
use super::state::{
    AnchorProbeState, CandidateEvaluator, CandidateId, CandidateOutcome, CandidateParameters,
    RankedAnchoredCandidate, SearchState, checked_inc, make_rule, reserve_vec,
};
use crate::job::{Counter, Job, Phase};
use std::{cmp::Reverse, collections::BTreeSet};

impl SearchContext<'_, '_> {
    pub(super) fn prepare_anchored_payloads<T>(
        &mut self,
        search: &mut SearchState<T>,
    ) -> Result<(), RelationalTransformError> {
        let observation_work = self.anchor_allowance(search)?;
        let anchored = self.discover_anchored_payloads(observation_work)?;
        self.record_anchored_observation(search, &anchored)?;
        self.merge_anchor_locators(search, anchored)
    }

    fn anchor_allowance<T>(
        &mut self,
        search: &SearchState<T>,
    ) -> Result<usize, RelationalTransformError> {
        let replay_reserve =
            maximum_full_candidate_work(self.samples, self.plan.limits, &self.plan.counter_widths)?;
        let work_limit = search
            .work_bytes
            .saturating_add(self.plan.limits.max_work_bytes.div_ceil(3))
            .min(self.plan.limits.max_work_bytes);
        let candidate_limit = search
            .candidates_examined
            .saturating_add(self.plan.limits.max_candidates.div_ceil(3))
            .min(self.plan.limits.max_candidates);
        self.anchor_work_limit = work_limit;
        self.anchor_candidate_limit = candidate_limit;
        self.active_work_limit = work_limit;
        self.active_candidate_limit = candidate_limit;
        Ok(work_limit
            .saturating_sub(search.work_bytes)
            .saturating_sub(replay_reserve))
    }

    fn discover_anchored_payloads(
        &self,
        observation_work: usize,
    ) -> Result<AnchoredPayloadSearch, RelationalTransformError> {
        let mut limits = self.plan.limits;
        limits.max_work_bytes = observation_work;
        anchored_payload_locators(
            self.samples,
            &self.prepared.discovery_groups,
            &self.prepared.discovery_indexes,
            &self.prepared.seed_locators,
            limits,
            self.plan.limits.max_locator_candidates.div_ceil(2),
            self.job,
        )
    }

    fn record_anchored_observation<T>(
        &self,
        search: &mut SearchState<T>,
        anchored: &AnchoredPayloadSearch,
    ) -> Result<(), RelationalTransformError> {
        checked_inc(
            &mut search.work_bytes,
            anchored.work_bytes,
            "relational work accounting overflowed during anchor observation",
        )?;
        if search.work_bytes > self.anchor_work_limit {
            return Err(RelationalTransformError::InvalidPlan(
                "anchor observation exceeded its allocated work share",
            ));
        }
        search.prefix_probe_complete = anchored.complete;
        if anchored.work_limited {
            search.stop(RelationalSearchLimit::WorkBytes);
            search.omitted_candidates_exact = false;
        }
        if anchored.locator_limited {
            search.stop(RelationalSearchLimit::LocatorCount);
            search.omitted_candidates_exact = false;
        }
        Ok(())
    }

    fn merge_anchor_locators<T>(
        &mut self,
        search: &mut SearchState<T>,
        anchored: AnchoredPayloadSearch,
    ) -> Result<(), RelationalTransformError> {
        let absolute_limit = self
            .plan
            .limits
            .max_locator_candidates
            .saturating_sub(anchored.candidates.len());
        let absolute_payloads_complete = if self.prepared.initial_payloads_complete {
            true
        } else if absolute_limit <= self.prepared.payload_locators.len() {
            false
        } else {
            let job = self.job;
            let mut check_cancelled =
                || job.map_or(Ok(()), |job| job.check_cancelled().map_err(Into::into));
            let (expanded_absolute_payloads, complete) = payload_locators(
                self.samples,
                &self.prepared.discovery_groups,
                &self.prepared.discovery_indexes,
                &self.prepared.common_selectors,
                self.plan.limits,
                absolute_limit,
                &mut check_cancelled,
            )?;
            let additional = absolute_limit.saturating_sub(self.prepared.payload_locators.len());
            let mut to_append = Vec::new();
            reserve_vec(&mut to_append, additional)?;
            {
                let existing: BTreeSet<(&Selector, &RelationalByteRangeLocator)> = self
                    .prepared
                    .payload_locators
                    .iter()
                    .map(|existing| (&existing.selector, &existing.locator))
                    .collect();
                for candidate in expanded_absolute_payloads {
                    if to_append.len() == additional {
                        break;
                    }
                    if !existing.contains(&(&candidate.selector, &candidate.locator)) {
                        to_append.push(candidate);
                    }
                }
            }
            reserve_vec(&mut self.prepared.payload_locators, to_append.len())?;
            self.prepared.payload_locators.extend(to_append);
            complete
        };
        reserve_vec(
            &mut self.prepared.payload_locators,
            anchored.candidates.len(),
        )?;
        self.prepared.payload_locators.extend(anchored.candidates);
        self.prepared.absolute_locators_complete =
            self.prepared.seed_locators_complete && absolute_payloads_complete;
        search.locator_candidates_examined = self
            .prepared
            .seed_locators
            .len()
            .checked_add(self.prepared.payload_locators.len())
            .ok_or(RelationalTransformError::InvalidPlan(
                "relational locator count overflowed",
            ))?;
        if !self.prepared.absolute_locators_complete {
            search.stop(RelationalSearchLimit::LocatorCount);
            search.omitted_candidates_exact = false;
        }
        Ok(())
    }

    pub(super) fn search_ranked_anchor_candidates<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        pre_evaluated: &mut BTreeSet<CandidateId>,
        evaluator: &mut F,
    ) -> Result<bool, RelationalEvaluationError<E>> {
        let mut ranked = self.rank_anchored_candidates(search, history.as_deref())?;
        ranked
            .sort_unstable_by_key(|candidate| (Reverse(candidate.novelty), candidate.search_order));
        for candidate in ranked {
            if candidate.novelty == 0 {
                continue;
            }
            let remaining_work = self.anchor_work_limit.saturating_sub(search.work_bytes);
            if candidate.full_replay_work_bytes > remaining_work {
                continue;
            }
            let Some(pair) = self.locator_pair(candidate.id.seed, candidate.id.payload) else {
                return Err(RelationalEvaluationError::Search(
                    RelationalTransformError::InvalidPlan(
                        "anchored candidate references a missing locator",
                    ),
                ));
            };
            let Some(parameters) = self.candidate_parameters.get(candidate.id.parameter) else {
                return Err(RelationalEvaluationError::Search(
                    RelationalTransformError::InvalidPlan(
                        "anchored candidate references missing transform parameters",
                    ),
                ));
            };
            match self.try_candidate(
                search,
                history.as_deref_mut(),
                pair.seed_locator,
                pair.payload_locator,
                *parameters,
                evaluator,
            )? {
                CandidateOutcome::Continue => {
                    pre_evaluated.insert(candidate.id);
                }
                CandidateOutcome::StopPhase { evaluated } => {
                    if evaluated {
                        pre_evaluated.insert(candidate.id);
                    }
                    // Anchor sub-limit reached; restore full plan limits and continue search
                    return Ok(true);
                }
                CandidateOutcome::StopSearch => return Ok(false),
            }
        }
        Ok(true)
    }

    fn rank_anchored_candidates<T>(
        &self,
        search: &mut SearchState<T>,
        history: Option<&RelationalReplayHistory>,
    ) -> Result<Vec<RankedAnchoredCandidate>, RelationalTransformError> {
        let replay_reserve =
            maximum_full_candidate_work(self.samples, self.plan.limits, &self.plan.counter_widths)?;
        let probe_limit = self
            .anchor_candidate_limit
            .saturating_sub(search.candidates_examined)
            .min(
                self.plan
                    .limits
                    .max_candidates
                    .saturating_sub(search.candidates_examined),
            );
        let mut state = AnchorProbeState {
            ranked: Vec::new(),
            score_cache: PrefixProbeCache::new(
                crate::protocol::observation::ObservationLimits::default().max_report_bytes,
            ),
            replay_reserve,
            search_order: 0,
            last_progress_update: 0,
            stopped: false,
        };
        'anchors: for (payload_index, payload_locator) in
            self.prepared.payload_locators.iter().enumerate()
        {
            let Some(seed_index) = payload_locator.anchor_seed_index else {
                continue;
            };
            let Some(seed_locator) = self.prepared.seed_locators.get(seed_index) else {
                search.prefix_probe_complete = false;
                continue;
            };
            for (parameter_index, parameters) in self.candidate_parameters.iter().enumerate() {
                // Prior exact results do not need another prefix transform for ranking
                if let Some(history) = history {
                    let rule = make_rule(seed_locator, payload_locator, *parameters, self.plan);
                    if history.lookup(&rule).is_some() {
                        continue;
                    }
                }
                if search.prefix_probe_hypotheses_examined >= probe_limit {
                    search.prefix_probe_complete = false;
                    break 'anchors;
                }
                let score = self.score_anchored_candidate(
                    search,
                    &mut state,
                    seed_locator,
                    payload_locator,
                    parameters,
                )?;
                if state.stopped {
                    break 'anchors;
                }
                let PrefixProbeOutcome::Scored(score) = score else {
                    state.search_order = state.search_order.saturating_add(1);
                    continue;
                };
                if score.novelty > 0 {
                    reserve_vec(&mut state.ranked, 1)?;
                    state.ranked.push(RankedAnchoredCandidate {
                        id: CandidateId {
                            seed: seed_index,
                            payload: payload_index,
                            parameter: parameter_index,
                        },
                        novelty: score.novelty,
                        full_replay_work_bytes: state.replay_reserve,
                        search_order: state.search_order,
                    });
                }
                state.search_order = state.search_order.saturating_add(1);
            }
        }
        Ok(state.ranked)
    }

    fn update_anchor_probe_progress(
        &self,
        state: &mut AnchorProbeState,
        hypotheses: usize,
    ) -> Result<(), RelationalTransformError> {
        if let Some(job) = self.job {
            job.check_cancelled()
                .map_err(RelationalTransformError::from)?;
            if hypotheses == 1 || hypotheses.saturating_sub(state.last_progress_update) >= 256 {
                match job.set_current(
                    Phase::TransformDiscovery,
                    format!("ranking seed-relative prefixes: {hypotheses} hypotheses"),
                ) {
                    Ok(()) | Err(crate::job::JobError::PhaseNotInProgress(_)) => {
                        state.last_progress_update = hypotheses;
                    }
                    Err(error) => return Err(RelationalTransformError::from(error)),
                }
            }
        }
        Ok(())
    }

    fn score_anchored_candidate<T>(
        &self,
        search: &mut SearchState<T>,
        state: &mut AnchorProbeState,
        seed_locator: &LocatorCandidate,
        payload_locator: &LocatorCandidate,
        parameters: &CandidateParameters,
    ) -> Result<PrefixProbeOutcome, RelationalTransformError> {
        checked_inc(
            &mut search.prefix_probe_hypotheses_examined,
            1,
            "prefix probe hypothesis count overflowed",
        )?;
        self.update_anchor_probe_progress(state, search.prefix_probe_hypotheses_examined)?;
        let remaining_work = self.anchor_work_limit.saturating_sub(search.work_bytes);
        let probe_allowance = remaining_work.saturating_sub(state.replay_reserve);
        // Resolve each rule before a cache lookup so selector contradictions stay local
        let rule = make_rule(seed_locator, payload_locator, *parameters, self.plan);
        let prepared = super::super::probe::prepare_candidate_prefix(
            self.samples,
            &self.prepared.discovery_groups,
            &rule,
            self.plan.limits,
        )?;
        let mut prepared_prefix = match prepared {
            PrefixPreparation::Ready(prepared) => prepared,
            PrefixPreparation::Contradicted => {
                return Ok(PrefixProbeOutcome::Contradicted);
            }
            PrefixPreparation::NotApplicable => {
                search.prefix_probe_complete = false;
                return Ok(PrefixProbeOutcome::NotApplicable);
            }
        };
        let selection = prepared_prefix.take_selection_identity();
        let operation = prepared_prefix.operation();
        let (outcome, reused) = state
            .score_cache
            .score_or_compute(selection, operation, || {
                if probe_allowance == 0 {
                    search.prefix_probe_complete = false;
                    return Ok(PrefixProbeOutcome::WorkLimited { work_bytes: 0 });
                }
                // Count a probe only after its prefix transform fits the remaining allowance
                let prepared_prefix = match prepared_prefix.within_work_limit(probe_allowance)? {
                    PrefixAdmission::Ready(prepared) => prepared,
                    PrefixAdmission::WorkLimited => {
                        return Ok(PrefixProbeOutcome::WorkLimited { work_bytes: 0 });
                    }
                };
                checked_inc(
                    &mut search.prefix_probes_examined,
                    1,
                    "prefix probe count overflowed",
                )?;
                super::super::probe::score_prepared_candidate_prefix(
                    self.samples,
                    prepared_prefix,
                    self.plan.limits,
                    probe_allowance,
                )
            })?;
        if reused {
            search.record_prefix_reuse()?;
        }
        // A reused score only changes ordering; each ranked rule still receives full replay
        if !reused {
            let work_bytes = match outcome {
                PrefixProbeOutcome::Scored(score) => score.work_bytes,
                PrefixProbeOutcome::WorkLimited { work_bytes }
                | PrefixProbeOutcome::Incomplete { work_bytes } => work_bytes,
                PrefixProbeOutcome::Contradicted | PrefixProbeOutcome::NotApplicable => 0,
            };
            charge_prefix_probe_work(search, self.job, work_bytes, probe_allowance)?;
            if matches!(outcome, PrefixProbeOutcome::Scored(score) if score.novelty > 0) {
                checked_inc(
                    &mut search.prefix_probe_candidates_with_novelty,
                    1,
                    "prefix probe novelty count overflowed",
                )?;
            }
        }
        search.record_probe_completion(outcome);
        if matches!(outcome, PrefixProbeOutcome::WorkLimited { .. }) {
            state.stopped = true;
        }
        Ok(outcome)
    }
}

fn charge_prefix_probe_work<T>(
    search: &mut SearchState<T>,
    job: Option<&Job>,
    work_bytes: usize,
    allowance: usize,
) -> Result<(), RelationalTransformError> {
    if work_bytes > allowance {
        return Err(RelationalTransformError::InvalidPlan(
            "prefix probe exceeded its shared work allowance",
        ));
    }
    checked_inc(
        &mut search.prefix_probe_work_bytes,
        work_bytes,
        "prefix probe work accounting overflowed",
    )?;
    checked_inc(
        &mut search.work_bytes,
        work_bytes,
        "relational work accounting overflowed",
    )?;
    if let Some(job) = job {
        job.record_work(
            Phase::TransformDiscovery,
            Counter::Bytes,
            u64::try_from(work_bytes).map_err(|_| {
                RelationalTransformError::InvalidPlan("prefix probe work counter overflowed")
            })?,
        )
        .map_err(RelationalTransformError::from)?;
    }
    Ok(())
}
