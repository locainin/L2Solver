use super::super::super::model::{
    RelationalEvaluationError, RelationalSearchLimit, RelationalTransformError,
};
use super::super::history::RelationalReplayHistory;
use super::SearchContext;
use super::cursor::{ParameterAction, ParameterPosition};
use super::retention::stop_for_work_limit;
use super::schedule::{INITIAL_RANK_ORDERED_PAIR_WINDOW, LocatorPairSchedule};
use super::state::{
    CandidateEvaluator, CandidateId, CandidateOutcome, InitialPairSearch, LocatorPair, SearchState,
    locator_pair_overlaps,
};
use std::collections::BTreeSet;

impl SearchContext<'_, '_> {
    pub(super) fn run_startup<T, E, F: CandidateEvaluator<T, E>>(
        &mut self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        evaluator: &mut F,
    ) -> Result<Option<InitialPairSearch>, RelationalEvaluationError<E>> {
        if search.work_bytes >= self.plan.limits.max_work_bytes {
            stop_for_work_limit(search, false).map_err(RelationalEvaluationError::Search)?;
            self.record_incomplete_seed_locators(search);
            return Ok(None);
        }
        let Some(mut initial) =
            self.search_initial_pair_window(search, history.as_deref_mut(), evaluator)?
        else {
            self.record_incomplete_seed_locators(search);
            return Ok(None);
        };
        self.prepare_anchored_payloads(search)
            .map_err(RelationalEvaluationError::Search)?;
        let keep_going = self.search_ranked_anchor_candidates(
            search,
            history,
            &mut initial.pre_evaluated,
            evaluator,
        )?;
        // Always restore full plan limits after the anchor phase finishes or hits its sub-limit
        self.active_work_limit = self.plan.limits.max_work_bytes;
        self.active_candidate_limit = self.plan.limits.max_candidates;
        if !keep_going {
            return Ok(None);
        }
        Ok(Some(initial))
    }

    fn record_incomplete_seed_locators<T>(&self, search: &mut SearchState<T>) {
        if !self.prepared.seed_locators_complete {
            search.stop(RelationalSearchLimit::LocatorCount);
            search.omitted_candidates_exact = false;
        }
    }

    pub(super) fn search_all<T, E, F: CandidateEvaluator<T, E>>(
        &mut self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        evaluator: &mut F,
    ) -> Result<(), RelationalEvaluationError<E>> {
        let Some(initial) = self.run_startup(search, history.as_deref_mut(), evaluator)? else {
            return Ok(());
        };
        if !self.resume_initial_pairs(search, history.as_deref_mut(), &initial, evaluator)? {
            return Ok(());
        }
        if !self.search_remaining_absolute_pairs(
            search,
            history.as_deref_mut(),
            &initial,
            evaluator,
        )? {
            return Ok(());
        }
        self.search_anchored_pairs(search, history, &initial.pre_evaluated, evaluator)
    }

    fn search_initial_pair_window<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        evaluator: &mut F,
    ) -> Result<Option<InitialPairSearch>, RelationalEvaluationError<E>> {
        let mut pair_schedule = LocatorPairSchedule::new(
            &self.prepared.seed_locators,
            &self.prepared.payload_locators,
        )
        .map_err(RelationalEvaluationError::Search)?;
        let first_parameters = self
            .candidate_parameters
            .first()
            .copied()
            .ok_or(RelationalTransformError::InvalidPlan(
                "relational candidate parameter domain is empty",
            ))
            .map_err(RelationalEvaluationError::Search)?;
        let mut initial = InitialPairSearch {
            pairs: Vec::new(),
            pre_evaluated: BTreeSet::new(),
        };
        initial
            .pairs
            .try_reserve_exact(INITIAL_RANK_ORDERED_PAIR_WINDOW)
            .map_err(|_| {
                RelationalEvaluationError::Search(RelationalTransformError::AllocationFailed)
            })?;

        // Give the first two usable absolute locator pairs a real replay before probing
        while initial.pairs.len() < INITIAL_RANK_ORDERED_PAIR_WINDOW {
            let Some((seed_index, payload_index)) = pair_schedule.next() else {
                break;
            };
            let Some(pair) = self.locator_pair(seed_index, payload_index) else {
                continue;
            };
            if locator_pair_overlaps(self.samples, &self.prepared.discovery_indexes, pair) {
                continue;
            }
            let id = CandidateId {
                seed: seed_index,
                payload: payload_index,
                parameter: 0,
            };
            if self.try_candidate(
                search,
                history.as_deref_mut(),
                pair.seed_locator,
                pair.payload_locator,
                first_parameters,
                evaluator,
            )? != CandidateOutcome::Continue
            {
                return Ok(None);
            }
            initial.pre_evaluated.insert(id);
            initial.pairs.push((seed_index, payload_index));
        }
        Ok(Some(initial))
    }

    fn resume_initial_pairs<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        initial: &InitialPairSearch,
        evaluator: &mut F,
    ) -> Result<bool, RelationalEvaluationError<E>> {
        for &(seed_index, payload_index) in &initial.pairs {
            let Some(pair) = self.locator_pair(seed_index, payload_index) else {
                continue;
            };
            if !self.search_locator_pair(
                search,
                history.as_deref_mut(),
                pair,
                &initial.pre_evaluated,
                evaluator,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn search_remaining_absolute_pairs<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        initial: &InitialPairSearch,
        evaluator: &mut F,
    ) -> Result<bool, RelationalEvaluationError<E>> {
        let mut pair_schedule = LocatorPairSchedule::new(
            &self.prepared.seed_locators,
            &self.prepared.payload_locators,
        )
        .map_err(RelationalEvaluationError::Search)?;
        while let Some((seed_index, payload_index)) = pair_schedule.next() {
            // The initial pairs were fully resumed above, so avoid counting them again
            if initial.pairs.contains(&(seed_index, payload_index)) {
                continue;
            }
            let Some(pair) = self.locator_pair(seed_index, payload_index) else {
                continue;
            };
            if locator_pair_overlaps(self.samples, &self.prepared.discovery_indexes, pair) {
                continue;
            }
            if !self.search_locator_pair(
                search,
                history.as_deref_mut(),
                pair,
                &initial.pre_evaluated,
                evaluator,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn search_anchored_pairs<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        pre_evaluated: &BTreeSet<CandidateId>,
        evaluator: &mut F,
    ) -> Result<(), RelationalEvaluationError<E>> {
        for (payload_index, payload_locator) in self.prepared.payload_locators.iter().enumerate() {
            let Some(seed_index) = payload_locator.anchor_seed_index else {
                continue;
            };
            let Some(seed_locator) = self.prepared.seed_locators.get(seed_index) else {
                return Err(RelationalEvaluationError::Search(
                    RelationalTransformError::InvalidPlan(
                        "anchored payload references a missing seed locator",
                    ),
                ));
            };
            if !self.search_locator_pair(
                search,
                history.as_deref_mut(),
                LocatorPair {
                    seed_index,
                    payload_index,
                    seed_locator,
                    payload_locator,
                },
                pre_evaluated,
                evaluator,
            )? {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn locator_pair(
        &self,
        seed_index: usize,
        payload_index: usize,
    ) -> Option<LocatorPair<'_>> {
        Some(LocatorPair {
            seed_index,
            payload_index,
            seed_locator: self.prepared.seed_locators.get(seed_index)?,
            payload_locator: self.prepared.payload_locators.get(payload_index)?,
        })
    }

    fn search_locator_pair<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        pair: LocatorPair<'_>,
        pre_evaluated: &BTreeSet<CandidateId>,
        evaluator: &mut F,
    ) -> Result<bool, RelationalEvaluationError<E>> {
        let mut position = ParameterPosition::default();
        while let Some(action) = position.next(self.plan)? {
            let (index, parameters) = match action {
                ParameterAction::Alias => {
                    self.count_equivalent_candidate_aliases(search)?;
                    continue;
                }
                ParameterAction::Candidate(index, parameters) => (index, parameters),
            };
            let id = CandidateId {
                seed: pair.seed_index,
                payload: pair.payload_index,
                parameter: index,
            };
            if !pre_evaluated.contains(&id)
                && self.try_candidate(
                    search,
                    history.as_deref_mut(),
                    pair.seed_locator,
                    pair.payload_locator,
                    parameters,
                    evaluator,
                )? != CandidateOutcome::Continue
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
