use super::super::{
    CandidateParameters, LocatorCandidate, LocatorPairSchedule, RankedPairEntry,
    RelationalTransformError, RelationalTransformPlan,
};
use super::{RelationalCursorError, RelationalRestoreBudget, invalid_cursor};
use crate::{derivation::CounterWidth, job::Job, protocol::RelationalSha256CounterXor};
use serde::{Deserialize, Serialize};
use std::{cmp::Reverse, collections::BinaryHeap};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Position {
    pub(super) stage: PairStage,
    pub(super) current: Option<PairPosition>,
}

#[derive(Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PairStage {
    Initial { next: usize },
    Absolute { schedule: Option<SavedSchedule> },
    Anchored { next: usize },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PairPosition {
    pub(super) seed: usize,
    pub(super) payload: usize,
    pub(super) parameters: ParameterPosition,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::protocol::relational::search::discovery) struct ParameterPosition {
    width: usize,
    initial: usize,
    order: usize,
    seed_order: usize,
    reset: usize,
    format: usize,
    candidate_index: usize,
}

pub(in crate::protocol::relational::search::discovery) enum ParameterAction {
    Alias,
    Candidate(usize, CandidateParameters),
}

impl ParameterPosition {
    pub(in crate::protocol::relational::search::discovery) fn next(
        &mut self,
        plan: &RelationalTransformPlan,
    ) -> Result<Option<ParameterAction>, RelationalTransformError> {
        while let Some(&width) = plan.counter_widths.get(self.width) {
            let Some(&initial) = plan.initial_counters.get(self.initial) else {
                self.width += 1;
                self.initial = 0;
                continue;
            };
            if initial > width.maximum_counter() {
                self.initial += 1;
                continue;
            }
            let Some(&order) = plan.counter_byte_orders.get(self.order) else {
                self.initial += 1;
                self.order = 0;
                continue;
            };
            if width == CounterWidth::OneByte && self.order > 0 {
                self.order += 1;
                return Ok(Some(ParameterAction::Alias));
            }
            let seed_order = *plan
                .seed_orders
                .get(self.seed_order)
                .ok_or(invalid_cursor())?;
            let reset = *plan
                .counter_resets
                .get(self.reset)
                .ok_or(invalid_cursor())?;
            let format = *plan
                .parser_formats
                .get(self.format)
                .ok_or(invalid_cursor())?;
            let index = self.candidate_index;
            self.candidate_index = index.checked_add(1).ok_or(invalid_cursor())?;
            self.format += 1;
            if self.format == plan.parser_formats.len() {
                self.format = 0;
                self.reset += 1;
                if self.reset == plan.counter_resets.len() {
                    self.reset = 0;
                    self.seed_order += 1;
                    if self.seed_order == plan.seed_orders.len() {
                        self.seed_order = 0;
                        self.order += 1;
                    }
                }
            }
            return Ok(Some(ParameterAction::Candidate(
                index,
                CandidateParameters {
                    operation: RelationalSha256CounterXor {
                        initial_counter: initial,
                        counter_width: width,
                        counter_byte_order: order,
                        seed_order,
                    },
                    counter_reset: reset,
                    parser_format: format,
                },
            )));
        }
        Ok(None)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validate all parameter dimensions together"
    )]
    pub(super) fn valid(&self, plan: &RelationalTransformPlan) -> bool {
        if self.width == 0
            && self.initial == 0
            && self.order == 0
            && self.seed_order == 0
            && self.reset == 0
            && self.format == 0
            && self.candidate_index == 0
        {
            return true;
        }
        let Some(&width) = plan.counter_widths.get(self.width) else {
            return false;
        };
        let Some(&initial) = plan.initial_counters.get(self.initial) else {
            return false;
        };
        if initial > width.maximum_counter()
            || self.order > plan.counter_byte_orders.len()
            || self.seed_order >= plan.seed_orders.len()
            || self.reset >= plan.counter_resets.len()
            || self.format >= plan.parser_formats.len()
        {
            return false;
        }
        let Some(per_order) = plan
            .seed_orders
            .len()
            .checked_mul(plan.counter_resets.len())
            .and_then(|value| value.checked_mul(plan.parser_formats.len()))
        else {
            return false;
        };
        let mut expected = 0_usize;
        for (width_index, candidate_width) in
            plan.counter_widths.iter().enumerate().take(self.width + 1)
        {
            let canonical_orders = if *candidate_width == CounterWidth::OneByte {
                1
            } else {
                plan.counter_byte_orders.len()
            };
            let Some(per_initial) = canonical_orders.checked_mul(per_order) else {
                return false;
            };
            let before = if width_index == self.width {
                self.initial
            } else {
                plan.initial_counters.len()
            };
            let valid_initials = plan
                .initial_counters
                .iter()
                .take(before)
                .filter(|value| **value <= candidate_width.maximum_counter())
                .count();
            let Some(prefix) = valid_initials
                .checked_mul(per_initial)
                .and_then(|value| expected.checked_add(value))
            else {
                return false;
            };
            expected = prefix;
        }
        let canonical_before = if width == CounterWidth::OneByte {
            self.order.min(1)
        } else {
            self.order
        };
        let Some(prefix) = canonical_before
            .checked_mul(per_order)
            .and_then(|value| expected.checked_add(value))
        else {
            return false;
        };
        expected = prefix;
        let inside_order = self.order < plan.counter_byte_orders.len()
            && (width != CounterWidth::OneByte || self.order == 0);
        if inside_order {
            let Some(offset) = self
                .seed_order
                .checked_mul(plan.counter_resets.len())
                .and_then(|value| value.checked_add(self.reset))
                .and_then(|value| value.checked_mul(plan.parser_formats.len()))
                .and_then(|value| value.checked_add(self.format))
                .and_then(|value| expected.checked_add(value))
            else {
                return false;
            };
            expected = offset;
        } else if self.seed_order != 0 || self.reset != 0 || self.format != 0 {
            return false;
        }
        expected == self.candidate_index
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SavedSchedule {
    pub(super) initial_pair_cursor: usize,
    pub(super) stream_cursor: usize,
    pub(super) pairs_returned: usize,
    pub(super) header: Vec<Reverse<RankedPairEntry>>,
    pub(super) aligned: Vec<Reverse<RankedPairEntry>>,
    pub(super) fallback: Vec<Reverse<RankedPairEntry>>,
}

impl SavedSchedule {
    pub(super) fn restore<E>(
        mut self,
        seeds: &[LocatorCandidate],
        payloads: &[LocatorCandidate],
        current: Option<&PairPosition>,
        job: Option<&Job>,
        work: &mut RelationalRestoreBudget,
    ) -> Result<LocatorPairSchedule, RelationalCursorError<E>> {
        let absolute_payloads = payloads
            .iter()
            .filter(|payload| payload.anchor_seed_index.is_none())
            .count();
        let maximum = seeds
            .len()
            .checked_mul(absolute_payloads)
            .ok_or(RelationalCursorError::InvalidCheckpoint)?;
        if self.pairs_returned > maximum {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        if !work.can_schedule(self.pairs_returned) {
            return Err(RelationalCursorError::RestoreWorkLimit);
        }
        if let Some(job) = job {
            job.check_cancelled()
                .map_err(|error| RelationalCursorError::Search(error.into()))?;
        }
        let mut schedule =
            LocatorPairSchedule::new(seeds, payloads).map_err(RelationalCursorError::Search)?;
        let mut last = None;
        // A missing heap row is valid only after the canonical traversal exhausts it
        for index in 0..self.pairs_returned {
            if index % 256 == 0
                && let Some(job) = job
            {
                job.check_cancelled()
                    .map_err(|error| RelationalCursorError::Search(error.into()))?;
            }
            if !work.charge_schedule() {
                return Err(RelationalCursorError::RestoreWorkLimit);
            }
            last = Some(
                schedule
                    .next()
                    .ok_or(RelationalCursorError::InvalidCheckpoint)?,
            );
        }
        if self.initial_pair_cursor != schedule.initial_pair_cursor
            || self.stream_cursor != schedule.stream_cursor
            || current.is_some_and(|pair| last != Some((pair.seed, pair.payload)))
            || !same_heap(&schedule.header_aligned.pending, &mut self.header)?
            || !same_heap(&schedule.aligned.pending, &mut self.aligned)?
            || !same_heap(&schedule.fallback.pending, &mut self.fallback)?
        {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        // Reuse this checked scheduler for every later live slice
        Ok(schedule)
    }
}

fn same_heap<E>(
    expected: &BinaryHeap<Reverse<RankedPairEntry>>,
    saved: &mut [Reverse<RankedPairEntry>],
) -> Result<bool, RelationalCursorError<E>> {
    if expected.len() != saved.len() {
        return Ok(false);
    }
    let mut ordered = Vec::new();
    ordered
        .try_reserve_exact(expected.len())
        .map_err(|_| RelationalCursorError::AllocationFailed)?;
    ordered.extend(expected.iter().copied());
    ordered.sort_unstable();
    saved.sort_unstable();
    Ok(ordered.as_slice() == &*saved)
}
