use super::LocatorCandidate;
use crate::protocol::{ByteOrder, RelationalTransformError};
use std::{cmp::Ordering, collections::BinaryHeap};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum LocatorRanking {
    Seed,
    Payload,
}

struct RankedLocatorCandidate {
    ranking: LocatorRanking,
    candidate: LocatorCandidate,
}

impl PartialEq for RankedLocatorCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for RankedLocatorCandidate {}

impl PartialOrd for RankedLocatorCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RankedLocatorCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ranking.cmp(&other.ranking).then_with(|| {
            compare_locator_candidates(self.ranking, &self.candidate, &other.candidate)
        })
    }
}

pub(super) struct BoundedLocatorCandidates {
    ranking: LocatorRanking,
    maximum: usize,
    retained: BinaryHeap<RankedLocatorCandidate>,
    omitted: bool,
}

impl BoundedLocatorCandidates {
    pub(super) const fn new(ranking: LocatorRanking, maximum: usize) -> Self {
        Self {
            ranking,
            maximum,
            retained: BinaryHeap::new(),
            omitted: false,
        }
    }

    pub(super) fn retain(
        &mut self,
        candidate: LocatorCandidate,
    ) -> Result<(), RelationalTransformError> {
        let candidate = RankedLocatorCandidate {
            ranking: self.ranking,
            candidate,
        };
        if self.retained.len() < self.maximum {
            self.retained
                .try_reserve(1)
                .map_err(|_| RelationalTransformError::AllocationFailed)?;
            self.retained.push(candidate);
            return Ok(());
        }

        self.omitted = true;
        if self
            .retained
            .peek()
            .is_some_and(|worst| candidate.cmp(worst).is_lt())
        {
            self.retained.pop();
            self.retained.push(candidate);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> (Vec<LocatorCandidate>, bool) {
        let candidates = self
            .retained
            .into_sorted_vec()
            .into_iter()
            .map(|ranked| ranked.candidate)
            .collect();
        (candidates, !self.omitted)
    }
}

fn compare_locator_candidates(
    ranking: LocatorRanking,
    left: &LocatorCandidate,
    right: &LocatorCandidate,
) -> Ordering {
    let ranking = match ranking {
        LocatorRanking::Seed => compare_seed_locators(left, right),
        LocatorRanking::Payload => compare_payload_locators(left, right),
    };
    ranking
        .then_with(|| left.locator.cmp(&right.locator))
        .then_with(|| left.selector.cmp(&right.selector))
        .then_with(|| left.anchor_seed_index.cmp(&right.anchor_seed_index))
}

fn compare_seed_locators(left: &LocatorCandidate, right: &LocatorCandidate) -> Ordering {
    declared_length_rank(left)
        .cmp(&declared_length_rank(right))
        .then_with(|| {
            right
                .ends_at_message_boundary
                .cmp(&left.ends_at_message_boundary)
        })
        .then_with(|| {
            let left_length = left.locator.value_length.unwrap_or_default() as u128;
            let right_length = right.locator.value_length.unwrap_or_default() as u128;
            (right.varying_bytes as u128 * left_length)
                .cmp(&(left.varying_bytes as u128 * right_length))
        })
        .then_with(|| right.varying_bytes.cmp(&left.varying_bytes))
        .then_with(|| locator_start_rank(left).cmp(&locator_start_rank(right)))
        .then_with(|| {
            right
                .selector
                .marker_offset
                .cmp(&left.selector.marker_offset)
        })
        .then_with(|| right.selector.marker.len().cmp(&left.selector.marker.len()))
        .then_with(|| right.locator.value_length.cmp(&left.locator.value_length))
        .then_with(|| left.selector.marker.cmp(&right.selector.marker))
}

fn compare_payload_locators(left: &LocatorCandidate, right: &LocatorCandidate) -> Ordering {
    locator_start_rank(left)
        .cmp(&locator_start_rank(right))
        .then_with(|| {
            right
                .selector
                .marker_offset
                .cmp(&left.selector.marker_offset)
        })
        .then_with(|| right.selector.marker.len().cmp(&left.selector.marker.len()))
        .then_with(|| left.selector.marker.cmp(&right.selector.marker))
}

pub(in crate::protocol::relational::search) const fn locator_start_rank(
    candidate: &LocatorCandidate,
) -> (u8, usize) {
    let marker_end = candidate
        .selector
        .marker_offset
        .saturating_add(candidate.selector.marker.len());
    if candidate.locator.value_offset >= marker_end {
        (0, candidate.locator.value_offset - marker_end)
    } else {
        (1, marker_end - candidate.locator.value_offset)
    }
}

fn declared_length_rank(candidate: &LocatorCandidate) -> (u8, usize, usize, u8) {
    // Wider matching fields preserve more of the frozen equality check
    candidate
        .locator
        .declared_length
        .map_or((1, usize::MAX, usize::MAX, u8::MAX), |field| {
            (
                0,
                usize::MAX - field.width.byte_length(),
                field.offset,
                match field.byte_order {
                    ByteOrder::BigEndian => 0,
                    ByteOrder::LittleEndian => 1,
                },
            )
        })
}
