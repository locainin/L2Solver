use super::super::super::model::RelationalTransformError;
use super::super::locator::LocatorCandidate;
use super::domain::{
    HeaderStartRank, PayloadHeaderGroup, PayloadRankGroup, RankedLocatorFamily,
    RankedPayloadLocator, RelativeStartRank, SeedHeaderGroup, SeedRankGroup, group_pair_count,
    payload_family_index, payload_header_groups, payload_rank_groups, ranked_payload_locators,
    ranked_seed_families, seed_header_groups, seed_rank_groups,
};
use super::state::reserve_exact_vec;
use std::{cmp::Reverse, collections::BinaryHeap};

#[cfg(test)]
thread_local! {
    pub(super) static SCHEDULE_CONSTRUCTIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

// Keep the established best-ranked pair choices ahead of cue promotion
pub(super) const INITIAL_RANK_ORDERED_PAIR_WINDOW: usize = 2;
// Give matching header layouts a bounded share while preserving the prior two-to-one fallback mix
const PAIR_STREAM_ROTATION: [PairStreamKind; 7] = [
    PairStreamKind::HeaderAligned,
    PairStreamKind::Aligned,
    PairStreamKind::Aligned,
    PairStreamKind::Fallback,
    PairStreamKind::Aligned,
    PairStreamKind::Aligned,
    PairStreamKind::Fallback,
];

pub(super) struct PairDomain {
    seeds: Vec<RankedLocatorFamily>,
    seed_groups: Vec<SeedRankGroup>,
    seed_header_groups: Vec<SeedHeaderGroup>,
    pub(super) payloads: Vec<RankedPayloadLocator>,
    payload_groups: Vec<PayloadRankGroup>,
    payload_header_groups: Vec<PayloadHeaderGroup>,
}

#[derive(Clone, Copy)]
pub(super) struct PairStreamRow {
    payload_group: Option<usize>,
    header_group: Option<usize>,
    same_family_payload: Option<usize>,
}

#[derive(Clone, Copy)]
pub(super) enum PairStreamKind {
    HeaderAligned,
    Aligned,
    Fallback,
}

pub(super) struct RankedPairStream {
    pub(super) kind: PairStreamKind,
    pub(super) rows: Vec<PairStreamRow>,
    pub(super) pending: BinaryHeap<Reverse<RankedPairEntry>>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct RankedPairEntry {
    cue_rank: usize,
    pub(super) pair_rank: usize,
    pub(super) seed_index: usize,
    pub(super) payload_index: usize,
    pub(super) row_index: usize,
    pub(super) payload_order_index: usize,
}

pub(super) struct LocatorPairSchedule {
    pub(super) domain: PairDomain,
    pub(super) header_aligned: RankedPairStream,
    pub(super) aligned: RankedPairStream,
    pub(super) fallback: RankedPairStream,
    initial_pair_count: usize,
    pub(super) initial_pair_cursor: usize,
    pub(super) stream_cursor: usize,
    pub(super) pairs_returned: usize,
}

impl PairDomain {
    fn new(
        seed_candidates: &[LocatorCandidate],
        payload_candidates: &[LocatorCandidate],
    ) -> Result<Self, RelationalTransformError> {
        let payloads = ranked_payload_locators(payload_candidates)?;
        let payload_groups = payload_rank_groups(&payloads)?;
        let payload_header_groups = payload_header_groups(&payloads)?;
        let payload_families = payload_family_index(&payloads, payload_candidates)?;
        let seeds = ranked_seed_families(seed_candidates, &payload_families)?;
        let seed_header_groups = seed_header_groups(&seeds)?;
        let seed_groups = seed_rank_groups(
            &seeds,
            &seed_header_groups,
            &payload_groups,
            &payload_header_groups,
        )?;

        Ok(Self {
            seeds,
            seed_groups,
            seed_header_groups,
            payloads,
            payload_groups,
            payload_header_groups,
        })
    }

    fn payload_group(&self, rank: RelativeStartRank) -> Option<usize> {
        self.payload_groups
            .binary_search_by_key(&rank, |group| group.relative_start)
            .ok()
    }

    fn header_group(
        &self,
        relative_start: RelativeStartRank,
        header_start: HeaderStartRank,
    ) -> Option<usize> {
        self.payload_header_groups
            .binary_search_by_key(&(relative_start, header_start), |group| {
                (group.relative_start, group.header_start)
            })
            .ok()
    }

    fn specific_header_group(
        &self,
        relative_start: RelativeStartRank,
        header_start: HeaderStartRank,
    ) -> Option<usize> {
        let header_pairs = self.header_aligned_pair_count(relative_start, header_start);
        let relative_pairs = self.relative_aligned_pair_count(relative_start);
        (header_pairs > 0 && header_pairs < relative_pairs)
            .then(|| self.header_group(relative_start, header_start))
            .flatten()
    }

    fn relative_aligned_pair_count(&self, rank: RelativeStartRank) -> usize {
        self.relative_group_pair(rank).map_or(0, |(seed, payload)| {
            group_pair_count(
                seed.count,
                payload.start,
                payload.end,
                seed.same_family_count,
            )
        })
    }

    fn aligned_pair_count(&self, rank: RelativeStartRank) -> usize {
        self.relative_group_pair(rank).map_or(0, |(seed, payload)| {
            group_pair_count(
                seed.count,
                payload.start,
                payload.end,
                seed.same_family_count,
            )
            .saturating_sub(seed.header_pair_count)
        })
    }

    fn relative_group_pair(
        &self,
        rank: RelativeStartRank,
    ) -> Option<(&SeedRankGroup, &PayloadRankGroup)> {
        let seed = self
            .seed_groups
            .binary_search_by_key(&rank, |group| group.relative_start)
            .ok()
            .and_then(|index| self.seed_groups.get(index))?;
        let payload = self
            .payload_group(rank)
            .and_then(|index| self.payload_groups.get(index))?;
        Some((seed, payload))
    }

    fn header_aligned_pair_count(
        &self,
        relative_start: RelativeStartRank,
        header_start: HeaderStartRank,
    ) -> usize {
        let Some(seed) = self
            .seed_header_groups
            .binary_search_by_key(&(relative_start, header_start), |group| {
                (group.relative_start, group.header_start)
            })
            .ok()
            .and_then(|index| self.seed_header_groups.get(index))
        else {
            return 0;
        };
        let Some(payload) = self
            .header_group(relative_start, header_start)
            .and_then(|index| self.payload_header_groups.get(index))
        else {
            return 0;
        };
        group_pair_count(
            seed.count,
            payload.start,
            payload.end,
            seed.same_family_count,
        )
    }

    pub(super) fn next_payload_order(
        &self,
        row: PairStreamRow,
        kind: PairStreamKind,
        cursor: usize,
    ) -> Option<usize> {
        let payload_count = self.payloads.len();
        if cursor >= payload_count {
            return None;
        }
        let group = row
            .payload_group
            .and_then(|group_index| self.payload_groups.get(group_index));

        match kind {
            PairStreamKind::HeaderAligned => {
                let group = row
                    .header_group
                    .and_then(|group_index| self.payload_header_groups.get(group_index))?;
                let candidate_index = cursor.max(group.start);
                let candidate_index = if row.same_family_payload == Some(candidate_index) {
                    candidate_index.saturating_add(1)
                } else {
                    candidate_index
                };
                (candidate_index < group.end).then_some(candidate_index)
            }
            PairStreamKind::Aligned => {
                let group = group?;
                let mut candidate_index = cursor.max(group.start);
                if let Some(header_group) = row
                    .header_group
                    .and_then(|group_index| self.payload_header_groups.get(group_index))
                    && candidate_index >= header_group.start
                    && candidate_index < header_group.end
                {
                    candidate_index = header_group.end;
                }
                if row.same_family_payload == Some(candidate_index) {
                    candidate_index = candidate_index.saturating_add(1);
                }
                (candidate_index < group.end).then_some(candidate_index)
            }
            PairStreamKind::Fallback => {
                let Some(group) = group else {
                    return Some(cursor);
                };
                if cursor < group.start || cursor >= group.end {
                    return Some(cursor);
                }
                if let Some(same_family) = row
                    .same_family_payload
                    .filter(|same_family| *same_family >= cursor && *same_family < group.end)
                {
                    return Some(same_family);
                }
                (group.end < payload_count).then_some(group.end)
            }
        }
    }
}

impl RankedPairStream {
    fn new(domain: &PairDomain, kind: PairStreamKind) -> Result<Self, RelationalTransformError> {
        let mut rows = Vec::new();
        reserve_exact_vec(&mut rows, domain.seeds.len())?;
        let mut pending = BinaryHeap::new();
        pending
            .try_reserve(domain.seeds.len())
            .map_err(|_| RelationalTransformError::AllocationFailed)?;

        for (seed_index, seed) in domain.seeds.iter().enumerate() {
            let row = PairStreamRow {
                payload_group: domain.payload_group(seed.relative_start),
                header_group: domain.specific_header_group(seed.relative_start, seed.header_start),
                same_family_payload: seed.same_family_payload,
            };
            let Some(payload_order_index) = domain.next_payload_order(row, kind, 0) else {
                continue;
            };
            let Some(payload) = domain.payloads.get(payload_order_index) else {
                continue;
            };
            let row_index = rows.len();
            rows.push(row);
            pending.push(Reverse(RankedPairEntry {
                cue_rank: pair_stream_cue_rank(domain, kind, seed_index),
                pair_rank: seed_index.saturating_add(payload.candidate_index),
                seed_index,
                payload_index: payload.candidate_index,
                row_index,
                payload_order_index,
            }));
        }

        Ok(Self {
            kind,
            rows,
            pending,
        })
    }

    fn next(&mut self, domain: &PairDomain) -> Option<(usize, usize)> {
        let Reverse(entry) = self.pending.pop()?;
        let row = *self.rows.get(entry.row_index)?;
        let next_cursor = entry.payload_order_index.saturating_add(1);
        if let Some(next_order_index) = domain.next_payload_order(row, self.kind, next_cursor)
            && let Some(next_payload) = domain.payloads.get(next_order_index)
        {
            self.pending.push(Reverse(RankedPairEntry {
                cue_rank: pair_stream_cue_rank(domain, self.kind, entry.seed_index),
                pair_rank: entry
                    .seed_index
                    .saturating_add(next_payload.candidate_index),
                seed_index: entry.seed_index,
                payload_index: next_payload.candidate_index,
                row_index: entry.row_index,
                payload_order_index: next_order_index,
            }));
        }
        Some((entry.seed_index, entry.payload_index))
    }
}

fn pair_stream_cue_rank(domain: &PairDomain, kind: PairStreamKind, seed_index: usize) -> usize {
    match kind {
        PairStreamKind::HeaderAligned => domain.seeds.get(seed_index).map_or(usize::MAX, |seed| {
            domain.header_aligned_pair_count(seed.relative_start, seed.header_start)
        }),
        PairStreamKind::Fallback => 0,
        PairStreamKind::Aligned => domain.seeds.get(seed_index).map_or(usize::MAX, |seed| {
            domain.aligned_pair_count(seed.relative_start)
        }),
    }
}

impl LocatorPairSchedule {
    pub(super) fn new(
        seed_candidates: &[LocatorCandidate],
        payload_candidates: &[LocatorCandidate],
    ) -> Result<Self, RelationalTransformError> {
        #[cfg(test)]
        SCHEDULE_CONSTRUCTIONS.with(|count| count.set(count.get().saturating_add(1)));
        let domain = PairDomain::new(seed_candidates, payload_candidates)?;
        // Only absolute payloads participate in this pair schedule
        let initial_pair_count = domain
            .seeds
            .len()
            .checked_mul(domain.payloads.len())
            .ok_or(RelationalTransformError::InvalidPlan(
                "relational pair domain is too large",
            ))?
            .min(INITIAL_RANK_ORDERED_PAIR_WINDOW);
        let header_aligned = RankedPairStream::new(&domain, PairStreamKind::HeaderAligned)?;
        let aligned = RankedPairStream::new(&domain, PairStreamKind::Aligned)?;
        let fallback = RankedPairStream::new(&domain, PairStreamKind::Fallback)?;
        Ok(Self {
            domain,
            header_aligned,
            aligned,
            fallback,
            initial_pair_count,
            initial_pair_cursor: 0,
            stream_cursor: 0,
            pairs_returned: 0,
        })
    }

    pub(super) fn next(&mut self) -> Option<(usize, usize)> {
        let pair = if self.initial_pair_cursor < self.initial_pair_count {
            let payload_count = self.domain.payloads.len();
            let seed_index = self.initial_pair_cursor / payload_count;
            let payload_index = self.initial_pair_cursor % payload_count;
            self.initial_pair_cursor += 1;
            (seed_index, payload_index)
        } else {
            loop {
                let pair = self.next_stream_pair()?;
                if !self.is_in_initial_window(pair) {
                    break pair;
                }
            }
        };
        self.pairs_returned += 1;
        Some(pair)
    }

    fn next_stream_pair(&mut self) -> Option<(usize, usize)> {
        for _ in 0..PAIR_STREAM_ROTATION.len() {
            let stream = self.stream_cursor;
            self.stream_cursor = (self.stream_cursor + 1) % PAIR_STREAM_ROTATION.len();
            let pair = match PAIR_STREAM_ROTATION.get(stream)? {
                PairStreamKind::HeaderAligned => self.header_aligned.next(&self.domain),
                PairStreamKind::Aligned => self.aligned.next(&self.domain),
                PairStreamKind::Fallback => self.fallback.next(&self.domain),
            };
            if pair.is_some() {
                return pair;
            }
        }
        None
    }

    const fn is_in_initial_window(&self, (seed_index, payload_index): (usize, usize)) -> bool {
        let payload_count = self.domain.payloads.len();
        if payload_count == 0 {
            return false;
        }
        let full_rows = self.initial_pair_count / payload_count;
        let partial_row_length = self.initial_pair_count % payload_count;
        seed_index < full_rows || (seed_index == full_rows && payload_index < partial_row_length)
    }
}
