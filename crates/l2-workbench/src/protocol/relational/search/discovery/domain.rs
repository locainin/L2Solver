use super::super::super::model::{RelationalTransformError, Selector};
use super::super::locator::{LocatorCandidate, locator_start_rank};
use super::state::{reserve_exact_vec, reserve_vec};

pub(super) type RelativeStartRank = (u8, usize);
pub(super) type HeaderStartRank = (usize, usize, usize);

#[derive(Clone, Copy)]
pub(super) struct RankedLocatorFamily {
    pub(super) relative_start: RelativeStartRank,
    pub(super) header_start: HeaderStartRank,
    pub(super) same_family_payload: Option<usize>,
}

#[derive(Clone, Copy)]
pub(super) struct RankedPayloadLocator {
    pub(super) relative_start: RelativeStartRank,
    pub(super) header_start: HeaderStartRank,
    pub(super) candidate_index: usize,
}

#[derive(Clone, Copy)]
pub(super) struct PayloadRankGroup {
    pub(super) relative_start: RelativeStartRank,
    pub(super) start: usize,
    pub(super) end: usize,
}

#[derive(Clone, Copy)]
pub(super) struct PayloadHeaderGroup {
    pub(super) relative_start: RelativeStartRank,
    pub(super) header_start: HeaderStartRank,
    pub(super) start: usize,
    pub(super) end: usize,
}

#[derive(Clone, Copy)]
pub(super) struct SeedRankGroup {
    pub(super) relative_start: RelativeStartRank,
    pub(super) count: usize,
    pub(super) same_family_count: usize,
    pub(super) header_pair_count: usize,
}

#[derive(Clone, Copy)]
pub(super) struct SeedHeaderGroup {
    pub(super) relative_start: RelativeStartRank,
    pub(super) header_start: HeaderStartRank,
    pub(super) count: usize,
    pub(super) same_family_count: usize,
}

#[derive(Clone, Copy)]
pub(super) struct PayloadFamilyIndex<'a> {
    selector: &'a Selector,
    relative_start: RelativeStartRank,
    ordered_index: usize,
}

pub(super) const fn group_pair_count(
    seed_count: usize,
    start: usize,
    end: usize,
    same_family: usize,
) -> usize {
    seed_count
        .saturating_mul(end - start)
        .saturating_sub(same_family)
}

pub(super) fn ranked_seed_families(
    candidates: &[LocatorCandidate],
    families: &[PayloadFamilyIndex<'_>],
) -> Result<Vec<RankedLocatorFamily>, RelationalTransformError> {
    let mut seeds = Vec::new();
    reserve_exact_vec(&mut seeds, candidates.len())?;
    for candidate in candidates {
        let rank = locator_start_rank(candidate);
        let index = families.partition_point(|family| {
            family.relative_start < rank
                || (family.relative_start == rank && family.selector < &candidate.selector)
        });
        let same_family_payload = families.get(index).and_then(|family| {
            (family.relative_start == rank && family.selector == &candidate.selector)
                .then_some(family.ordered_index)
        });
        seeds.push(RankedLocatorFamily {
            relative_start: rank,
            header_start: header_start_rank(candidate),
            same_family_payload,
        });
    }
    Ok(seeds)
}

pub(super) fn ranked_payload_locators(
    candidates: &[LocatorCandidate],
) -> Result<Vec<RankedPayloadLocator>, RelationalTransformError> {
    let mut payloads = Vec::new();
    reserve_exact_vec(
        &mut payloads,
        candidates
            .iter()
            .filter(|candidate| candidate.anchor_seed_index.is_none())
            .count(),
    )?;
    for (candidate_index, candidate) in candidates.iter().enumerate() {
        if candidate.anchor_seed_index.is_some() {
            continue;
        }
        payloads.push(RankedPayloadLocator {
            relative_start: locator_start_rank(candidate),
            header_start: header_start_rank(candidate),
            candidate_index,
        });
    }
    // Keep both relative-start groups and their more specific header groups contiguous
    payloads.sort_unstable_by_key(|candidate| {
        (
            candidate.relative_start,
            candidate.header_start,
            candidate.candidate_index,
        )
    });
    Ok(payloads)
}

const fn header_start_rank(candidate: &LocatorCandidate) -> HeaderStartRank {
    (
        candidate.selector.marker_offset,
        candidate.selector.marker.len(),
        candidate.locator.value_offset,
    )
}

fn group_payload_runs<K: Copy + Eq, G>(
    payloads: &[RankedPayloadLocator],
    key: impl Fn(&RankedPayloadLocator) -> K,
    build: impl Fn(K, usize, usize) -> G,
) -> Result<Vec<G>, RelationalTransformError> {
    let mut groups = Vec::new();
    let Some(first) = payloads.first() else {
        return Ok(groups);
    };
    reserve_vec(&mut groups, payloads.len())?;
    let mut current = key(first);
    let mut start = 0;
    for (index, candidate) in payloads.iter().enumerate().skip(1) {
        let next = key(candidate);
        if next != current {
            groups.push(build(current, start, index));
            current = next;
            start = index;
        }
    }
    groups.push(build(current, start, payloads.len()));
    Ok(groups)
}

pub(super) fn payload_rank_groups(
    payloads: &[RankedPayloadLocator],
) -> Result<Vec<PayloadRankGroup>, RelationalTransformError> {
    group_payload_runs(
        payloads,
        |candidate| candidate.relative_start,
        |relative_start, start, end| PayloadRankGroup {
            relative_start,
            start,
            end,
        },
    )
}

pub(super) fn payload_header_groups(
    payloads: &[RankedPayloadLocator],
) -> Result<Vec<PayloadHeaderGroup>, RelationalTransformError> {
    let mut groups = group_payload_runs(
        payloads,
        |candidate| (candidate.relative_start, candidate.header_start),
        |(relative_start, header_start), start, end| PayloadHeaderGroup {
            relative_start,
            header_start,
            start,
            end,
        },
    )?;
    groups.sort_unstable_by_key(|group| (group.relative_start, group.header_start));
    Ok(groups)
}

pub(super) fn payload_family_index<'a>(
    payloads: &[RankedPayloadLocator],
    candidates: &'a [LocatorCandidate],
) -> Result<Vec<PayloadFamilyIndex<'a>>, RelationalTransformError> {
    let mut families = Vec::new();
    reserve_exact_vec(&mut families, payloads.len())?;
    for (ordered_index, candidate) in payloads.iter().enumerate() {
        families.push(PayloadFamilyIndex {
            selector: &candidates
                .get(candidate.candidate_index)
                .ok_or(RelationalTransformError::InvalidInput(
                    "invalid payload locator index",
                ))?
                .selector,
            relative_start: candidate.relative_start,
            ordered_index,
        });
    }
    families.sort_unstable_by(|left, right| {
        left.relative_start
            .cmp(&right.relative_start)
            .then_with(|| left.selector.cmp(right.selector))
            .then_with(|| left.ordered_index.cmp(&right.ordered_index))
    });
    Ok(families)
}

pub(super) fn seed_rank_groups(
    seeds: &[RankedLocatorFamily],
    seed_header_groups: &[SeedHeaderGroup],
    payload_groups: &[PayloadRankGroup],
    payload_header_groups: &[PayloadHeaderGroup],
) -> Result<Vec<SeedRankGroup>, RelationalTransformError> {
    let mut groups = relative_seed_groups(seeds)?;
    count_specific_header_pairs(
        &mut groups,
        seed_header_groups,
        payload_groups,
        payload_header_groups,
    );
    Ok(groups)
}

fn group_seed_runs<K: Copy + Ord, G>(
    seeds: &[RankedLocatorFamily],
    key: impl Fn(&RankedLocatorFamily) -> K,
    build: impl Fn(K, usize, usize) -> G,
) -> Result<Vec<G>, RelationalTransformError> {
    let mut ordered = Vec::new();
    reserve_exact_vec(&mut ordered, seeds.len())?;
    ordered.extend_from_slice(seeds);
    ordered.sort_unstable_by_key(&key);
    let mut groups = Vec::new();
    reserve_vec(&mut groups, ordered.len())?;
    let mut current = None;
    let mut count = 0_usize;
    let mut same_family = 0_usize;
    for seed in ordered {
        let next = key(&seed);
        if let Some(prev) = current
            && prev != next
        {
            groups.push(build(prev, count, same_family));
            count = 0;
            same_family = 0;
        }
        current = Some(next);
        count = count.saturating_add(1);
        same_family = same_family.saturating_add(usize::from(seed.same_family_payload.is_some()));
    }
    if let Some(prev) = current {
        groups.push(build(prev, count, same_family));
    }
    Ok(groups)
}

fn relative_seed_groups(
    seeds: &[RankedLocatorFamily],
) -> Result<Vec<SeedRankGroup>, RelationalTransformError> {
    group_seed_runs(
        seeds,
        |seed| seed.relative_start,
        |relative_start, count, same_family_count| SeedRankGroup {
            relative_start,
            count,
            same_family_count,
            header_pair_count: 0,
        },
    )
}

fn count_specific_header_pairs(
    seed_groups: &mut [SeedRankGroup],
    seed_header_groups: &[SeedHeaderGroup],
    payload_groups: &[PayloadRankGroup],
    payload_header_groups: &[PayloadHeaderGroup],
) {
    for seed_group in seed_groups {
        let Some(payload_group) = payload_groups
            .binary_search_by_key(&seed_group.relative_start, |group| group.relative_start)
            .ok()
            .and_then(|index| payload_groups.get(index))
        else {
            continue;
        };
        let relative_pair_count = group_pair_count(
            seed_group.count,
            payload_group.start,
            payload_group.end,
            seed_group.same_family_count,
        );
        let mut header_index = seed_header_groups
            .partition_point(|group| group.relative_start < seed_group.relative_start);
        while let Some(seed_header) = seed_header_groups.get(header_index)
            && seed_header.relative_start == seed_group.relative_start
        {
            header_index = header_index.saturating_add(1);
            let Some(payload_header) = payload_header_groups
                .binary_search_by_key(
                    &(seed_header.relative_start, seed_header.header_start),
                    |group| (group.relative_start, group.header_start),
                )
                .ok()
                .and_then(|index| payload_header_groups.get(index))
            else {
                continue;
            };
            let header_pair_count = group_pair_count(
                seed_header.count,
                payload_header.start,
                payload_header.end,
                seed_header.same_family_count,
            );
            if header_pair_count > 0 && header_pair_count < relative_pair_count {
                seed_group.header_pair_count = seed_group
                    .header_pair_count
                    .saturating_add(header_pair_count);
            }
        }
    }
}

pub(super) fn seed_header_groups(
    seeds: &[RankedLocatorFamily],
) -> Result<Vec<SeedHeaderGroup>, RelationalTransformError> {
    group_seed_runs(
        seeds,
        |seed| (seed.relative_start, seed.header_start),
        |(relative_start, header_start), count, same_family_count| SeedHeaderGroup {
            relative_start,
            header_start,
            count,
            same_family_count,
        },
    )
}
