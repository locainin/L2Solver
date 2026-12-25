use super::super::model::{
    RelationalAppliedOutput, RelationalCandidateEvaluation, RelationalCandidateEvaluationReport,
    RelationalCandidateOutputs, RelationalCounterReset, RelationalEvaluationError, RelationalFit,
    RelationalFitStatus, RelationalOperationTemplate, RelationalRecordSample,
    RelationalRetainedEvaluation, RelationalSearchLimit, RelationalSha256CounterXor,
    RelationalTransformCandidate, RelationalTransformError, RelationalTransformEvaluationContext,
    RelationalTransformEvaluationOptions, RelationalTransformLimits, RelationalTransformPlan,
    RelationalTransformReport, RelationalTransformRule, RelationalTransformStatus, Selector,
};
use super::probe::{PrefixProbeOutcome, maximum_full_candidate_work};
use super::{
    anchor::{AnchoredPayloadSearch, anchored_payload_locators},
    history::{RelationalReplayHistory, ReplayDisposition},
    input::{
        SessionGroup, build_selector_indexes, partition_sessions, shared_selectors, validate_plan,
    },
    locator::{
        LocatorCandidate, locator_ranges_overlap, locator_start_rank, payload_locators,
        seed_locators,
    },
    prefix_cache::PrefixProbeCache,
    replay::{EvaluatedSplit, SplitHashMode, candidate_status, empty_fit, evaluate_split},
};
use crate::{
    job::{Counter, Job, Phase},
    protocol::{HoldoutBasis, RelationalSessionId},
};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    convert::Infallible,
};

mod cursor;
#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/preparation.rs"]
mod preparation_tests;
#[cfg(test)]
thread_local! {
    static SCHEDULE_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub use cursor::{
    RelationalCursorError, RelationalRestoreBudget, RelationalSearchCursor,
    RelationalSearchSession, RelationalSearchStep, prepare_relational_session_partition,
    validate_relational_producer_parameters,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchState<T> {
    candidates: Vec<RetainedCandidate<T>>,
    candidates_examined: usize,
    history_reused_rejections: usize,
    history_reused_published: usize,
    history_recording_omissions: usize,
    equivalent_candidate_aliases: usize,
    omitted_candidates: usize,
    omitted_candidates_exact: bool,
    work_bytes: usize,
    search_exhaustive: bool,
    search_limit: Option<RelationalSearchLimit>,
    search_limits: Vec<RelationalSearchLimit>,
    locator_candidates_examined: usize,
    prefix_probe_hypotheses_examined: usize,
    prefix_probes_examined: usize,
    prefix_probe_cache_reuses: usize,
    prefix_probe_candidates_with_novelty: usize,
    prefix_probe_work_bytes: usize,
    prefix_probe_complete: bool,
    output_bytes_retained: usize,
    output_capture_omissions: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CandidateOutcome {
    Continue,
    StopPhase { evaluated: bool },
    StopSearch,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedCandidate<T> {
    #[serde(deserialize_with = "cursor::deserialize_candidate")]
    candidate: RelationalTransformCandidate,
    priority: u8,
    assessment: T,
    #[serde(deserialize_with = "cursor::deserialize_outputs")]
    outputs: Option<RelationalCandidateOutputs>,
    captured_output_bytes: usize,
    output_capture_omitted: bool,
    search_order: usize,
}

struct CandidateRetention<T> {
    candidate: RelationalTransformCandidate,
    evaluation: RelationalCandidateEvaluation<T>,
    discovery_outputs: Vec<RelationalAppliedOutput>,
    heldout_outputs: Vec<RelationalAppliedOutput>,
    search_order: usize,
}

#[derive(Clone, Copy)]
enum RetentionMode {
    PerLocatorPair,
    EvaluatorPriority,
}

#[derive(Clone, Copy)]
struct SearchSettings {
    retention_mode: RetentionMode,
    max_retained_output_bytes: usize,
    capture_outputs_for_evaluator: bool,
}

#[derive(Clone, Copy)]
struct CandidateParameters {
    operation: RelationalSha256CounterXor,
    counter_reset: RelationalCounterReset,
    parser_format: crate::artifact::ArtifactValidationFormat,
}

trait CandidateEvaluator<T, E> {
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

fn checked_inc(
    slot: &mut usize,
    amount: usize,
    msg: &'static str,
) -> Result<(), RelationalTransformError> {
    *slot = slot
        .checked_add(amount)
        .ok_or(RelationalTransformError::InvalidPlan(msg))?;
    Ok(())
}

fn reserve_vec<T>(values: &mut Vec<T>, additional: usize) -> Result<(), RelationalTransformError> {
    values
        .try_reserve(additional)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

fn reserve_exact_vec<T>(
    values: &mut Vec<T>,
    additional: usize,
) -> Result<(), RelationalTransformError> {
    values
        .try_reserve_exact(additional)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

const fn group_pair_count(
    seed_count: usize,
    start: usize,
    end: usize,
    same_family: usize,
) -> usize {
    seed_count
        .saturating_mul(end - start)
        .saturating_sub(same_family)
}

fn candidate_parameters(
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

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
struct CandidateId {
    seed: usize,
    payload: usize,
    parameter: usize,
}

struct RankedAnchoredCandidate {
    id: CandidateId,
    novelty: usize,
    full_replay_work_bytes: usize,
    search_order: usize,
}

struct AnchorProbeState {
    ranked: Vec<RankedAnchoredCandidate>,
    score_cache: PrefixProbeCache,
    replay_reserve: usize,
    search_order: usize,
    last_progress_update: usize,
    stopped: bool,
}

#[derive(Clone, Copy)]
struct LocatorPair<'a> {
    seed_index: usize,
    payload_index: usize,
    seed_locator: &'a LocatorCandidate,
    payload_locator: &'a LocatorCandidate,
}

struct InitialPairSearch {
    pairs: Vec<(usize, usize)>,
    pre_evaluated: BTreeSet<CandidateId>,
}

type RelativeStartRank = (u8, usize);
type HeaderStartRank = (usize, usize, usize);

#[derive(Clone, Copy)]
struct RankedLocatorFamily {
    relative_start: RelativeStartRank,
    header_start: HeaderStartRank,
    same_family_payload: Option<usize>,
}

#[derive(Clone, Copy)]
struct RankedPayloadLocator {
    relative_start: RelativeStartRank,
    header_start: HeaderStartRank,
    candidate_index: usize,
}

#[derive(Clone, Copy)]
struct PayloadRankGroup {
    relative_start: RelativeStartRank,
    start: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct PayloadHeaderGroup {
    relative_start: RelativeStartRank,
    header_start: HeaderStartRank,
    start: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct SeedRankGroup {
    relative_start: RelativeStartRank,
    count: usize,
    same_family_count: usize,
    header_pair_count: usize,
}

#[derive(Clone, Copy)]
struct SeedHeaderGroup {
    relative_start: RelativeStartRank,
    header_start: HeaderStartRank,
    count: usize,
    same_family_count: usize,
}

#[derive(Clone, Copy)]
struct PayloadFamilyIndex<'a> {
    selector: &'a Selector,
    relative_start: RelativeStartRank,
    ordered_index: usize,
}

struct PairDomain {
    seeds: Vec<RankedLocatorFamily>,
    seed_groups: Vec<SeedRankGroup>,
    seed_header_groups: Vec<SeedHeaderGroup>,
    payloads: Vec<RankedPayloadLocator>,
    payload_groups: Vec<PayloadRankGroup>,
    payload_header_groups: Vec<PayloadHeaderGroup>,
}

#[derive(Clone, Copy)]
struct PairStreamRow {
    payload_group: Option<usize>,
    header_group: Option<usize>,
    same_family_payload: Option<usize>,
}

#[derive(Clone, Copy)]
enum PairStreamKind {
    HeaderAligned,
    Aligned,
    Fallback,
}

struct RankedPairStream {
    kind: PairStreamKind,
    rows: Vec<PairStreamRow>,
    pending: BinaryHeap<Reverse<RankedPairEntry>>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
struct RankedPairEntry {
    cue_rank: usize,
    pair_rank: usize,
    seed_index: usize,
    payload_index: usize,
    row_index: usize,
    payload_order_index: usize,
}

struct LocatorPairSchedule {
    domain: PairDomain,
    header_aligned: RankedPairStream,
    aligned: RankedPairStream,
    fallback: RankedPairStream,
    initial_pair_count: usize,
    initial_pair_cursor: usize,
    stream_cursor: usize,
    pairs_returned: usize,
}

// Keep the established best-ranked pair choices ahead of cue promotion
const INITIAL_RANK_ORDERED_PAIR_WINDOW: usize = 2;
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

    fn next_payload_order(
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

fn ranked_seed_families(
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

fn ranked_payload_locators(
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

fn payload_rank_groups(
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

fn payload_header_groups(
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

fn payload_family_index<'a>(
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

fn seed_rank_groups(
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

fn seed_header_groups(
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
    fn new(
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

    fn next(&mut self) -> Option<(usize, usize)> {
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

impl<T> SearchState<T> {
    const fn new() -> Self {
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

    fn with_candidates<U>(self, candidates: Vec<RetainedCandidate<U>>) -> SearchState<U> {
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

    fn stop(&mut self, limit: RelationalSearchLimit) {
        self.search_exhaustive = false;
        self.record_limit(limit);
    }

    fn record_limit(&mut self, limit: RelationalSearchLimit) {
        if self.search_limit.is_none() {
            self.search_limit = Some(limit);
        }
        if !self.search_limits.contains(&limit) {
            self.search_limits.push(limit);
        }
    }

    fn record_rejection(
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

    fn record_prefix_reuse(&mut self) -> Result<(), RelationalTransformError> {
        checked_inc(
            &mut self.prefix_probe_cache_reuses,
            1,
            "prefix probe reuse count overflowed",
        )
    }

    const fn record_probe_completion(&mut self, outcome: PrefixProbeOutcome) {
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

struct PreparedSearch {
    discovery_sessions: Vec<RelationalSessionId>,
    heldout_sessions: Vec<RelationalSessionId>,
    discovery_groups: Vec<SessionGroup>,
    heldout_groups: Vec<SessionGroup>,
    discovery_indexes: Vec<super::input::SelectorIndex>,
    common_selectors: Vec<Selector>,
    seed_locators: Vec<LocatorCandidate>,
    payload_locators: Vec<LocatorCandidate>,
    seed_locators_complete: bool,
    initial_payloads_complete: bool,
    absolute_locators_complete: bool,
}

const RETAINED_LOCATOR_PAIR_TARGET: usize = 8;

/// Learn session-relative seed and payload ranges, then apply frozen rules to whole held-out sessions
///
/// Marker bytes and offsets are proposed from discovery sessions only. Each discovered rule reads
/// a new seed from every session and must produce bytes accepted by an exact structural parser.
/// Failed locator and parser checks remain attached to any rule with discovery support
///
/// # Errors
/// Returns an error for invalid samples, unsupported search plans, or canonical derivation errors
pub fn infer_relational_transform_candidates(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
) -> Result<RelationalTransformReport, RelationalTransformError> {
    infer_relational_transform_candidates_with_job(samples, plan, None)
}

/// Discover bounded relational transform candidates while reporting progress and cancellation
///
/// The supplied job remains optional so callers can use deterministic offline analysis without
/// attaching it to a longer recovery run
///
/// # Errors
/// Returns an error for invalid samples, unsupported plans, derivation failures, or cancellation
pub fn infer_relational_transform_candidates_with_job(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
) -> Result<RelationalTransformReport, RelationalTransformError> {
    let mut evaluator =
        |_: &RelationalTransformEvaluationContext<'_>,
         _: &RelationalTransformCandidate,
         _: &[RelationalAppliedOutput],
         _: &[RelationalAppliedOutput]| { Ok::<_, Infallible>(no_candidate_evaluation()) };
    match infer_with_evaluator(
        samples,
        plan,
        job,
        SearchSettings {
            retention_mode: RetentionMode::PerLocatorPair,
            max_retained_output_bytes: 0,
            capture_outputs_for_evaluator: false,
        },
        None,
        &mut evaluator,
    ) {
        Ok(evaluated) => Ok(evaluated.report),
        Err(RelationalEvaluationError::Search(error)) => Err(error),
        Err(RelationalEvaluationError::Evaluator(never)) => match never {},
        Err(RelationalEvaluationError::EvaluatorWorkLimit { .. }) => {
            Err(RelationalTransformError::InvalidPlan(
                "default candidate evaluator exceeded its work allowance",
            ))
        }
    }
}

const fn no_candidate_evaluation() -> RelationalCandidateEvaluation<()> {
    RelationalCandidateEvaluation {
        priority: 0,
        work_bytes: 0,
        assessment: (),
    }
}

/// Evaluate frozen candidates before a bounded priority-based retention step
///
/// The callback sees successful decoded outputs from the same discovery and held-out replay
/// passes. Candidate fit checks preserve each session's pass, contradiction, or unresolved state
/// Reported callback work is charged to the shared limit before retention. Its assessment is stored
/// only for retained candidates, while optional output capture stays within the explicit global
/// byte allowance. Higher priorities replace lower priorities; ties preserve earlier search results
/// Assessment size is caller controlled, so assessments should remain compact
///
/// # Errors
/// Returns search, callback, or evaluator-budget errors
pub fn infer_relational_transform_candidates_with_evaluator<T, E, F>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    options: RelationalTransformEvaluationOptions,
    evaluator: F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>>
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    infer_relational_transform_candidates_with_evaluator_and_history(
        samples, plan, job, options, None, evaluator,
    )
}

/// Evaluate candidates while reusing conclusive replay results for the same immutable cohort
///
/// A history must be scoped to the exact same input bytes, sample identities, metadata, order,
/// and discovery/held-out grouping. Use a different history for every changed cohort. Widening
/// search limits is supported; incomplete or work-limited replays are never recorded.
/// Successful rules are skipped only when registered after publication.
///
/// # Errors
/// Returns search, callback, or evaluator-budget errors
pub fn infer_relational_transform_candidates_with_evaluator_and_history<T, E, F>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    options: RelationalTransformEvaluationOptions,
    history: Option<&mut RelationalReplayHistory>,
    mut evaluator: F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>>
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    infer_with_evaluator(
        samples,
        plan,
        job,
        SearchSettings {
            retention_mode: RetentionMode::EvaluatorPriority,
            max_retained_output_bytes: options.max_retained_output_bytes,
            capture_outputs_for_evaluator: true,
        },
        history,
        &mut evaluator,
    )
}

fn infer_with_evaluator<T, E, F: CandidateEvaluator<T, E>>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    settings: SearchSettings,
    mut history: Option<&mut RelationalReplayHistory>,
    evaluator: &mut F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>> {
    if let Some(job) = job {
        job.check_cancelled()
            .map_err(RelationalTransformError::from)?;
    }
    let mut check_cancelled =
        || job.map_or(Ok(()), |job| job.check_cancelled().map_err(Into::into));
    validate_plan(plan, &mut check_cancelled)?;
    if settings.max_retained_output_bytes > plan.limits.max_total_bytes {
        return Err(RelationalEvaluationError::Search(
            RelationalTransformError::InvalidPlan(
                "retained evaluator outputs exceed the aggregate byte limit",
            ),
        ));
    }
    let mut prepared = prepare_search(samples, plan, job)?;
    if let Some(history) = history.as_deref_mut() {
        history.prepare(plan.limits);
    }
    let search = search_candidates(
        samples,
        plan,
        job,
        &mut prepared,
        settings,
        history.as_deref_mut(),
        evaluator,
    )?;
    if let Some(history) = history {
        history.finish();
    }
    Ok(build_report(search, prepared, plan.limits)?)
}

fn prepare_search(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
) -> Result<PreparedSearch, RelationalTransformError> {
    let mut check_cancelled =
        || job.map_or(Ok(()), |job| job.check_cancelled().map_err(Into::into));
    let (discovery_groups, heldout_groups) =
        partition_sessions(samples, plan.limits, &mut check_cancelled)?;
    let discovery_sessions = discovery_groups
        .iter()
        .map(|group| group.id.clone())
        .collect();
    let heldout_sessions = heldout_groups
        .iter()
        .map(|group| group.id.clone())
        .collect();
    let discovery_indexes = build_selector_indexes(
        samples,
        &discovery_groups,
        plan.limits,
        &mut check_cancelled,
    )?;
    let common_selectors = shared_selectors(&discovery_indexes, &mut check_cancelled)?;
    let (seed_locators, seed_locators_complete) = seed_locators(
        samples,
        &discovery_groups,
        &discovery_indexes,
        &common_selectors,
        plan.limits,
        &mut check_cancelled,
    )?;
    // Keep the initial absolute domain small enough that anchor discovery can later use
    // its existing share of the locator ceiling
    let initial_absolute_limit = plan
        .limits
        .max_locator_candidates
        .saturating_sub(plan.limits.max_locator_candidates.div_ceil(2));
    let (payload_locators, initial_payloads_complete) = payload_locators(
        samples,
        &discovery_groups,
        &discovery_indexes,
        &common_selectors,
        plan.limits,
        initial_absolute_limit,
        &mut check_cancelled,
    )?;
    Ok(PreparedSearch {
        discovery_sessions,
        heldout_sessions,
        discovery_groups,
        heldout_groups,
        discovery_indexes,
        common_selectors,
        seed_locators,
        payload_locators,
        seed_locators_complete,
        initial_payloads_complete,
        // The final completeness result is set after the anchor allowance is allocated
        absolute_locators_complete: true,
    })
}

fn search_candidates<T, E, F: CandidateEvaluator<T, E>>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    prepared: &mut PreparedSearch,
    settings: SearchSettings,
    history: Option<&mut RelationalReplayHistory>,
    evaluator: &mut F,
) -> Result<SearchState<T>, RelationalEvaluationError<E>> {
    let mut search = SearchState::new();
    search.prefix_probe_complete = false;
    search.locator_candidates_examined =
        prepared.seed_locators.len() + prepared.payload_locators.len();
    let candidate_parameters = candidate_parameters(plan)?;
    SearchContext {
        samples,
        plan,
        job,
        prepared,
        settings,
        candidate_parameters: &candidate_parameters,
        anchor_work_limit: plan.limits.max_work_bytes,
        anchor_candidate_limit: plan.limits.max_candidates,
        active_work_limit: plan.limits.max_work_bytes,
        active_candidate_limit: plan.limits.max_candidates,
    }
    .search_all(&mut search, history, evaluator)?;
    Ok(search)
}

struct SearchContext<'a, 'bytes> {
    samples: &'a [RelationalRecordSample<'bytes>],
    plan: &'a RelationalTransformPlan,
    job: Option<&'a Job>,
    prepared: &'a mut PreparedSearch,
    settings: SearchSettings,
    candidate_parameters: &'a [CandidateParameters],
    anchor_work_limit: usize,
    anchor_candidate_limit: usize,
    active_work_limit: usize,
    active_candidate_limit: usize,
}

impl SearchContext<'_, '_> {
    fn prepare_anchored_payloads<T>(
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
                let existing: BTreeSet<(
                    &Selector,
                    &super::super::model::RelationalByteRangeLocator,
                )> = self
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

    fn run_startup<T, E, F: CandidateEvaluator<T, E>>(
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

    fn search_all<T, E, F: CandidateEvaluator<T, E>>(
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

    fn search_ranked_anchor_candidates<T, E, F: CandidateEvaluator<T, E>>(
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

    fn locator_pair(&self, seed_index: usize, payload_index: usize) -> Option<LocatorPair<'_>> {
        Some(LocatorPair {
            seed_index,
            payload_index,
            seed_locator: self.prepared.seed_locators.get(seed_index)?,
            payload_locator: self.prepared.payload_locators.get(payload_index)?,
        })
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
        let prepared = super::probe::prepare_candidate_prefix(
            self.samples,
            &self.prepared.discovery_groups,
            &rule,
            self.plan.limits,
        )?;
        let mut prepared_prefix = match prepared {
            super::replay::PrefixPreparation::Ready(prepared) => prepared,
            super::replay::PrefixPreparation::Contradicted => {
                return Ok(PrefixProbeOutcome::Contradicted);
            }
            super::replay::PrefixPreparation::NotApplicable => {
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
                    super::replay::PrefixAdmission::Ready(prepared) => prepared,
                    super::replay::PrefixAdmission::WorkLimited => {
                        return Ok(PrefixProbeOutcome::WorkLimited { work_bytes: 0 });
                    }
                };
                checked_inc(
                    &mut search.prefix_probes_examined,
                    1,
                    "prefix probe count overflowed",
                )?;
                super::probe::score_prepared_candidate_prefix(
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

    fn search_locator_pair<T, E, F: CandidateEvaluator<T, E>>(
        &self,
        search: &mut SearchState<T>,
        mut history: Option<&mut RelationalReplayHistory>,
        pair: LocatorPair<'_>,
        pre_evaluated: &BTreeSet<CandidateId>,
        evaluator: &mut F,
    ) -> Result<bool, RelationalEvaluationError<E>> {
        let mut position = cursor::ParameterPosition::default();
        while let Some(action) = position.next(self.plan)? {
            let (index, parameters) = match action {
                cursor::ParameterAction::Alias => {
                    self.count_equivalent_candidate_aliases(search)?;
                    continue;
                }
                cursor::ParameterAction::Candidate(index, parameters) => (index, parameters),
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

    fn try_candidate<T, E, F: CandidateEvaluator<T, E>>(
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
}

fn make_rule(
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

fn locator_pair_overlaps(
    samples: &[RelationalRecordSample<'_>],
    indexes: &[super::input::SelectorIndex],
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

impl SearchContext<'_, '_> {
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

    fn count_equivalent_candidate_aliases<T>(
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

fn retain_candidate<T>(
    search: &mut SearchState<T>,
    retained: CandidateRetention<T>,
    limits: RelationalTransformLimits,
    settings: SearchSettings,
) -> Result<(), RelationalTransformError> {
    let decision = retention_decision(
        search,
        &retained.candidate,
        retained.evaluation.priority,
        limits,
        settings.retention_mode,
    )?;
    match decision {
        RetentionDecision::Omit => {
            omit_retained_candidate(search)?;
            return Ok(());
        }
        RetentionDecision::Append => reserve_vec(&mut search.candidates, 1)?,
        RetentionDecision::Replace(index) => {
            evict_retained_candidate(search, index)?;
            omit_retained_candidate(search)?;
        }
    }
    let output_capture = capture_candidate_outputs(
        search,
        retained.discovery_outputs,
        retained.heldout_outputs,
        settings.max_retained_output_bytes,
    )?;
    search.candidates.push(RetainedCandidate {
        candidate: retained.candidate,
        priority: retained.evaluation.priority,
        assessment: retained.evaluation.assessment,
        outputs: output_capture.outputs,
        captured_output_bytes: output_capture.captured_bytes,
        output_capture_omitted: output_capture.omitted,
        search_order: retained.search_order,
    });
    if output_capture.omitted {
        checked_inc(
            &mut search.output_capture_omissions,
            1,
            "retained evaluator omission count overflowed",
        )?;
    }
    Ok(())
}

enum RetentionDecision {
    Append,
    Replace(usize),
    Omit,
}

fn retention_decision<T>(
    search: &SearchState<T>,
    candidate: &RelationalTransformCandidate,
    priority: u8,
    limits: RelationalTransformLimits,
    retention_mode: RetentionMode,
) -> Result<RetentionDecision, RelationalTransformError> {
    match retention_mode {
        RetentionMode::PerLocatorPair => {
            let per_pair_limit = limits
                .max_retained_candidates
                .div_ceil(RETAINED_LOCATOR_PAIR_TARGET);
            let retained_for_pair = search
                .candidates
                .iter()
                .filter(|retained| {
                    retained.candidate.rule.seed_locator == candidate.rule.seed_locator
                        && retained.candidate.rule.payload_locator == candidate.rule.payload_locator
                })
                .count();
            if search.candidates.len() < limits.max_retained_candidates
                && retained_for_pair < per_pair_limit
            {
                Ok(RetentionDecision::Append)
            } else {
                Ok(RetentionDecision::Omit)
            }
        }
        RetentionMode::EvaluatorPriority => {
            if search.candidates.len() < limits.max_retained_candidates {
                Ok(RetentionDecision::Append)
            } else {
                // Equal-priority ties choose the newest entry so earlier candidates remain stable
                let Some((lowest_index, lowest_priority)) = search
                    .candidates
                    .iter()
                    .enumerate()
                    .fold(None, |lowest, (index, retained)| match lowest {
                        Some((_, priority)) if priority < retained.priority => lowest,
                        Some((_, priority)) if priority > retained.priority => {
                            Some((index, retained.priority))
                        }
                        _ => Some((index, retained.priority)),
                    })
                else {
                    return Err(RelationalTransformError::InvalidPlan(
                        "retained candidate cap is full without retained candidates",
                    ));
                };
                if priority <= lowest_priority {
                    Ok(RetentionDecision::Omit)
                } else {
                    Ok(RetentionDecision::Replace(lowest_index))
                }
            }
        }
    }
}

fn evict_retained_candidate<T>(
    search: &mut SearchState<T>,
    index: usize,
) -> Result<(), RelationalTransformError> {
    let removed = search
        .candidates
        .get(index)
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained replacement index is unavailable",
        ))?;
    let captured_output_bytes = removed.captured_output_bytes;
    let output_capture_omitted = removed.output_capture_omitted;
    search.candidates.remove(index);
    search.output_bytes_retained = search
        .output_bytes_retained
        .checked_sub(captured_output_bytes)
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained evaluator output accounting underflowed",
        ))?;
    if output_capture_omitted {
        search.output_capture_omissions = search.output_capture_omissions.checked_sub(1).ok_or(
            RelationalTransformError::InvalidPlan(
                "retained evaluator omission accounting underflowed",
            ),
        )?;
    }
    Ok(())
}

struct OutputCapture {
    outputs: Option<RelationalCandidateOutputs>,
    captured_bytes: usize,
    omitted: bool,
}

fn capture_candidate_outputs<T>(
    search: &mut SearchState<T>,
    discovery_outputs: Vec<RelationalAppliedOutput>,
    heldout_outputs: Vec<RelationalAppliedOutput>,
    max_retained_output_bytes: usize,
) -> Result<OutputCapture, RelationalTransformError> {
    let output_bytes = discovery_outputs
        .iter()
        .chain(&heldout_outputs)
        .try_fold(0_usize, |total, output| {
            total.checked_add(output.bytes.len())
        })
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained evaluator output length overflowed",
        ))?;
    let remaining_output_bytes =
        max_retained_output_bytes.saturating_sub(search.output_bytes_retained);
    if max_retained_output_bytes == 0 || output_bytes > remaining_output_bytes {
        return Ok(OutputCapture {
            outputs: None,
            captured_bytes: 0,
            omitted: max_retained_output_bytes > 0,
        });
    }
    // Only selected candidates own captured bytes after this point
    checked_inc(
        &mut search.output_bytes_retained,
        output_bytes,
        "retained evaluator output accounting overflowed",
    )?;
    Ok(OutputCapture {
        outputs: Some(RelationalCandidateOutputs {
            discovery: discovery_outputs,
            heldout: heldout_outputs,
        }),
        captured_bytes: output_bytes,
        omitted: false,
    })
}

fn omit_retained_candidate<T>(search: &mut SearchState<T>) -> Result<(), RelationalTransformError> {
    checked_inc(
        &mut search.omitted_candidates,
        1,
        "omitted relational candidate count overflowed",
    )?;
    search.record_limit(RelationalSearchLimit::RetainedCandidates);
    Ok(())
}

fn stop_for_work_limit<T>(
    search: &mut SearchState<T>,
    one_candidate_omitted: bool,
) -> Result<(), RelationalTransformError> {
    search.stop(RelationalSearchLimit::WorkBytes);
    if one_candidate_omitted {
        checked_inc(
            &mut search.omitted_candidates,
            1,
            "omitted relational candidate count overflowed",
        )?;
    }
    search.omitted_candidates_exact = false;
    Ok(())
}

fn build_report<T>(
    mut search: SearchState<T>,
    prepared: PreparedSearch,
    limits: RelationalTransformLimits,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalTransformError> {
    // Replacement appends newer candidates, so restore search order once for the final report
    search
        .candidates
        .sort_unstable_by_key(|retained| retained.search_order);
    let mut candidates = Vec::new();
    reserve_exact_vec(&mut candidates, search.candidates.len())?;
    let mut evaluations = Vec::new();
    reserve_exact_vec(&mut evaluations, search.candidates.len())?;
    for retained in search.candidates {
        candidates.push(retained.candidate);
        evaluations.push(RelationalRetainedEvaluation {
            assessment: retained.assessment,
            outputs: retained.outputs,
        });
    }
    Ok(RelationalCandidateEvaluationReport {
        report: RelationalTransformReport {
            split_basis: HoldoutBasis::CompleteSessions,
            discovery_sessions: prepared.discovery_sessions,
            heldout_sessions: prepared.heldout_sessions,
            candidates,
            candidates_examined: search.candidates_examined,
            equivalent_candidate_aliases: search.equivalent_candidate_aliases,
            omitted_candidates: search.omitted_candidates,
            omitted_candidates_exact: search.omitted_candidates_exact,
            candidate_limit_remaining: limits
                .max_candidates
                .saturating_sub(search.candidates_examined),
            locator_candidates_examined: search.locator_candidates_examined,
            prefix_probe_hypotheses_examined: search.prefix_probe_hypotheses_examined,
            prefix_probes_examined: search.prefix_probes_examined,
            prefix_probe_cache_reuses: search.prefix_probe_cache_reuses,
            prefix_probe_candidates_with_novelty: search.prefix_probe_candidates_with_novelty,
            prefix_probe_work_bytes: search.prefix_probe_work_bytes,
            prefix_probe_complete: search.prefix_probe_complete,
            locator_candidate_limit_remaining: limits
                .max_locator_candidates
                .saturating_mul(2)
                .saturating_sub(search.locator_candidates_examined),
            work_bytes: search.work_bytes,
            work_bytes_remaining: limits.max_work_bytes.saturating_sub(search.work_bytes),
            search_exhaustive_within_plan: search.search_exhaustive,
            search_limits: search.search_limits,
            search_limit: search.search_limit,
        },
        evaluations,
        history_reused_rejections: search.history_reused_rejections,
        history_reused_published: search.history_reused_published,
        history_recording_omissions: search.history_recording_omissions,
        output_bytes_retained: search.output_bytes_retained,
        output_capture_omissions: search.output_capture_omissions,
        output_capture_complete: search.output_capture_omissions == 0,
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::{
        artifact::ArtifactValidationFormat,
        derivation::{
            CounterByteOrder, CounterWidth, SeedCounterOrder, preview_sha256_counter_xor,
        },
        protocol::{Direction, MessageContext, RelationalParserScope},
    };
    use std::error::Error;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    fn anchored_sessions_fixture() -> TestResult<(Vec<Vec<u8>>, RelationalTransformPlan)> {
        // Two discovery sessions + two held-out sessions with declared seed length and anchored marker
        let plaintext = b"REPEATED_HEADER_PREFIX_0123456789ABCDEF";
        let seeds: [[u8; 4]; 4] = [
            [0x11, 0x22, 0x33, 0x44],
            [0x55, 0x66, 0x77, 0x88],
            [0x99, 0xaa, 0xbb, 0xcc],
            [0xdd, 0xee, 0xff, 0x10],
        ];
        let mut messages = Vec::new();
        for seed in seeds {
            let cipher = preview_sha256_counter_xor(
                plaintext,
                &seed,
                1,
                CounterWidth::OneByte,
                CounterByteOrder::BigEndian,
                SeedCounterOrder::CounterThenSeed,
            )
            .map_err(|_| "preview transform failed")?;
            let mut msg = vec![0xaa, 0x04];
            msg.extend_from_slice(&seed);
            msg.extend_from_slice(&[0xfe, 0xed]);
            msg.extend_from_slice(&cipher);
            messages.push(msg);
        }
        let plan = RelationalTransformPlan {
            limits: RelationalTransformLimits {
                max_marker_bytes: 2,
                max_marker_offset: 4,
                max_seed_bytes: 4,
                max_locator_offset: 4,
                max_locator_candidates: 64,
                ..RelationalTransformLimits::default()
            },
            parser_scope: RelationalParserScope::AcrossSessions,
            parser_formats: vec![ArtifactValidationFormat::Png],
            counter_widths: vec![CounterWidth::OneByte, CounterWidth::TwoBytes],
            counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
            seed_orders: vec![
                SeedCounterOrder::SeedThenCounter,
                SeedCounterOrder::CounterThenSeed,
            ],
            initial_counters: vec![0, 1],
            counter_resets: vec![RelationalCounterReset::Continuous],
        };
        Ok((messages, plan))
    }

    fn build_samples(messages: &[Vec<u8>]) -> Vec<RelationalRecordSample<'_>> {
        messages
            .iter()
            .enumerate()
            .map(|(index, bytes)| RelationalRecordSample {
                sample: (index + 1) as u64,
                context: MessageContext {
                    source: "src".to_owned(),
                    scope: "scope".to_owned(),
                    session: (index + 1) as u64,
                    direction: Direction::FirstToSecond,
                },
                session_order: (index + 1) as u64,
                bytes: bytes.as_slice(),
            })
            .collect()
    }

    #[test]
    fn anchor_sub_limit_restores_full_limits_and_continues_search() -> TestResult {
        let (messages, mut plan) = anchored_sessions_fixture()?;
        // Force a small candidate cap where the 1/3 anchor allowance is strictly smaller than max_candidates
        plan.limits.max_candidates = 9;
        let samples = build_samples(&messages);

        let report = infer_relational_transform_candidates(&samples, &plan)?;
        // Must not abort early at anchor_candidate_limit (~5) and claim exhaustive
        assert_eq!(report.candidates_examined, plan.limits.max_candidates);
        assert!(!report.search_exhaustive_within_plan);
        assert!(
            report
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
        );

        // Resumable session must match direct search behavior
        let mut session = RelationalSearchSession::new(
            &samples,
            &plan,
            None,
            RelationalTransformEvaluationOptions::default(),
            None,
        )?;
        let mut cursor = None;
        let final_report = loop {
            match session.step(cursor, 2, |_, _, _, _| {
                Ok::<_, Infallible>(RelationalCandidateEvaluation {
                    priority: 1,
                    work_bytes: 0,
                    assessment: (),
                })
            })? {
                RelationalSearchStep::Paused(next) => cursor = Some(next),
                RelationalSearchStep::Complete(done) => break done.report,
            }
        };
        assert_eq!(final_report.candidates_examined, plan.limits.max_candidates);
        assert!(!final_report.search_exhaustive_within_plan);
        assert!(
            final_report
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
        );
        Ok(())
    }

    #[test]
    fn early_stop_in_initial_window_records_incomplete_seed_locators() -> TestResult {
        let (messages, mut plan) = anchored_sessions_fixture()?;
        // Restrict seed locators so seed_locators_complete is false, and stop in initial window
        plan.limits.max_locator_candidates = 2;
        plan.limits.max_candidates = 1;
        let samples = build_samples(&messages);

        let report = infer_relational_transform_candidates(&samples, &plan)?;
        assert!(!report.search_exhaustive_within_plan);
        assert!(
            report
                .search_limits
                .contains(&RelationalSearchLimit::CandidateCount)
        );
        assert!(
            report
                .search_limits
                .contains(&RelationalSearchLimit::LocatorCount),
            "expected LocatorCount limit when seed locators were truncated before early stop"
        );
        Ok(())
    }

    #[test]
    fn anchor_prefix_probe_stops_scanning_after_work_limited() -> TestResult {
        let (messages, mut plan) = anchored_sessions_fixture()?;
        // Pick a tight work limit so probe_allowance becomes a tiny positive remainder < 1 prefix probe
        let samples = build_samples(&messages);
        let replay_reserve =
            maximum_full_candidate_work(&samples, plan.limits, &plan.counter_widths)?;
        plan.limits.max_work_bytes = replay_reserve.saturating_mul(3).saturating_add(16);
        plan.limits.max_candidates = 64;

        let report = infer_relational_transform_candidates(&samples, &plan)?;
        assert!(!report.prefix_probe_complete);
        // Should stop on the very first WorkLimited hypothesis instead of scanning all remaining hypotheses
        assert!(
            report.prefix_probe_hypotheses_examined <= 2,
            "expected prefix probing to stop promptly on WorkLimited, saw {} hypotheses",
            report.prefix_probe_hypotheses_examined
        );
        Ok(())
    }
}
