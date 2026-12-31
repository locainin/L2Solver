use super::super::super::discovery::RecordDiscoveryError;
use super::super::super::{ByteField, IntegerField, RecordWorkBudget};
use super::fields::decode_field;
use super::types::{
    PairCheckProgress, SequenceEvidence, SupportedPair, SupportedPairCollection, allocation_error,
    try_charge_work,
};
use std::collections::{HashMap, HashSet};

pub(super) fn sequence_group_candidates(
    messages: &[&[u8]],
    identifiers: &[ByteField],
    sequences: &[IntegerField],
    maximum_checks: usize,
    layout_group: Option<usize>,
    supported: &mut SupportedPairCollection,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<PairCheckProgress, RecordDiscoveryError> {
    let total_checks = identifiers
        .len()
        .checked_mul(sequences.len())
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    if identifiers.is_empty() || sequences.is_empty() {
        return Ok(PairCheckProgress {
            examined_checks: 0,
            omitted_checks: total_checks,
            work_limit_reached: false,
        });
    }

    let mut checks = 0_usize;
    let mut work_limit_reached = false;
    let mut scratch = SequenceScratch::new(messages.len(), identifiers.len(), sequences.len());
    let maximum_diagonal = identifiers
        .len()
        .checked_add(sequences.len())
        .and_then(|length| length.checked_sub(2))
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    // Visit low-index pairs across both domains before expanding either domain alone
    'diagonals: for diagonal in 0..=maximum_diagonal {
        let last_identifier = diagonal.min(identifiers.len() - 1);
        for identifier_index in 0..=last_identifier {
            let sequence_index = diagonal - identifier_index;
            let Some(identifier) = identifiers.get(identifier_index) else {
                continue;
            };
            let Some(sequence) = sequences.get(sequence_index) else {
                continue;
            };
            if checks == maximum_checks {
                break 'diagonals;
            }
            let evidence = match sequence_pair_evidence(
                messages,
                identifier_index,
                *identifier,
                sequence_index,
                *sequence,
                &mut scratch,
                work,
            )? {
                SequenceEvidenceCheck::Supported(evidence) => {
                    checks = checks
                        .checked_add(1)
                        .ok_or(RecordDiscoveryError::InvalidLimits)?;
                    evidence
                }
                SequenceEvidenceCheck::Unsupported => {
                    checks = checks
                        .checked_add(1)
                        .ok_or(RecordDiscoveryError::InvalidLimits)?;
                    continue;
                }
                SequenceEvidenceCheck::WorkLimit => {
                    work_limit_reached = true;
                    break 'diagonals;
                }
            };
            supported.retain(*identifier, *sequence, evidence, layout_group)?;
        }
    }
    Ok(PairCheckProgress {
        examined_checks: checks,
        omitted_checks: total_checks.saturating_sub(checks),
        work_limit_reached,
    })
}

// Match the original per-track work charge so budget accounting is unchanged
const SEQUENCE_TRACK_WORK_BYTES: usize =
    std::mem::size_of::<(u64, u64, u64, u64, usize, bool, HashSet<u64>)>();

#[derive(Clone, Copy, Default)]
struct SequenceTrack {
    epoch: u32,
    first: u64,
    last: u64,
    minimum: u64,
    maximum: u64,
    varies: bool,
    use_set: bool,
    capture_order_violations: usize,
    distinct_count: usize,
}

struct CachedIdentifier {
    // Dense track ID per message, or u32::MAX if message is shorter than identifier range
    groups: Vec<u32>,
    track_count: usize,
}

struct SequenceScratch {
    msg_count: usize,
    id_cache: Vec<Option<CachedIdentifier>>,
    seq_cache: Vec<Option<Vec<Option<u64>>>>,
    tracks: Vec<SequenceTrack>,
    active_tracks: Vec<u32>,
    distinct_values: HashSet<(u32, u64)>,
    generation: u32,
}

impl SequenceScratch {
    fn new(msg_count: usize, id_count: usize, seq_count: usize) -> Self {
        Self {
            msg_count,
            id_cache: (0..id_count).map(|_| None).collect(),
            seq_cache: (0..seq_count).map(|_| None).collect(),
            tracks: Vec::new(),
            active_tracks: Vec::new(),
            distinct_values: HashSet::new(),
            generation: 0,
        }
    }

    fn ensure_identifier(
        &mut self,
        messages: &[&[u8]],
        id_index: usize,
        identifier: ByteField,
    ) -> Result<(), RecordDiscoveryError> {
        if self.id_cache.get(id_index).is_some_and(Option::is_some) {
            return Ok(());
        }
        let id_end = identifier
            .offset
            .checked_add(identifier.width)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let mut groups = Vec::new();
        groups
            .try_reserve_exact(messages.len())
            .map_err(|_| allocation_error())?;
        let mut map = HashMap::<&[u8], u32>::new();
        map.try_reserve(messages.len())
            .map_err(|_| allocation_error())?;
        for message in messages {
            let Some(slice) = message.get(identifier.offset..id_end) else {
                groups.push(u32::MAX);
                continue;
            };
            let next_id =
                u32::try_from(map.len()).map_err(|_| RecordDiscoveryError::InvalidLimits)?;
            let id = *map.entry(slice).or_insert(next_id);
            groups.push(id);
        }
        let track_count = map.len();
        if let Some(slot) = self.id_cache.get_mut(id_index) {
            *slot = Some(CachedIdentifier {
                groups,
                track_count,
            });
        }
        Ok(())
    }

    fn ensure_sequence(
        &mut self,
        messages: &[&[u8]],
        seq_index: usize,
        sequence: IntegerField,
    ) -> Result<(), RecordDiscoveryError> {
        if self.seq_cache.get(seq_index).is_some_and(Option::is_some) {
            return Ok(());
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(messages.len())
            .map_err(|_| allocation_error())?;
        for message in messages {
            values.push(decode_field(message, sequence));
        }
        if let Some(slot) = self.seq_cache.get_mut(seq_index) {
            *slot = Some(values);
        }
        Ok(())
    }
}

enum SequenceEvidenceCheck {
    Supported(SequenceEvidence),
    Unsupported,
    WorkLimit,
}

fn sequence_pair_evidence(
    messages: &[&[u8]],
    id_index: usize,
    identifier: ByteField,
    seq_index: usize,
    sequence: IntegerField,
    scratch: &mut SequenceScratch,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<SequenceEvidenceCheck, RecordDiscoveryError> {
    if !try_charge_work(work, std::mem::size_of::<SupportedPair>()) {
        return Ok(SequenceEvidenceCheck::WorkLimit);
    }
    if fields_overlap(
        identifier,
        ByteField {
            offset: sequence.offset,
            width: sequence.width,
        },
    ) {
        return Ok(SequenceEvidenceCheck::Unsupported);
    }
    sequence_evidence(
        messages, id_index, identifier, seq_index, sequence, scratch, work,
    )
}

fn sequence_evidence(
    messages: &[&[u8]],
    id_index: usize,
    identifier: ByteField,
    seq_index: usize,
    sequence: IntegerField,
    scratch: &mut SequenceScratch,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<SequenceEvidenceCheck, RecordDiscoveryError> {
    if !try_charge_work(
        work,
        SEQUENCE_TRACK_WORK_BYTES.saturating_mul(scratch.msg_count),
    ) {
        return Ok(SequenceEvidenceCheck::WorkLimit);
    }
    scratch.ensure_identifier(messages, id_index, identifier)?;
    scratch.ensure_sequence(messages, seq_index, sequence)?;

    scratch.generation = scratch.generation.wrapping_add(1);
    if scratch.generation == 0 {
        for track in &mut scratch.tracks {
            track.epoch = 0;
        }
        scratch.generation = 1;
    }
    let epoch = scratch.generation;
    scratch.active_tracks.clear();
    if !scratch.distinct_values.is_empty() {
        scratch.distinct_values.clear();
    }
    let track_count = scratch
        .id_cache
        .get(id_index)
        .and_then(Option::as_ref)
        .map_or(0, |c| c.track_count);
    if scratch.tracks.len() < track_count {
        scratch
            .tracks
            .try_reserve(track_count - scratch.tracks.len())
            .map_err(|_| allocation_error())?;
        scratch.tracks.resize(track_count, SequenceTrack::default());
    }

    let pair_cost = identifier.width.saturating_add(sequence.width);
    let new_track_cost = SEQUENCE_TRACK_WORK_BYTES
        .saturating_add(identifier.width)
        .saturating_add(std::mem::size_of::<u64>());

    for msg_idx in 0..scratch.msg_count {
        if !try_charge_work(work, pair_cost) {
            return Ok(SequenceEvidenceCheck::WorkLimit);
        }
        let group_id = scratch
            .id_cache
            .get(id_index)
            .and_then(Option::as_ref)
            .and_then(|c| c.groups.get(msg_idx))
            .copied()
            .unwrap_or(u32::MAX);
        if group_id == u32::MAX {
            return Ok(SequenceEvidenceCheck::Unsupported);
        }
        let Some(value) = scratch
            .seq_cache
            .get(seq_index)
            .and_then(Option::as_ref)
            .and_then(|v| v.get(msg_idx))
            .copied()
            .flatten()
        else {
            return Ok(SequenceEvidenceCheck::Unsupported);
        };
        if !update_track(
            scratch,
            id_index,
            seq_index,
            msg_idx,
            group_id,
            value,
            epoch,
            new_track_cost,
            work,
        )? {
            return Ok(SequenceEvidenceCheck::WorkLimit);
        }
    }
    Ok(summarize_sequence_tracks(
        &scratch.tracks,
        &scratch.active_tracks,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Passes precomputed identifier/sequence indices and epoch state into track update"
)]
fn update_track(
    scratch: &mut SequenceScratch,
    id_index: usize,
    seq_index: usize,
    msg_idx: usize,
    group_id: u32,
    value: u64,
    epoch: u32,
    new_track_cost: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<bool, RecordDiscoveryError> {
    let track = scratch
        .tracks
        .get_mut(group_id as usize)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    if track.epoch != epoch {
        if !try_charge_work(work, new_track_cost) {
            return Ok(false);
        }
        *track = SequenceTrack {
            epoch,
            first: value,
            last: value,
            minimum: value,
            maximum: value,
            varies: false,
            use_set: false,
            capture_order_violations: 0,
            distinct_count: 1,
        };
        scratch.active_tracks.push(group_id);
        return Ok(true);
    }
    if value < track.last {
        track.capture_order_violations = track.capture_order_violations.saturating_add(1);
    }
    track.varies |= value != track.first;
    track.last = value;
    let strictly_outside = value < track.minimum || value > track.maximum;
    track.minimum = track.minimum.min(value);
    track.maximum = track.maximum.max(value);
    if !try_charge_work(work, std::mem::size_of::<u64>()) {
        return Ok(false);
    }
    if !track.use_set {
        if strictly_outside {
            track.distinct_count = track.distinct_count.saturating_add(1);
            return Ok(true);
        }
        if !track.varies {
            return Ok(true);
        }
        track.use_set = true;
        backfill_track_distinct(scratch, id_index, seq_index, msg_idx, group_id)?;
    }
    scratch
        .distinct_values
        .try_reserve(1)
        .map_err(|_| allocation_error())?;
    if scratch.distinct_values.insert((group_id, value))
        && let Some(track) = scratch.tracks.get_mut(group_id as usize)
    {
        track.distinct_count = track.distinct_count.saturating_add(1);
    }
    Ok(true)
}

fn backfill_track_distinct(
    scratch: &mut SequenceScratch,
    id_index: usize,
    seq_index: usize,
    msg_idx: usize,
    group_id: u32,
) -> Result<(), RecordDiscoveryError> {
    let groups = scratch
        .id_cache
        .get(id_index)
        .and_then(Option::as_ref)
        .map(|c| c.groups.as_slice())
        .unwrap_or_default();
    let vals = scratch
        .seq_cache
        .get(seq_index)
        .and_then(Option::as_ref)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for prev_idx in 0..msg_idx {
        if groups.get(prev_idx) == Some(&group_id)
            && let Some(Some(prev_val)) = vals.get(prev_idx)
        {
            scratch
                .distinct_values
                .try_reserve(1)
                .map_err(|_| allocation_error())?;
            scratch.distinct_values.insert((group_id, *prev_val));
        }
    }
    Ok(())
}

fn summarize_sequence_tracks(tracks: &[SequenceTrack], active: &[u32]) -> SequenceEvidenceCheck {
    let mut evidence = SequenceEvidence {
        capture_order_violations: 0,
        ordinal_span_holes: 0,
    };
    let mut has_varying_group = false;
    for &id in active {
        let Some(track) = tracks.get(id as usize) else {
            continue;
        };
        has_varying_group |= track.varies;
        evidence.capture_order_violations = evidence
            .capture_order_violations
            .saturating_add(track.capture_order_violations);
        let ordinal_span = u128::from(track.maximum)
            .saturating_sub(u128::from(track.minimum))
            .saturating_add(1);
        let distinct_count = u128::try_from(track.distinct_count).unwrap_or(u128::MAX);
        evidence.ordinal_span_holes = evidence
            .ordinal_span_holes
            .saturating_add(ordinal_span.saturating_sub(distinct_count));
    }
    if has_varying_group {
        SequenceEvidenceCheck::Supported(evidence)
    } else {
        SequenceEvidenceCheck::Unsupported
    }
}

const fn fields_overlap(left: ByteField, right: ByteField) -> bool {
    let left_end = left.offset.saturating_add(left.width);
    let right_end = right.offset.saturating_add(right.width);
    left.offset < right_end && right.offset < left_end
}
