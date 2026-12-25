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
    let mut scratch = SequenceScratch::default();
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
            let evidence =
                match sequence_pair_evidence(messages, *identifier, *sequence, &mut scratch, work)?
                {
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

struct SequenceTrack {
    id: u32,
    first: u64,
    last: u64,
    minimum: u64,
    maximum: u64,
    varies: bool,
    capture_order_violations: usize,
    distinct_count: usize,
}

#[derive(Default)]
struct SequenceScratch<'bytes> {
    tracks: HashMap<&'bytes [u8], SequenceTrack>,
    distinct_values: HashSet<(u32, u64)>,
}

enum SequenceEvidenceCheck {
    Supported(SequenceEvidence),
    Unsupported,
    WorkLimit,
}

fn sequence_pair_evidence<'bytes>(
    messages: &[&'bytes [u8]],
    identifier: ByteField,
    sequence: IntegerField,
    scratch: &mut SequenceScratch<'bytes>,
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
    sequence_evidence(messages, identifier, sequence, scratch, work)
}

fn sequence_evidence<'bytes>(
    messages: &[&'bytes [u8]],
    identifier: ByteField,
    sequence: IntegerField,
    scratch: &mut SequenceScratch<'bytes>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<SequenceEvidenceCheck, RecordDiscoveryError> {
    scratch.tracks.clear();
    scratch.distinct_values.clear();
    if !try_charge_work(
        work,
        SEQUENCE_TRACK_WORK_BYTES.saturating_mul(messages.len()),
    ) {
        return Ok(SequenceEvidenceCheck::WorkLimit);
    }
    scratch
        .tracks
        .try_reserve(messages.len())
        .map_err(|_| allocation_error())?;
    for message in messages {
        if !try_charge_work(work, identifier.width.saturating_add(sequence.width)) {
            return Ok(SequenceEvidenceCheck::WorkLimit);
        }
        let id_end = identifier
            .offset
            .checked_add(identifier.width)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let Some(id) = message.get(identifier.offset..id_end) else {
            return Ok(SequenceEvidenceCheck::Unsupported);
        };
        let Some(value) = decode_field(message, sequence) else {
            return Ok(SequenceEvidenceCheck::Unsupported);
        };
        if !update_sequence_track(scratch, id, value, work)? {
            return Ok(SequenceEvidenceCheck::WorkLimit);
        }
    }
    Ok(summarize_sequence_tracks(&scratch.tracks))
}

fn update_sequence_track<'bytes>(
    scratch: &mut SequenceScratch<'bytes>,
    identifier: &'bytes [u8],
    value: u64,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<bool, RecordDiscoveryError> {
    if let Some(track) = scratch.tracks.get_mut(identifier) {
        if value < track.last {
            track.capture_order_violations = track.capture_order_violations.saturating_add(1);
        }
        track.varies |= value != track.first;
        track.last = value;
        track.minimum = track.minimum.min(value);
        track.maximum = track.maximum.max(value);
        if !try_charge_work(work, std::mem::size_of::<u64>()) {
            return Ok(false);
        }
        scratch
            .distinct_values
            .try_reserve(1)
            .map_err(|_| allocation_error())?;
        if scratch.distinct_values.insert((track.id, value)) {
            track.distinct_count = track.distinct_count.saturating_add(1);
        }
        return Ok(true);
    }
    if !try_charge_work(
        work,
        SEQUENCE_TRACK_WORK_BYTES
            .saturating_add(identifier.len())
            .saturating_add(std::mem::size_of::<u64>()),
    ) {
        return Ok(false);
    }
    let track_id =
        u32::try_from(scratch.tracks.len()).map_err(|_| RecordDiscoveryError::InvalidLimits)?;
    scratch
        .distinct_values
        .try_reserve(1)
        .map_err(|_| allocation_error())?;
    scratch.distinct_values.insert((track_id, value));
    scratch.tracks.insert(
        identifier,
        SequenceTrack {
            id: track_id,
            first: value,
            last: value,
            minimum: value,
            maximum: value,
            varies: false,
            capture_order_violations: 0,
            distinct_count: 1,
        },
    );
    Ok(true)
}

fn summarize_sequence_tracks(tracks: &HashMap<&[u8], SequenceTrack>) -> SequenceEvidenceCheck {
    let mut evidence = SequenceEvidence {
        capture_order_violations: 0,
        ordinal_span_holes: 0,
    };
    let mut has_varying_group = false;
    for track in tracks.values() {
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
