use super::super::super::model::{
    RelationalAppliedOutput, RelationalByteRangeLocator, RelationalCoordinateBasis,
    RelationalLengthField, RelationalRecordSample, RelationalSessionCheck,
    RelationalTransformError, RelationalTransformLimits, RelationalTransformRule,
};
use super::super::input::{SelectorIndex, SessionGroup, group_sessions};
use super::failure::LocateFailure;
use crate::{integer::decode_unsigned, protocol::ByteOrder};

pub(super) type SessionCheckResult<T> =
    Result<Result<T, RelationalSessionCheck>, RelationalTransformError>;

pub(in crate::protocol::relational::search) struct LocatedPayload<'a> {
    pub(super) sample: u64,
    pub(super) sample_index: usize,
    pub(super) source_range: crate::protocol::ByteRange,
    pub(in crate::protocol::relational::search) bytes: &'a [u8],
}

// Include the matching index, payload vector, and failure receipts with collection slack
pub(in crate::protocol::relational::search) const fn saved_output_validation_record_bytes() -> usize
{
    2 * size_of::<LocatedPayload<'static>>() + 4 * size_of::<usize>() + 2 * size_of::<u64>()
}

pub(in crate::protocol::relational::search) struct LocatedSeed<'a> {
    pub(super) sample: u64,
    pub(super) sample_index: usize,
    pub(super) range: crate::protocol::ByteRange,
    pub(in crate::protocol::relational::search) bytes: &'a [u8],
}

pub(in crate::protocol::relational::search) struct SessionTransformInputs<'a> {
    pub(in crate::protocol::relational::search) seed: LocatedSeed<'a>,
    pub(in crate::protocol::relational::search) payloads: Vec<LocatedPayload<'a>>,
}

pub(super) fn reserve_exact<T>(
    values: &mut Vec<T>,
    len: usize,
) -> Result<(), RelationalTransformError> {
    values
        .try_reserve_exact(len)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

pub(super) fn validate_rule_coordinates(
    rule: &RelationalTransformRule,
) -> Result<(), RelationalTransformError> {
    if rule.seed_locator.coordinate_basis != RelationalCoordinateBasis::MessageStartV1 {
        return Err(RelationalTransformError::InvalidPlan(
            "seed locator coordinates must be message-relative",
        ));
    }
    if rule.payload_locator.coordinate_basis == RelationalCoordinateBasis::SeedRangeEndV1
        && (rule.payload_locator.direction != rule.seed_locator.direction
            || rule
                .seed_locator
                .value_length
                .is_none_or(|length| length == 0)
            || rule.seed_locator.declared_length.is_none())
    {
        return Err(RelationalTransformError::InvalidPlan(
            "seed-relative payload coordinates require the same direction and a declared fixed seed",
        ));
    }
    Ok(())
}

pub(super) const fn validate_replay_limits(
    limits: RelationalTransformLimits,
) -> Result<(), RelationalTransformError> {
    if limits.max_records_per_session == 0
        || limits.max_record_bytes == 0
        || limits.max_total_bytes == 0
        || limits.max_seed_bytes == 0
    {
        return Err(RelationalTransformError::InvalidPlan(
            "relational replay limits must be positive",
        ));
    }
    Ok(())
}

pub(super) fn one_session_group(
    samples: &[RelationalRecordSample<'_>],
    limits: RelationalTransformLimits,
) -> Result<SessionGroup, RelationalTransformError> {
    let mut groups = group_sessions(samples, limits, &mut || Ok(()))?;
    if groups.len() != 1 {
        return Err(RelationalTransformError::InvalidInput(
            "relational rule replay requires exactly one complete session",
        ));
    }
    groups.pop().ok_or(RelationalTransformError::InvalidInput(
        "relational session group is missing",
    ))
}

enum MatchedSamples<'a> {
    Slice(&'a [usize]),
    Single([usize; 1]),
    Owned(Vec<usize>),
}

impl MatchedSamples<'_> {
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Slice(slice) => slice,
            Self::Single(single) => single,
            Self::Owned(owned) => owned,
        }
    }
}

fn locate_seed<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> Result<Result<LocatedSeed<'a>, LocateFailure>, RelationalTransformError> {
    validate_rule_coordinates(rule)?;
    let seed_matches = locator_matches(samples, group, index, &rule.seed_locator)?;
    let matched = seed_matches.as_slice();
    if matched.len() != 1 {
        let seed_sample = matched
            .first()
            .and_then(|sample_index| samples.get(*sample_index))
            .map(|sample| sample.sample);
        return Ok(Err(LocateFailure::SeedMessageCount {
            seed_sample,
            observed: matched.len(),
        }));
    }
    let Some(&seed_index) = matched.first() else {
        return Err(RelationalTransformError::InvalidInput(
            "seed locator count changed during replay",
        ));
    };
    let seed_sample = samples
        .get(seed_index)
        .ok_or(RelationalTransformError::InvalidInput(
            "seed locator references a missing message",
        ))?;
    let Some(seed_length) = rule.seed_locator.value_length else {
        return Ok(Err(LocateFailure::MissingSeedLength {
            seed_sample: seed_sample.sample,
        }));
    };
    if seed_length > limits.max_seed_bytes {
        return Ok(Err(LocateFailure::SeedLengthExceedsLimit {
            seed_sample: seed_sample.sample,
            length: seed_length,
            limit: limits.max_seed_bytes,
        }));
    }
    if let Some(field) = rule.seed_locator.declared_length {
        let observed = declared_length_value(seed_sample.bytes, field);
        if observed != u64::try_from(seed_length).ok() {
            return Ok(Err(LocateFailure::SeedLengthMismatch {
                seed_sample: seed_sample.sample,
                expected: seed_length,
                observed,
            }));
        }
    }
    let Some(seed_end) = rule.seed_locator.value_offset.checked_add(seed_length) else {
        return Ok(Err(LocateFailure::SeedRangeOverflow {
            seed_sample: seed_sample.sample,
        }));
    };
    let Some(seed) = seed_sample
        .bytes
        .get(rule.seed_locator.value_offset..seed_end)
    else {
        return Ok(Err(LocateFailure::SeedRangeUnavailable {
            seed_sample: seed_sample.sample,
        }));
    };
    Ok(Ok(LocatedSeed {
        sample: seed_sample.sample,
        sample_index: seed_index,
        range: crate::protocol::ByteRange {
            start: rule.seed_locator.value_offset,
            end: seed_end,
        },
        bytes: seed,
    }))
}

pub(super) fn replay_seed<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> Result<LocatedSeed<'a>, RelationalTransformError> {
    match locate_seed(samples, group, None, rule, limits)? {
        Ok(seed) => Ok(seed),
        Err(failure) => Err(failure.into_contradiction()),
    }
}

fn locate_payloads<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    seed: &LocatedSeed<'_>,
) -> Result<Result<Vec<LocatedPayload<'a>>, LocateFailure>, RelationalTransformError> {
    let payload_matches = payload_locator_matches(samples, group, index, rule, seed)?;
    let matched = payload_matches.as_slice();
    if matched.is_empty() {
        return Ok(Err(LocateFailure::NoPayloadMessages {
            seed_sample: seed.sample,
        }));
    }
    let mut payloads = Vec::new();
    reserve_exact(&mut payloads, matched.len())?;
    let mut payload_length = 0_usize;
    for &sample_index in matched {
        let sample = samples
            .get(sample_index)
            .ok_or(RelationalTransformError::InvalidInput(
                "payload locator references a missing message",
            ))?;
        let Some(source_range) =
            payload_source_range(&rule.payload_locator, seed, sample.bytes.len())
        else {
            return Ok(Err(LocateFailure::PayloadRangeUnavailable {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
            }));
        };
        let Some(bytes) = sample
            .bytes
            .get(source_range.start..source_range.end)
            .filter(|range| !range.is_empty())
        else {
            return Ok(Err(LocateFailure::EmptyPayloadRange {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
            }));
        };
        payload_length = payload_length.checked_add(bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("located payload length overflowed"),
        )?;
        if payload_length > limits.max_total_bytes {
            return Ok(Err(LocateFailure::PayloadLengthExceedsLimit {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
                length: payload_length,
                limit: limits.max_total_bytes,
            }));
        }
        if rule.payload_locator.declared_length.is_some() {
            let expected = bytes.len();
            let observed =
                locator_declared_length_value(sample.bytes, &rule.payload_locator, seed.range.end);
            if observed != u64::try_from(expected).ok() {
                return Ok(Err(LocateFailure::PayloadLengthMismatch {
                    seed_sample: seed.sample,
                    payload_samples: payload_sample_ids(&payloads)?,
                    expected,
                    observed,
                }));
            }
        }
        payloads.push(LocatedPayload {
            sample: sample.sample,
            sample_index,
            source_range,
            bytes,
        });
    }
    Ok(Ok(payloads))
}

pub(super) fn replay_payloads<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    seed: &LocatedSeed<'_>,
) -> Result<Vec<LocatedPayload<'a>>, RelationalTransformError> {
    match locate_payloads(samples, group, None, rule, limits, seed)? {
        Ok(payloads) => Ok(payloads),
        Err(failure) => Err(failure.into_contradiction()),
    }
}

pub(super) fn prepare_session_inputs<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> SessionCheckResult<SessionTransformInputs<'a>> {
    let seed = match locate_seed(samples, group, index, rule, limits)? {
        Ok(seed) => seed,
        Err(failure) => return Ok(Err(failure.into_session_check(group))),
    };
    let payloads = match locate_payloads(samples, group, index, rule, limits, &seed)? {
        Ok(payloads) => payloads,
        Err(failure) => return Ok(Err(failure.into_session_check(group))),
    };
    Ok(Ok(SessionTransformInputs { seed, payloads }))
}

// Re-resolve the frozen locators before checking the saved transform
pub(in crate::protocol::relational::search) fn saved_output_inputs<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    output: &RelationalAppliedOutput,
) -> Result<Option<SessionTransformInputs<'a>>, RelationalTransformError> {
    let Ok(inputs) = prepare_session_inputs(samples, group, None, rule, limits)? else {
        return Ok(None);
    };
    let matches = inputs.seed.sample == output.seed_sample
        && inputs.payloads.len() == output.payload_mappings.len()
        && inputs
            .payloads
            .iter()
            .zip(&output.payload_mappings)
            .all(|(payload, mapping)| {
                payload.sample == mapping.sample && payload.source_range == mapping.source_range
            });
    Ok(matches.then_some(inputs))
}

pub(super) fn payload_sample_ids(
    payloads: &[LocatedPayload<'_>],
) -> Result<Vec<u64>, RelationalTransformError> {
    let mut samples = Vec::new();
    reserve_exact(&mut samples, payloads.len())?;
    samples.extend(payloads.iter().map(|payload| payload.sample));
    Ok(samples)
}

fn payload_locator_matches<'a>(
    samples: &[RelationalRecordSample<'_>],
    group: &SessionGroup,
    index: Option<&'a SelectorIndex>,
    rule: &RelationalTransformRule,
    seed: &LocatedSeed<'_>,
) -> Result<MatchedSamples<'a>, RelationalTransformError> {
    if rule.payload_locator.coordinate_basis == RelationalCoordinateBasis::MessageStartV1 {
        return locator_matches(samples, group, index, &rule.payload_locator);
    }

    let marker_start =
        offset_for_locator(&rule.payload_locator, seed.range.end, true).ok_or_else(|| {
            RelationalTransformError::RuleContradicted("locator coordinate overflowed".to_owned())
        })?;
    let matches = samples.get(seed.sample_index).is_some_and(|sample| {
        let direction_matches_payload = sample.context.direction == rule.payload_locator.direction;
        let same_seed_sample = sample.sample == seed.sample;
        let marker_matches = sample
            .bytes
            .get(marker_start..)
            .and_then(|tail| tail.get(..rule.payload_locator.marker.len()))
            == Some(rule.payload_locator.marker.as_slice());
        direction_matches_payload && same_seed_sample && marker_matches
    });
    if !matches {
        return Ok(MatchedSamples::Slice(&[]));
    }
    Ok(MatchedSamples::Single([seed.sample_index]))
}

fn resolve_coordinate_offset(
    basis: RelationalCoordinateBasis,
    offset: usize,
    seed_end: usize,
) -> Result<usize, RelationalTransformError> {
    let base = match basis {
        RelationalCoordinateBasis::MessageStartV1 => 0,
        RelationalCoordinateBasis::SeedRangeEndV1 => seed_end,
    };
    base.checked_add(offset).ok_or_else(|| {
        RelationalTransformError::RuleContradicted("locator coordinate overflowed".to_owned())
    })
}

fn payload_source_range(
    locator: &RelationalByteRangeLocator,
    seed: &LocatedSeed<'_>,
    sample_length: usize,
) -> Option<crate::protocol::ByteRange> {
    let start = offset_for_locator(locator, seed.range.end, false)?;
    let end = match locator.value_length {
        Some(length) => start.checked_add(length)?,
        None => sample_length,
    };
    (start < end).then_some(crate::protocol::ByteRange { start, end })
}

const fn offset_for_locator(
    locator: &RelationalByteRangeLocator,
    seed_end: usize,
    marker: bool,
) -> Option<usize> {
    let offset = if marker {
        locator.marker_offset
    } else {
        locator.value_offset
    };
    match locator.coordinate_basis {
        RelationalCoordinateBasis::MessageStartV1 => Some(offset),
        RelationalCoordinateBasis::SeedRangeEndV1 => seed_end.checked_add(offset),
    }
}

fn locator_declared_length_value(
    bytes: &[u8],
    locator: &RelationalByteRangeLocator,
    seed_end: usize,
) -> Option<u64> {
    let field = locator.declared_length?;
    let offset =
        resolve_coordinate_offset(locator.coordinate_basis, field.offset, seed_end).ok()?;
    declared_length_value(bytes, RelationalLengthField { offset, ..field })
}

fn declared_length_value(bytes: &[u8], field: RelationalLengthField) -> Option<u64> {
    let end = field.offset.checked_add(field.width.byte_length())?;
    decode_unsigned(
        bytes.get(field.offset..end)?,
        field.byte_order == ByteOrder::LittleEndian,
    )
}

fn locator_matches<'a>(
    samples: &[RelationalRecordSample<'_>],
    group: &SessionGroup,
    index: Option<&'a SelectorIndex>,
    locator: &RelationalByteRangeLocator,
) -> Result<MatchedSamples<'a>, RelationalTransformError> {
    if let Some(index) = index {
        return Ok(MatchedSamples::Slice(
            index
                .get_parts(locator.direction, locator.marker_offset, &locator.marker)
                .unwrap_or(&[]),
        ));
    }
    let mut retained = Vec::new();
    reserve_exact(&mut retained, group.sample_indices.len())?;
    for sample_index in &group.sample_indices {
        let matches = samples.get(*sample_index).is_some_and(|sample| {
            sample.context.direction == locator.direction
                && sample
                    .bytes
                    .get(locator.marker_offset..)
                    .and_then(|tail| tail.get(..locator.marker.len()))
                    == Some(locator.marker.as_slice())
        });
        if matches {
            retained.push(*sample_index);
        }
    }
    Ok(MatchedSamples::Owned(retained))
}
