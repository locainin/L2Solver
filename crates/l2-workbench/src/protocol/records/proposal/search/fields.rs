use super::super::super::discovery::RecordDiscoveryError;
use super::super::super::{
    ByteField, IntegerField, RecordInput, RecordLengthMeaning, RecordWorkBudget,
};
use super::super::model::{INTEGER_WIDTHS, RecordSchemaProposalLimits};
use super::length_layouts::{LengthLayoutOrder, visit_length_layouts};
use super::types::{
    FieldDomains, LengthFieldMembership, LengthFields, SupportedLength, allocation_error,
    empty_length_fields, push, try_charge_work,
};
use crate::integer::decode_unsigned;
use crate::protocol::ByteOrder;
use std::collections::HashSet;
use std::ops::ControlFlow;

pub(super) fn candidate_field_domains(
    training_messages: &[&[u8]],
    limits: RecordSchemaProposalLimits,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<FieldDomains, RecordDiscoveryError> {
    let shortest_message = training_messages
        .iter()
        .map(|message| message.len())
        .min()
        .unwrap_or(0);
    let maximum_offset = limits
        .max_field_offset
        .min(shortest_message.saturating_sub(1));
    let (identifier_fields, byte_checks, omitted_byte_checks, byte_work_limit) =
        byte_field_candidates(
            training_messages,
            maximum_offset,
            shortest_message,
            limits.discovery.record_limits.max_identifier_bytes,
            limits.max_field_checks_per_domain,
            work,
        )?;
    let (integer_shapes, integer_checks, omitted_integer_checks, integer_work_limit) =
        integer_field_shapes(
            maximum_offset,
            shortest_message,
            limits.max_field_checks_per_domain,
            work,
        )?;
    Ok(FieldDomains {
        maximum_offset,
        identifiers: identifier_fields,
        integer_shapes,
        examined_byte_checks: byte_checks,
        omitted_byte_checks,
        examined_integer_checks: integer_checks,
        omitted_integer_checks,
        work_limit_reached: byte_work_limit || integer_work_limit,
    })
}

fn byte_field_candidates(
    messages: &[&[u8]],
    maximum_offset: usize,
    shortest_message: usize,
    maximum_width: usize,
    maximum_checks: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(Vec<ByteField>, usize, usize, bool), RecordDiscoveryError> {
    let total_checks = byte_shape_count(maximum_offset, shortest_message, maximum_width)?;
    let mut fields = Vec::new();
    let mut seen = HashSet::<&[u8]>::new();
    // Offsets are visited in increasing width order. A unique prefix proves
    // every longer identifier at that offset unique without reading those bytes
    let mut distinct = [false; crate::protocol::MAX_PROTOCOL_PREFIX_OFFSET + 1];
    let mut pruned = 0_usize;
    let mut checks = 0_usize;
    let mut work_limit_reached = false;
    let width_limit = maximum_width.min(shortest_message);
    let Some(maximum_diagonal) = maximum_offset.checked_add(width_limit.saturating_sub(1)) else {
        return Err(RecordDiscoveryError::InvalidLimits);
    };
    // Walk offset and width together so neither dimension can consume the whole budget
    'diagonals: for diagonal in 0..=maximum_diagonal {
        for offset in 0..=diagonal.min(maximum_offset) {
            let Some(width) = diagonal
                .checked_sub(offset)
                .and_then(|value| value.checked_add(1))
            else {
                return Err(RecordDiscoveryError::InvalidLimits);
            };
            if width > width_limit {
                continue;
            }
            if width > shortest_message.saturating_sub(offset) {
                continue;
            }
            if checks + pruned == total_checks {
                break 'diagonals;
            }
            if distinct.get(offset) == Some(&true) {
                continue;
            }
            if checks == maximum_checks {
                break 'diagonals;
            }
            let field = ByteField { offset, width };
            let Some(repeats) = field_repeats(messages, field, &mut seen, work)? else {
                work_limit_reached = true;
                break 'diagonals;
            };
            checks = checks
                .checked_add(1)
                .ok_or(RecordDiscoveryError::InvalidLimits)?;
            if repeats {
                if !try_charge_work(work, std::mem::size_of::<ByteField>()) {
                    work_limit_reached = true;
                    break 'diagonals;
                }
                push(&mut fields, field)?;
            } else if total_checks > maximum_checks
                && let Some(done) = distinct.get_mut(offset)
            {
                *done = true;
                pruned += width_limit.min(shortest_message - offset) - width;
            }
        }
    }
    Ok((
        fields,
        checks,
        total_checks.saturating_sub(checks + pruned),
        work_limit_reached,
    ))
}

fn integer_field_shapes(
    maximum_offset: usize,
    shortest_message: usize,
    maximum_checks: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(Vec<IntegerField>, usize, usize, bool), RecordDiscoveryError> {
    let total_checks = integer_shape_count(maximum_offset, shortest_message)?;
    let mut fields = Vec::new();
    let mut checks = 0_usize;
    let mut work_limit_reached = false;
    'offsets: for offset in 0..=maximum_offset {
        for width in INTEGER_WIDTHS {
            if width > shortest_message.saturating_sub(offset) {
                continue;
            }
            let orders = if width == 1 {
                &[ByteOrder::BigEndian][..]
            } else {
                &[ByteOrder::BigEndian, ByteOrder::LittleEndian][..]
            };
            for byte_order in orders {
                if checks == maximum_checks {
                    break 'offsets;
                }
                let field_work = std::mem::size_of::<IntegerField>()
                    .checked_add(std::mem::size_of::<usize>())
                    .ok_or(RecordDiscoveryError::InvalidLimits)?;
                if !try_charge_work(work, field_work) {
                    work_limit_reached = true;
                    break 'offsets;
                }
                checks = checks
                    .checked_add(1)
                    .ok_or(RecordDiscoveryError::InvalidLimits)?;
                push(
                    &mut fields,
                    IntegerField {
                        offset,
                        width,
                        byte_order: *byte_order,
                    },
                )?;
            }
        }
    }
    Ok((
        fields,
        checks,
        total_checks.saturating_sub(checks),
        work_limit_reached,
    ))
}

pub(super) fn varying_sequence_fields(
    messages: &[&[u8]],
    fields: &[IntegerField],
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<(Vec<IntegerField>, bool), RecordDiscoveryError> {
    let mut candidates = Vec::new();
    let mut work_limit_reached = false;
    for field in fields {
        let mut first = None;
        let mut varies = false;
        for message in messages {
            if !try_charge_work(work, field.width) {
                work_limit_reached = true;
                break;
            }
            let value = decode_field(message, *field).ok_or(RecordDiscoveryError::InvalidLimits)?;
            if first.is_some_and(|initial| initial != value) {
                varies = true;
                break;
            }
            first = Some(value);
        }
        if work_limit_reached {
            break;
        }
        if varies {
            if !try_charge_work(work, std::mem::size_of::<IntegerField>()) {
                work_limit_reached = true;
                break;
            }
            candidates.try_reserve(1).map_err(|_| allocation_error())?;
            candidates.push(*field);
        }
    }
    Ok((candidates, work_limit_reached))
}

pub(super) fn length_candidates(
    messages: &[&[u8]],
    _inputs: &[&RecordInput<'_>],
    fields: &[IntegerField],
    maximum_data_offset: usize,
    maximum_checks: usize,
    prioritized_offsets: &[usize],
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<LengthFields, RecordDiscoveryError> {
    let mut result = empty_length_fields();
    let mut seen = LengthFieldMembership::default();
    let (checks, total_checks, stopped) = visit_length_layouts(
        fields,
        maximum_data_offset,
        maximum_checks,
        prioritized_offsets,
        LengthLayoutOrder::GapFirst,
        &mut |field, data_offset, meaning| {
            match matches_length(messages, field, meaning, data_offset, work) {
                None => {
                    result.work_limit_reached = true;
                    return Ok(ControlFlow::Break(()));
                }
                Some(false) => return Ok(ControlFlow::Continue(())),
                Some(true) => {}
            }
            let retained_layout_bytes = std::mem::size_of::<SupportedLength>()
                .saturating_add(std::mem::size_of::<IntegerField>())
                .saturating_add(std::mem::size_of::<usize>())
                .saturating_add(std::mem::size_of::<RecordLengthMeaning>());
            if !try_charge_work(work, retained_layout_bytes) {
                result.work_limit_reached = true;
                return Ok(ControlFlow::Break(()));
            }
            result.retain_layout(
                &mut seen,
                SupportedLength {
                    field,
                    data_offset,
                    meaning,
                    layout_group: None,
                },
            )?;
            Ok(ControlFlow::Continue(()))
        },
    )?;
    result.examined_checks = checks;
    result.omitted_checks = total_checks
        .checked_sub(checks)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    result.work_limit_reached |= stopped;
    Ok(result)
}

fn matches_length(
    messages: &[&[u8]],
    field: IntegerField,
    meaning: RecordLengthMeaning,
    data_offset: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Option<bool> {
    let Some(field_end) = field.offset.checked_add(field.width) else {
        return Some(false);
    };
    for message in messages {
        if !try_charge_work(work, field.width) {
            return None;
        }
        let Some(value) = decode_field(message, field) else {
            return Some(false);
        };
        let expected = match meaning {
            RecordLengthMeaning::PayloadBytes => {
                let Some(payload_length) = message.len().checked_sub(data_offset) else {
                    return Some(false);
                };
                payload_length
            }
            RecordLengthMeaning::WholeRecord => message.len(),
            RecordLengthMeaning::BytesAfterLengthField => {
                let Some(remaining) = message.len().checked_sub(field_end) else {
                    return Some(false);
                };
                remaining
            }
        };
        if usize::try_from(value).ok() != Some(expected) {
            return Some(false);
        }
    }
    Some(true)
}

fn field_repeats<'bytes>(
    messages: &[&'bytes [u8]],
    field: ByteField,
    seen: &mut HashSet<&'bytes [u8]>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<Option<bool>, RecordDiscoveryError> {
    if !try_charge_work(
        work,
        std::mem::size_of::<&[u8]>().saturating_mul(messages.len()),
    ) {
        return Ok(None);
    }
    if field.width == 1 {
        return single_byte_field_repeats(messages, field.offset, work);
    }
    seen.clear();
    seen.try_reserve(messages.len())
        .map_err(|_| allocation_error())?;
    for message in messages {
        if !try_charge_work(work, field.width) {
            return Ok(None);
        }
        let end = field
            .offset
            .checked_add(field.width)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let Some(value) = message.get(field.offset..end) else {
            return Ok(Some(false));
        };
        if !seen.insert(value) {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

fn single_byte_field_repeats(
    messages: &[&[u8]],
    offset: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<Option<bool>, RecordDiscoveryError> {
    let mut seen_bytes = [0_u64; 4];
    for message in messages {
        if !try_charge_work(work, 1) {
            return Ok(None);
        }
        let _ = offset
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let Some(&byte) = message.get(offset) else {
            return Ok(Some(false));
        };
        let bit = 1_u64 << (byte & 63);
        let Some(bucket) = seen_bytes.get_mut(usize::from(byte >> 6)) else {
            return Ok(Some(false));
        };
        if (*bucket & bit) != 0 {
            return Ok(Some(true));
        }
        *bucket |= bit;
    }
    Ok(Some(false))
}

pub(super) fn decode_field(message: &[u8], field: IntegerField) -> Option<u64> {
    let end = field.offset.checked_add(field.width)?;
    decode_unsigned(
        message.get(field.offset..end)?,
        field.byte_order == ByteOrder::LittleEndian,
    )
}

fn byte_shape_count(
    maximum_offset: usize,
    shortest_message: usize,
    maximum_width: usize,
) -> Result<usize, RecordDiscoveryError> {
    let offset_count = maximum_offset
        .checked_add(1)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    let full_width_offsets = if maximum_width == 0 || shortest_message < maximum_width {
        0
    } else {
        offset_count.min(shortest_message - maximum_width + 1)
    };
    let full_checks = full_width_offsets
        .checked_mul(maximum_width)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    let remaining_offsets = offset_count.saturating_sub(full_width_offsets);
    let first_remaining = shortest_message.saturating_sub(full_width_offsets);
    let last_remaining = shortest_message.saturating_sub(offset_count.saturating_sub(1));
    let variable_checks = arithmetic_sum(first_remaining, last_remaining, remaining_offsets)?;
    full_checks
        .checked_add(variable_checks)
        .ok_or(RecordDiscoveryError::InvalidLimits)
}

fn integer_shape_count(
    maximum_offset: usize,
    shortest_message: usize,
) -> Result<usize, RecordDiscoveryError> {
    let offset_count = maximum_offset
        .checked_add(1)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    INTEGER_WIDTHS
        .into_iter()
        .try_fold(0_usize, |total, width| {
            let offsets = if shortest_message < width {
                0
            } else {
                offset_count.min(shortest_message - width + 1)
            };
            let orders = if width == 1 { 1 } else { 2 };
            total
                .checked_add(
                    offsets
                        .checked_mul(orders)
                        .ok_or(RecordDiscoveryError::InvalidLimits)?,
                )
                .ok_or(RecordDiscoveryError::InvalidLimits)
        })
}

fn arithmetic_sum(first: usize, last: usize, count: usize) -> Result<usize, RecordDiscoveryError> {
    if count == 0 {
        return Ok(0);
    }
    let endpoints = first
        .checked_add(last)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    let (left, right) = if count.is_multiple_of(2) {
        (count / 2, endpoints)
    } else if endpoints.is_multiple_of(2) {
        (count, endpoints / 2)
    } else {
        return Err(RecordDiscoveryError::InvalidLimits);
    };
    left.checked_mul(right)
        .ok_or(RecordDiscoveryError::InvalidLimits)
}
