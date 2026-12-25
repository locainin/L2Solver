use super::super::super::model::default_sequence_base;
use super::super::{RecordRange, allocation_error, try_charge_work};
use crate::protocol::{
    ByteField, ByteOrder, IntegerField, RecordCount, RecordDiscoveryError, RecordError,
    RecordInput, RecordLengthMeaning, RecordLimits, RecordSchema, RecordWorkBudget,
};

pub(super) fn layout_has_repeated_boundaries(ranges: &[RecordRange], message_count: usize) -> bool {
    if message_count == 0 || ranges.len() <= message_count {
        return false;
    }
    let mut next_message = 0_usize;
    for range in ranges {
        if range.message_index == next_message {
            continue;
        }
        if range.message_index != next_message + 1 {
            return false;
        }
        next_message = range.message_index;
    }
    next_message + 1 == message_count
}

pub(super) fn maximum_record_views(limits: RecordLimits) -> usize {
    // Reserve room for range storage, de-duplication, and the public cue report
    let bytes_per_view = std::mem::size_of::<RecordRange>().saturating_mul(4);
    let report_limit = limits.max_report_bytes / bytes_per_view.max(1);
    limits.max_records.min(report_limit)
}

pub(super) fn distribute_record_view_limit(
    maximum: usize,
    message_count: usize,
) -> Result<Vec<usize>, RecordDiscoveryError> {
    if message_count == 0 {
        return Err(RecordDiscoveryError::InvalidLimits);
    }
    let base = maximum / message_count;
    let remainder = maximum % message_count;
    let mut limits = Vec::new();
    limits
        .try_reserve_exact(message_count)
        .map_err(|_| allocation_error())?;
    for message_index in 0..message_count {
        limits.push(base + usize::from(message_index < remainder));
    }
    Ok(limits)
}

pub(super) enum LengthCheck {
    Mismatch,
    Incomplete,
    WorkLimit,
    Matched {
        ranges: Vec<RecordRange>,
        omitted: usize,
    },
}

pub(super) fn length_ranges(
    inputs: &[&RecordInput<'_>],
    field: IntegerField,
    meaning: RecordLengthMeaning,
    data_offset: usize,
    record_limits: RecordLimits,
    per_message_limits: &[usize],
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<LengthCheck, RecordDiscoveryError> {
    let probe_schema = RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset: 0,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: field,
        data_offset,
        length_meaning: meaning,
        sequence_base: default_sequence_base(),
        terminal_sequence: None,
    };
    let mut ranges = Vec::new();
    let mut omitted = 0_usize;
    for (message_index, input) in inputs.iter().enumerate() {
        let parsed_result = work.as_deref_mut().map_or_else(
            || input.parse(&probe_schema, record_limits),
            |work| input.parse_with_work(&probe_schema, record_limits, work),
        );
        let parsed = match parsed_result {
            Ok(parsed) => parsed,
            Err(RecordError::WorkLimitExceeded { .. }) => return Ok(LengthCheck::WorkLimit),
            Err(RecordError::TooManyRecords { .. } | RecordError::ReportTooLarge { .. }) => {
                return Ok(LengthCheck::Incomplete);
            }
            Err(RecordError::AllocationFailed) => {
                return Err(RecordDiscoveryError::RecordOperation(
                    RecordError::AllocationFailed,
                ));
            }
            Err(
                error @ (RecordError::InvalidLimits
                | RecordError::InputTooLarge { .. }
                | RecordError::IdentifierTooLarge { .. }
                | RecordError::InvalidSchema { .. }),
            ) => return Err(RecordDiscoveryError::RecordOperation(error)),
            Err(_) => return Ok(LengthCheck::Mismatch),
        };
        if parsed.records().is_empty() {
            return Ok(LengthCheck::Mismatch);
        }
        let message_limit = *per_message_limits
            .get(message_index)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let retained = parsed.records().len().min(message_limit);
        let range_storage = std::mem::size_of::<RecordRange>()
            .checked_mul(retained)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        if !try_charge_work(work, range_storage) {
            return Ok(LengthCheck::WorkLimit);
        }
        ranges
            .try_reserve(retained)
            .map_err(|_| allocation_error())?;
        for record in parsed.records().iter().take(retained) {
            ranges.push(RecordRange {
                message_index,
                start: record.record.start,
                end: record.record.end,
            });
        }
        omitted = omitted
            .checked_add(parsed.records().len().saturating_sub(retained))
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
    }
    Ok(LengthCheck::Matched { ranges, omitted })
}
