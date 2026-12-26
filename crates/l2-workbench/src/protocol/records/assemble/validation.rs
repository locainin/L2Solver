use super::super::{
    ParsedRecord, RecordAssemblyInput, RecordError, RecordLimits, RecordParseReport, RecordSchema,
    model::parsed_record_metadata_bytes,
};
use super::budget::{AssemblyPlanBudget, RecordMetadataInput, checkpoint_plan_budget};
use crate::sha256;

pub(super) fn validate_inputs(
    inputs: &[RecordAssemblyInput<'_>],
    limits: RecordLimits,
) -> Result<(usize, u64, Option<u64>, usize), RecordError> {
    let mut input_length = 0_usize;
    let mut record_count = 0_usize;
    let mut report_bytes = 0_usize;
    let mut common_schema = None;
    for input in inputs {
        validate_report(input.bytes, input.report, input.input_sha256, limits)?;
        input_length =
            input_length
                .checked_add(input.bytes.len())
                .ok_or(RecordError::InputTooLarge {
                    length: usize::MAX,
                    maximum: limits.max_input_bytes,
                })?;
        if input_length > limits.max_input_bytes {
            return Err(RecordError::InputTooLarge {
                length: input_length,
                maximum: limits.max_input_bytes,
            });
        }
        record_count = record_count.checked_add(input.report.records.len()).ok_or(
            RecordError::TooManyRecords {
                count: u64::MAX,
                maximum: limits.max_records,
            },
        )?;
        if record_count > limits.max_records {
            return Err(RecordError::TooManyRecords {
                count: u64::try_from(record_count).unwrap_or(u64::MAX),
                maximum: limits.max_records,
            });
        }
        report_bytes = report_bytes
            .checked_add(input.report.metadata_bytes())
            .ok_or(RecordError::ReportTooLarge {
                bytes: usize::MAX,
                maximum: limits.max_report_bytes,
            })?;
        if report_bytes > limits.max_report_bytes {
            return Err(RecordError::ReportTooLarge {
                bytes: report_bytes,
                maximum: limits.max_report_bytes,
            });
        }
        // Count sources may differ, but every record field must use one common layout
        if let Some(expected_schema) = common_schema {
            if !same_record_layout(expected_schema, &input.report.schema) {
                return Err(RecordError::InvalidReport);
            }
        } else {
            common_schema = Some(&input.report.schema);
        }
    }
    let sequence_base = common_schema.map_or(0, |schema| schema.sequence_base);
    let terminal_sequence = common_schema.and_then(|schema| schema.terminal_sequence);
    Ok((input_length, sequence_base, terminal_sequence, report_bytes))
}

pub(super) fn validate_metadata_inputs(
    inputs: &[RecordMetadataInput<'_>],
    limits: RecordLimits,
    mut plan_budget: Option<&mut AssemblyPlanBudget>,
) -> Result<(usize, usize), RecordError> {
    let mut input_length = 0_usize;
    let mut record_count = 0_usize;
    let mut report_bytes = 0_usize;
    for (expected_input_index, input) in inputs.iter().enumerate() {
        if let Some(budget) = plan_budget.as_deref_mut() {
            budget.checkpoint(std::mem::size_of::<RecordMetadataInput<'_>>())?;
        }
        if input.input_index != expected_input_index {
            return Err(RecordError::InvalidReport);
        }
        if input.input_length > limits.max_input_bytes {
            return Err(RecordError::InputTooLarge {
                length: input.input_length,
                maximum: limits.max_input_bytes,
            });
        }
        input_length =
            input_length
                .checked_add(input.input_length)
                .ok_or(RecordError::InputTooLarge {
                    length: usize::MAX,
                    maximum: limits.max_input_bytes,
                })?;
        if input_length > limits.max_input_bytes {
            return Err(RecordError::InputTooLarge {
                length: input_length,
                maximum: limits.max_input_bytes,
            });
        }
        record_count =
            record_count
                .checked_add(input.records.len())
                .ok_or(RecordError::TooManyRecords {
                    count: u64::MAX,
                    maximum: limits.max_records,
                })?;
        if record_count > limits.max_records {
            return Err(RecordError::TooManyRecords {
                count: u64::try_from(record_count).unwrap_or(u64::MAX),
                maximum: limits.max_records,
            });
        }
        let metadata_bytes = parsed_record_metadata_bytes(input.records);
        if let Some(budget) = plan_budget.as_deref_mut() {
            budget.charge_workspace(metadata_bytes)?;
        }
        report_bytes =
            report_bytes
                .checked_add(metadata_bytes)
                .ok_or(RecordError::ReportTooLarge {
                    bytes: usize::MAX,
                    maximum: limits.max_report_bytes,
                })?;
        if report_bytes > limits.max_report_bytes {
            return Err(RecordError::ReportTooLarge {
                bytes: report_bytes,
                maximum: limits.max_report_bytes,
            });
        }
        validate_record_ranges(input.input_length, input.records, limits, &mut plan_budget)?;
    }
    Ok((input_length, report_bytes))
}

fn validate_record_ranges(
    input_length: usize,
    records: &[ParsedRecord],
    limits: RecordLimits,
    plan_budget: &mut Option<&mut AssemblyPlanBudget<'_>>,
) -> Result<(), RecordError> {
    for (expected_index, record) in records.iter().enumerate() {
        checkpoint_plan_budget(plan_budget, std::mem::size_of::<ParsedRecord>())?;
        if !is_valid_record(record, expected_index, input_length, limits) {
            return Err(RecordError::InvalidReport);
        }
    }
    Ok(())
}

const fn is_valid_record(
    record: &ParsedRecord,
    expected_index: usize,
    input_length: usize,
    limits: RecordLimits,
) -> bool {
    record.index == expected_index
        && record.record.start <= record.payload.start
        && record.payload.start <= record.payload.end
        && record.payload.end == record.record.end
        && record.record.end <= input_length
        && !record.identifier.is_empty()
        && record.identifier.len() <= limits.max_identifier_bytes
}

fn same_record_layout(left: &RecordSchema, right: &RecordSchema) -> bool {
    left.records_offset == right.records_offset
        && left.identifier == right.identifier
        && left.sequence == right.sequence
        && left.length == right.length
        && left.data_offset == right.data_offset
        && left.length_meaning == right.length_meaning
        && left.sequence_base == right.sequence_base
        && left.terminal_sequence == right.terminal_sequence
}

fn validate_report(
    bytes: &[u8],
    parsed: &RecordParseReport,
    trusted_input_sha256: Option<&str>,
    limits: RecordLimits,
) -> Result<(), RecordError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(RecordError::InputTooLarge {
            length: bytes.len(),
            maximum: limits.max_input_bytes,
        });
    }
    if bytes.len() != parsed.input_length {
        return Err(RecordError::InvalidReport);
    }
    let digest_matches = trusted_input_sha256.map_or_else(
        || sha256(bytes) == parsed.input_sha256,
        |trusted_digest| trusted_digest == parsed.input_sha256,
    );
    if !digest_matches {
        return Err(RecordError::InvalidReport);
    }
    if parsed.records.len() > limits.max_records {
        return Err(RecordError::TooManyRecords {
            count: u64::try_from(parsed.records.len()).unwrap_or(u64::MAX),
            maximum: limits.max_records,
        });
    }
    for (expected_index, record) in parsed.records.iter().enumerate() {
        if !is_valid_record(record, expected_index, bytes.len(), limits) {
            return Err(RecordError::InvalidReport);
        }
    }
    Ok(())
}
