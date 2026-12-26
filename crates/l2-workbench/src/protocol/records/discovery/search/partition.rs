use super::super::super::{
    ParsedRecord, RecordError, RecordInput, RecordLimits, RecordParseReport, RecordSchema,
    RecordWorkBudget,
};
use super::super::error::RecordDiscoveryError;
use super::super::model::RecordDiscoveryPartition;

pub(super) enum CandidateEvaluation {
    WorkLimit,
    ResourceLimited {
        stop_search: bool,
    },
    Falsified {
        partition: RecordDiscoveryPartition,
        message_index: usize,
        error: RecordError,
    },
    Survives {
        training_record_count: usize,
        held_out_record_count: usize,
        parsed_reports: Option<(Vec<RecordParseReport>, Vec<RecordParseReport>)>,
    },
}

pub(super) fn evaluate_candidate(
    schema: &RecordSchema,
    training_inputs: &[&RecordInput<'_>],
    held_out_inputs: &[&RecordInput<'_>],
    record_limits: RecordLimits,
    capture_reports: bool,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<CandidateEvaluation, RecordDiscoveryError> {
    let mut totals = ParseTotals::default();
    let training = match evaluate_partition(
        schema,
        training_inputs,
        RecordDiscoveryPartition::Training,
        record_limits,
        capture_reports,
        &mut totals,
        work,
    )? {
        PartitionEvaluation::Complete(partition) => partition,
        PartitionEvaluation::Rejected(evaluation) => return Ok(evaluation),
    };
    let held_out = match evaluate_partition(
        schema,
        held_out_inputs,
        RecordDiscoveryPartition::HeldOut,
        record_limits,
        capture_reports,
        &mut totals,
        work,
    )? {
        PartitionEvaluation::Complete(partition) => partition,
        PartitionEvaluation::Rejected(evaluation) => return Ok(evaluation),
    };
    Ok(CandidateEvaluation::Survives {
        training_record_count: training.record_count,
        held_out_record_count: held_out.record_count,
        parsed_reports: capture_reports.then_some((training.reports, held_out.reports)),
    })
}

#[derive(Default)]
struct ParseTotals {
    record_count: usize,
    metadata_bytes: usize,
}

struct ParsedPartition {
    record_count: usize,
    reports: Vec<RecordParseReport>,
}

enum PartitionEvaluation {
    Complete(ParsedPartition),
    Rejected(CandidateEvaluation),
}

fn evaluate_partition(
    schema: &RecordSchema,
    inputs: &[&RecordInput<'_>],
    partition: RecordDiscoveryPartition,
    record_limits: RecordLimits,
    capture_reports: bool,
    totals: &mut ParseTotals,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<PartitionEvaluation, RecordDiscoveryError> {
    let mut record_count = 0_usize;
    let mut reports = Vec::new();
    for (message_index, input) in inputs.iter().enumerate() {
        if capture_reports && reports.try_reserve(1).is_err() {
            return Ok(PartitionEvaluation::Rejected(
                CandidateEvaluation::ResourceLimited { stop_search: true },
            ));
        }
        let parsed = parse_input(input, schema, record_limits, work);
        match parsed {
            Ok(report) => {
                let count = add_parse_totals(
                    &report,
                    &mut totals.record_count,
                    &mut totals.metadata_bytes,
                    record_limits,
                )?;
                record_count = record_count
                    .checked_add(count)
                    .ok_or(RecordDiscoveryError::InvalidLimits)?;
                if capture_reports {
                    reports.push(report);
                }
            }
            Err(error) => {
                if matches!(&error, RecordError::WorkLimitExceeded { .. }) {
                    return Ok(PartitionEvaluation::Rejected(
                        CandidateEvaluation::WorkLimit,
                    ));
                }
                if parser_resource_limit(&error) {
                    return Ok(PartitionEvaluation::Rejected(
                        CandidateEvaluation::ResourceLimited {
                            stop_search: matches!(&error, RecordError::AllocationFailed),
                        },
                    ));
                }
                return Ok(PartitionEvaluation::Rejected(
                    CandidateEvaluation::Falsified {
                        partition,
                        message_index,
                        error,
                    },
                ));
            }
        }
    }
    Ok(PartitionEvaluation::Complete(ParsedPartition {
        record_count,
        reports,
    }))
}

const fn parser_resource_limit(error: &RecordError) -> bool {
    matches!(
        error,
        RecordError::InputTooLarge { .. }
            | RecordError::TooManyRecords { .. }
            | RecordError::ReportTooLarge { .. }
            | RecordError::AllocationFailed
    )
}

fn parse_input(
    input: &RecordInput<'_>,
    schema: &RecordSchema,
    limits: RecordLimits,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<RecordParseReport, RecordError> {
    work.as_deref_mut().map_or_else(
        || input.parse(schema, limits),
        |work| input.parse_with_work(schema, limits, work),
    )
}

fn add_parse_totals(
    report: &RecordParseReport,
    total_record_count: &mut usize,
    total_metadata_bytes: &mut usize,
    limits: RecordLimits,
) -> Result<usize, RecordDiscoveryError> {
    let message_record_count = report.records().len();
    *total_record_count = total_record_count.checked_add(message_record_count).ok_or(
        RecordDiscoveryError::RecordOperation(RecordError::TooManyRecords {
            count: u64::MAX,
            maximum: limits.max_records,
        }),
    )?;
    if *total_record_count > limits.max_records {
        return Err(RecordDiscoveryError::RecordOperation(
            RecordError::TooManyRecords {
                count: u64::try_from(*total_record_count).unwrap_or(u64::MAX),
                maximum: limits.max_records,
            },
        ));
    }

    for record in report.records() {
        let record_metadata_bytes = std::mem::size_of::<ParsedRecord>()
            .checked_add(record.identifier.len())
            .ok_or(RecordDiscoveryError::RecordOperation(
                RecordError::ReportTooLarge {
                    bytes: usize::MAX,
                    maximum: limits.max_report_bytes,
                },
            ))?;
        *total_metadata_bytes = total_metadata_bytes
            .checked_add(record_metadata_bytes)
            .ok_or(RecordDiscoveryError::RecordOperation(
                RecordError::ReportTooLarge {
                    bytes: usize::MAX,
                    maximum: limits.max_report_bytes,
                },
            ))?;
        if *total_metadata_bytes > limits.max_report_bytes {
            return Err(RecordDiscoveryError::RecordOperation(
                RecordError::ReportTooLarge {
                    bytes: *total_metadata_bytes,
                    maximum: limits.max_report_bytes,
                },
            ));
        }
    }
    Ok(message_record_count)
}
