use super::super::super::model::{
    RelationalAppliedOutput, RelationalCounterReset, RelationalFalsification, RelationalFitStatus,
    RelationalOperationTemplate, RelationalOutputMapping, RelationalParserScope,
    RelationalSessionCheck, RelationalSha256CounterXor, RelationalTransformError,
    RelationalTransformRule,
};
use super::super::input::SessionGroup;
use super::locate::{LocatedPayload, reserve_exact};
use crate::{
    artifact::{ArtifactValidationOutcome, ArtifactValidator},
    derivation::{self, CounterWidth, StepFailure, StepStatus},
};

pub(super) struct TransformOutput {
    pub(super) output: Option<Vec<u8>>,
    pub(super) work_bytes: usize,
    pub(super) unresolved_on_budget: bool,
    pub(super) failure: Option<String>,
}

impl TransformOutput {
    fn failed(reason: &str) -> Self {
        Self {
            output: None,
            work_bytes: 0,
            unresolved_on_budget: false,
            failure: Some(reason.to_owned()),
        }
    }
}

struct TransformSliceOutcome {
    work_bytes: usize,
    failure: Option<StepFailure>,
}

pub(super) fn apply_transform(
    payloads: &[LocatedPayload<'_>],
    seed: &[u8],
    operation_template: RelationalOperationTemplate,
    reset: RelationalCounterReset,
    max_output_bytes: usize,
    work_limit: usize,
) -> Result<TransformOutput, RelationalTransformError> {
    let Some(total_length) = payloads.iter().try_fold(0_usize, |total, payload| {
        total.checked_add(payload.bytes.len())
    }) else {
        return Ok(TransformOutput::failed("payload length overflowed"));
    };
    if total_length > max_output_bytes {
        return Ok(TransformOutput::failed(
            "payload exceeds the configured output bound",
        ));
    }
    let mut output = Vec::new();
    reserve_exact(&mut output, total_length)?;
    for payload in payloads {
        output.extend_from_slice(payload.bytes);
    }
    let operation = operation_template.sha256_counter_xor();
    let outcome = match reset {
        RelationalCounterReset::Continuous => {
            let mut work_bytes = 0_usize;
            let failure = run_transform_step(
                output.as_mut_slice(),
                seed,
                operation,
                max_output_bytes,
                work_limit,
                &mut work_bytes,
            )?;
            TransformSliceOutcome {
                work_bytes,
                failure,
            }
        }
        RelationalCounterReset::PerRecord => run_transform_per_record(
            &mut output,
            payloads,
            seed,
            operation,
            max_output_bytes,
            work_limit,
        )?,
    };
    Ok(finish_transform_output(output, outcome))
}

fn finish_transform_output(output: Vec<u8>, outcome: TransformSliceOutcome) -> TransformOutput {
    if let Some(failure) = outcome.failure {
        let unresolved_on_budget = matches!(failure, StepFailure::WorkBudgetExceeded { .. });
        let reason = format!("{:?}", StepStatus::Failed { error: failure });
        return TransformOutput {
            output: None,
            work_bytes: outcome.work_bytes,
            unresolved_on_budget,
            failure: Some(reason),
        };
    }
    TransformOutput {
        output: Some(output),
        work_bytes: outcome.work_bytes,
        unresolved_on_budget: false,
        failure: None,
    }
}

fn run_transform_step(
    slice: &mut [u8],
    seed: &[u8],
    operation: RelationalSha256CounterXor,
    max_output_bytes: usize,
    work_limit: usize,
    work_bytes: &mut usize,
) -> Result<Option<StepFailure>, RelationalTransformError> {
    let outcome = derivation::run_sha256_counter_xor_in_place(
        slice,
        seed,
        operation.initial_counter,
        operation.counter_width,
        operation.counter_byte_order,
        operation.seed_order,
        max_output_bytes,
        work_limit.saturating_sub(*work_bytes),
    )?;
    *work_bytes =
        work_bytes
            .checked_add(outcome.work_bytes)
            .ok_or(RelationalTransformError::InvalidPlan(
                "relational transform work overflowed",
            ))?;
    Ok(outcome.failure)
}

fn run_transform_per_record(
    mut output: &mut [u8],
    payloads: &[LocatedPayload<'_>],
    seed: &[u8],
    operation: RelationalSha256CounterXor,
    max_output_bytes: usize,
    work_limit: usize,
) -> Result<TransformSliceOutcome, RelationalTransformError> {
    let mut work_bytes = 0_usize;
    for payload in payloads {
        let (segment, rest) = output.split_at_mut_checked(payload.bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("payload output buffer length mismatched"),
        )?;
        output = rest;
        if let Some(failure) = run_transform_step(
            segment,
            seed,
            operation,
            max_output_bytes,
            work_limit,
            &mut work_bytes,
        )? {
            return Ok(TransformSliceOutcome {
                work_bytes,
                failure: Some(failure),
            });
        }
    }
    Ok(TransformSliceOutcome {
        work_bytes,
        failure: None,
    })
}

pub(in crate::protocol::relational::search) fn transform_work_estimate(
    payloads: &[LocatedPayload<'_>],
    seed_length: usize,
    counter_width: CounterWidth,
    reset: RelationalCounterReset,
) -> Option<usize> {
    match reset {
        RelationalCounterReset::Continuous => {
            let total_length = payloads.iter().try_fold(0_usize, |total, payload| {
                total.checked_add(payload.bytes.len())
            })?;
            derivation::sha256_counter_xor_work(total_length, seed_length, counter_width)
        }
        RelationalCounterReset::PerRecord => payloads.iter().try_fold(0_usize, |total, payload| {
            total.checked_add(derivation::sha256_counter_xor_work(
                payload.bytes.len(),
                seed_length,
                counter_width,
            )?)
        }),
    }
}

pub(super) fn transformed_bytes(
    transformed: TransformOutput,
) -> Result<(Vec<u8>, usize), RelationalTransformError> {
    let TransformOutput {
        output,
        work_bytes,
        unresolved_on_budget,
        failure,
    } = transformed;
    output.map(|bytes| (bytes, work_bytes)).ok_or_else(|| {
        if unresolved_on_budget {
            RelationalTransformError::RuleWorkLimit
        } else {
            RelationalTransformError::RuleContradicted(
                failure.unwrap_or_else(|| "canonical transform produced no output".to_owned()),
            )
        }
    })
}

pub(super) fn applied_output(
    group: SessionGroup,
    seed_sample: u64,
    payloads: &[LocatedPayload<'_>],
    bytes: Vec<u8>,
    rule: &RelationalTransformRule,
    work_bytes: usize,
) -> Result<RelationalAppliedOutput, RelationalTransformError> {
    let payload_mappings = payload_output_mappings(payloads)?;
    validate_output_coverage(&payload_mappings, bytes.len())?;
    let parser_validation_deferred = rule.parser_scope == RelationalParserScope::AcrossSessions;
    if !parser_validation_deferred {
        match ArtifactValidator::default().validate_as(rule.parser_format, &bytes) {
            ArtifactValidationOutcome::Validated { range, .. }
                if range.offset == 0 && range.length == bytes.len() => {}
            outcome => {
                return Err(RelationalTransformError::RuleContradicted(format!(
                    "exact parser check failed: {outcome:?}"
                )));
            }
        }
    }
    Ok(RelationalAppliedOutput {
        session: group.id,
        session_order: group.session_order,
        seed_sample,
        payload_mappings,
        bytes,
        parser_validation_deferred,
        work_bytes,
    })
}

pub(super) fn payload_output_mappings(
    payloads: &[LocatedPayload<'_>],
) -> Result<Vec<RelationalOutputMapping>, RelationalTransformError> {
    let mut mappings = Vec::new();
    reserve_exact(&mut mappings, payloads.len())?;
    let mut start = 0_usize;
    for payload in payloads {
        let end = start.checked_add(payload.bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("transformed payload range overflowed"),
        )?;
        mappings.push(RelationalOutputMapping {
            sample: payload.sample,
            source_range: payload.source_range,
            output_range: crate::protocol::ByteRange { start, end },
        });
        start = end;
    }
    Ok(mappings)
}

pub(super) fn validate_output_coverage(
    mappings: &[RelationalOutputMapping],
    output_length: usize,
) -> Result<(), RelationalTransformError> {
    let mut next_output_start = 0_usize;
    for mapping in mappings {
        if mapping.output_range.start != next_output_start
            || mapping.output_range.end <= mapping.output_range.start
        {
            return Err(RelationalTransformError::InvalidInput(
                "relational output mappings do not cover the transformed bytes",
            ));
        }
        next_output_start = mapping.output_range.end;
    }
    if mappings.is_empty() || next_output_start != output_length {
        return Err(RelationalTransformError::InvalidInput(
            "relational output mappings do not cover the transformed bytes",
        ));
    }
    Ok(())
}

pub(super) fn captured_session_output(
    group: &SessionGroup,
    seed_sample: u64,
    payload_mappings: Vec<RelationalOutputMapping>,
    bytes: Vec<u8>,
    work_bytes: usize,
    parser_validation_deferred: bool,
) -> RelationalAppliedOutput {
    RelationalAppliedOutput {
        session: group.id.clone(),
        session_order: group.session_order,
        seed_sample,
        payload_mappings,
        bytes,
        parser_validation_deferred,
        work_bytes,
    }
}

pub(super) fn validate_session_output(
    group: &SessionGroup,
    seed_sample: u64,
    payload_samples: Vec<u64>,
    rule: &RelationalTransformRule,
    output: &[u8],
) -> (RelationalSessionCheck, bool) {
    let format = rule.parser_format;
    let (status, falsification) = match ArtifactValidator::default().validate_as(format, output) {
        ArtifactValidationOutcome::Validated { range, .. }
            if range.offset == 0 && range.length == output.len() =>
        {
            (RelationalFitStatus::ConstraintsSatisfied, None)
        }
        ArtifactValidationOutcome::Validated { range, .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserRangeMismatch {
                format,
                offset: range.offset,
                length: range.length,
            }),
        ),
        ArtifactValidationOutcome::BoundaryUnproven { .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::BoundaryUnproven { format }),
        ),
        ArtifactValidationOutcome::Rejected { reason, .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserRejected { format, reason }),
        ),
        ArtifactValidationOutcome::Omitted { reason, .. } => (
            RelationalFitStatus::UnresolvedOnBudget,
            Some(RelationalFalsification::ParserOmitted { format, reason }),
        ),
        ArtifactValidationOutcome::Unsupported { .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserUnsupported { format }),
        ),
    };
    let validated = status == RelationalFitStatus::ConstraintsSatisfied;
    (
        RelationalSessionCheck {
            session: group.id.clone(),
            seed_sample: Some(seed_sample),
            payload_samples,
            status,
            output_length: Some(output.len()),
            output_sha256: None,
            falsification,
        },
        validated,
    )
}
