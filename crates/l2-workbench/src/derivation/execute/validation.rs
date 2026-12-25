use super::error::DerivationError;
use crate::derivation::{
    Constraint, DerivationLimits, DerivationReport, OperandRef, Operation, Recipe, StepReport,
    operands,
};

pub(super) const fn supports_admission(recipe: &Recipe) -> bool {
    if !recipe.constraints.is_empty() {
        return false;
    }
    let ([decoder] | [Operation::Slice { .. }, decoder]) = recipe.steps.as_slice() else {
        return false;
    };
    matches!(
        decoder,
        Operation::HexDecode {}
            | Operation::Base64Decode { .. }
            | Operation::GzipDecompress {}
            | Operation::ZlibDecompress {}
            | Operation::XorRepeat { .. }
    )
}

pub(super) fn validate_plain_request(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<(), DerivationError> {
    if let Some(location) = operands::first_selected_input_reference(recipe) {
        return Err(DerivationError::SelectedInputRequired { location });
    }
    if let Some(location) = operands::first_external_reference(recipe) {
        return Err(DerivationError::EvidenceCaseRequired { location });
    }
    validate_request(input, recipe, limits)
}

pub(super) fn validate_request(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<(), DerivationError> {
    if limits.max_input_bytes == 0
        || limits.max_output_bytes == 0
        || limits.max_intermediate_bytes == 0
        || limits.max_work_bytes == 0
        || limits.max_steps == 0
        || limits.max_constraints == 0
        || limits.max_recipe_parameter_bytes == 0
    {
        return Err(DerivationError::InvalidLimits);
    }
    if input.len() > limits.max_input_bytes {
        return Err(DerivationError::InputTooLong {
            length: input.len(),
            limit: limits.max_input_bytes,
        });
    }
    validate_recipe_identity_with_limits(recipe, limits)
}

pub fn validate_recipe_identity(recipe: &Recipe) -> Result<(), DerivationError> {
    validate_recipe_identity_with_limits(recipe, DerivationLimits::default())
}

fn validate_recipe_identity_with_limits(
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<(), DerivationError> {
    if recipe.steps.len() > limits.max_steps {
        return Err(DerivationError::TooManySteps {
            count: recipe.steps.len(),
            limit: limits.max_steps,
        });
    }
    if recipe.constraints.len() > limits.max_constraints {
        return Err(DerivationError::TooManyConstraints {
            count: recipe.constraints.len(),
            limit: limits.max_constraints,
        });
    }
    validate_recipe_parameter_size(&recipe.steps, &recipe.constraints, limits)?;
    Ok(())
}

pub(in crate::derivation) fn validate_constraint_parameter_size(
    constraints: &[Constraint],
) -> Result<(), DerivationError> {
    validate_recipe_parameter_size(&[], constraints, DerivationLimits::default())
}

pub(super) fn metadata_bound(recipe: &Recipe) -> Result<u64, DerivationError> {
    // A digest has 64 hex bytes, with extra room for string formatting growth
    const DIGEST_ALLOCATION_BYTES: usize = 256;
    let steps = recipe.steps.len();
    // Two hashes remain per step, with three more live during replacement
    let digest_bytes = steps
        .checked_mul(2)
        .and_then(|count| count.checked_add(3))
        .and_then(|count| count.checked_mul(DIGEST_ALLOCATION_BYTES));
    // Reserve extra room for Vec capacity beyond the requested report count
    let report_bytes = steps
        .checked_mul(std::mem::size_of::<StepReport>())
        .and_then(|bytes| bytes.checked_mul(2));
    // Each step report clones its operation, including any XOR key bytes
    let key_bytes = recipe.steps.iter().try_fold(0_usize, |total, operation| {
        let length = match operation {
            Operation::XorRepeat { key, .. } => key.len(),
            _ => 0,
        };
        total.checked_add(length)
    });
    digest_bytes
        .and_then(|digest| report_bytes.and_then(|reports| digest.checked_add(reports)))
        .and_then(|total| key_bytes.and_then(|keys| total.checked_add(keys)))
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or(DerivationError::AllocationFailed)
}

pub(super) fn report_metadata_bytes(report: &DerivationReport) -> Result<u64, DerivationError> {
    let mut bytes = report
        .steps
        .capacity()
        .checked_mul(std::mem::size_of::<StepReport>())
        .and_then(|bytes| bytes.checked_add(report.input_sha256.capacity()))
        .and_then(|bytes| bytes.checked_add(report.output_sha256.capacity()))
        .ok_or(DerivationError::AllocationFailed)?;
    for step in &report.steps {
        bytes = bytes
            .checked_add(step.input_sha256.as_ref().map_or(0, String::capacity))
            .and_then(|bytes| {
                bytes.checked_add(step.output_sha256.as_ref().map_or(0, String::capacity))
            })
            .and_then(|bytes| match &step.operation {
                Operation::XorRepeat { key, .. } => bytes.checked_add(key.capacity()),
                _ => Some(bytes),
            })
            .ok_or(DerivationError::AllocationFailed)?;
    }
    u64::try_from(bytes).map_err(|_| DerivationError::AllocationFailed)
}

fn validate_recipe_parameter_size(
    steps: &[Operation],
    constraints: &[Constraint],
    limits: DerivationLimits,
) -> Result<(), DerivationError> {
    let mut parameter_bytes = 0_usize;
    // Bound the data cloned into step and constraint reports before allocating them
    for operation in steps {
        let operation_bytes = match operation {
            Operation::XorRepeat { key, .. } => key.len(),
            Operation::Sha256CounterXor { seed, .. } => {
                operand_parameter_length(seed, limits.max_recipe_parameter_bytes)?
            }
            Operation::AesGcmDecrypt {
                key,
                nonce,
                associated_data,
                ..
            } => checked_operand_sum(
                [key, nonce, associated_data],
                limits.max_recipe_parameter_bytes,
            )?,
            Operation::ScryptDerive { salt, .. } => {
                operand_parameter_length(salt, limits.max_recipe_parameter_bytes)?
            }
            Operation::Select { indices }
            | Operation::SelectBits { indices, .. }
            | Operation::Permute { indices } => indices
                .len()
                .checked_mul(std::mem::size_of::<usize>())
                .ok_or(DerivationError::RecipeParametersTooLarge {
                    limit: limits.max_recipe_parameter_bytes,
                })?,
            _ => 0,
        };
        parameter_bytes = checked_parameter_total(
            parameter_bytes,
            operation_bytes,
            limits.max_recipe_parameter_bytes,
        )?;
    }
    for constraint in constraints {
        let constraint_bytes = match constraint {
            Constraint::Prefix { bytes } => bytes.len(),
            Constraint::Sha256 { expected_hex } => expected_hex.len(),
            Constraint::AesGcm {
                key,
                nonce,
                associated_data,
            } => checked_operand_sum(
                [key, nonce, associated_data],
                limits.max_recipe_parameter_bytes,
            )?,
            _ => 0,
        };
        parameter_bytes = checked_parameter_total(
            parameter_bytes,
            constraint_bytes,
            limits.max_recipe_parameter_bytes,
        )?;
    }
    Ok(())
}

fn operand_parameter_length(operand: &OperandRef, limit: usize) -> Result<usize, DerivationError> {
    match operand {
        OperandRef::Literal(bytes) => Ok(bytes.as_bytes().len()),
        OperandRef::NodeRange { length, .. } | OperandRef::SelectedInputRange { length, .. } => {
            usize::try_from(*length)
                .map_err(|_| DerivationError::RecipeParametersTooLarge { limit })
        }
    }
}

fn checked_operand_sum(operands: [&OperandRef; 3], limit: usize) -> Result<usize, DerivationError> {
    operands.into_iter().try_fold(0_usize, |total, operand| {
        let length = operand_parameter_length(operand, limit)?;
        checked_parameter_total(total, length, limit)
    })
}

fn checked_parameter_total(
    total: usize,
    length: usize,
    limit: usize,
) -> Result<usize, DerivationError> {
    let total = total
        .checked_add(length)
        .ok_or(DerivationError::RecipeParametersTooLarge { limit })?;
    if total > limit {
        return Err(DerivationError::RecipeParametersTooLarge { limit });
    }
    Ok(total)
}
