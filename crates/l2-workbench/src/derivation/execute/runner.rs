use super::{
    error::{AdmittedDerivationError, DerivationError, EngineError},
    validation::{
        metadata_bound, report_metadata_bytes, supports_admission, validate_plain_request,
        validate_request,
    },
};
use crate::derivation::{
    DerivationLimits, DerivationReport, DerivationStatus, Operation, Recipe, StepFailure,
    StepReport, StepStatus, constraints,
    memory::{Admission, AdmissionError, Buffer, BufferError, Shared, Unrestricted},
    operands,
    transform::{self, TransformError},
};
use crate::evidence::Case;
use crate::job::MemoryLease;

/// Apply only the operations and checks listed in a bounded recipe
///
/// Step failures remain in the report, and later steps are marked as skipped
///
/// # Errors
/// Rejects input, step, constraint, or aggregate recipe parameter limits
pub fn run(input: &[u8], recipe: &Recipe) -> Result<DerivationReport, DerivationError> {
    run_with_limits(input, recipe, DerivationLimits::default())
}

/// Compact derivation outcome for speculative screening that never consumes step hashes
pub struct DerivationPreview {
    /// Final execution status of the recipe
    pub status: DerivationStatus,
    /// Decoded output bytes on completion
    pub output: Vec<u8>,
    /// Total logical work bytes charged by the recipe
    pub work_bytes: usize,
    /// Whether any step failed due to a resource/output/work/allocation ceiling
    pub resource_limited: bool,
}

/// Apply a recipe for speculative preview without computing unused step SHA-256 digests
///
/// Preserves the exact validation, operation work bounds, and step failure classification
/// of [`run_with_limits`] without hashing intermediate or final buffers
///
/// # Errors
/// Rejects invalid budgets or recipe sizes that cannot be represented within them
pub fn preview_with_limits(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<DerivationPreview, DerivationError> {
    validate_plain_request(input, recipe, limits)?;
    let mut owned: Option<Vec<u8>> = None;
    let mut intermediate_bytes = 0_usize;
    let mut work_bytes = 0_usize;
    let mut failed_step = None;
    let mut resource_limited = false;

    for (step_index, operation) in recipe.steps.iter().enumerate() {
        let current_slice: &[u8] = owned.as_deref().unwrap_or(input);
        let input_length = current_slice.len();
        let remaining_intermediate = limits.max_intermediate_bytes - intermediate_bytes;
        let remaining_work = limits.max_work_bytes - work_bytes;
        let reserved_work = match reserve_operation_work(input_length, operation, remaining_work) {
            Ok(reserved_work) => reserved_work,
            Err(charged_work) => {
                work_bytes += charged_work;
                failed_step = Some(step_index);
                resource_limited = true;
                break;
            }
        };
        let work_output_limit = remaining_work - reserved_work;
        let ordinary_output_limit = limits.max_output_bytes.min(remaining_intermediate);
        let work_limited_output = work_output_limit < ordinary_output_limit;
        let output_limit = ordinary_output_limit.min(work_output_limit);
        let budget = transform::OutputBudget {
            remaining_intermediate,
            max_output: output_limit,
            max_intermediate: limits.max_intermediate_bytes,
            max_key_bytes: limits.max_input_bytes,
        };
        match transform::apply(current_slice, operation, budget, &Unrestricted) {
            Ok(output) => {
                let output_length = output.bytes.len();
                intermediate_bytes += output_length;
                work_bytes += reserved_work + output_length;
                owned = Some(output.into_parts().0);
            }
            Err(TransformError::Step(StepFailure::OutputLimitExceeded { .. }, discarded))
                if work_limited_output =>
            {
                work_bytes += input_length + discarded;
                failed_step = Some(step_index);
                resource_limited = true;
                break;
            }
            Err(TransformError::Step(error, discarded)) => {
                work_bytes += reserved_work + discarded;
                failed_step = Some(step_index);
                resource_limited = matches!(
                    error,
                    StepFailure::OutputLimitExceeded { .. }
                        | StepFailure::IntermediateBudgetExceeded { .. }
                        | StepFailure::WorkBudgetExceeded { .. }
                        | StepFailure::AllocationFailed
                );
                break;
            }
            Err(TransformError::Admission(never)) => match never {},
        }
    }

    let output = if failed_step.is_none() {
        owned.unwrap_or_else(|| input.to_vec())
    } else {
        Vec::new()
    };
    Ok(DerivationPreview {
        status: failed_step.map_or(DerivationStatus::Completed, |step_index| {
            DerivationStatus::Failed { step_index }
        }),
        output,
        work_bytes,
        resource_limited,
    })
}

/// Apply a recipe under explicit checked input, output, work, and parameter budgets
///
/// # Errors
/// Rejects invalid budgets or recipe sizes that cannot be represented within them
pub fn run_with_limits(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<DerivationReport, DerivationError> {
    validate_plain_request(input, recipe, limits)?;
    run_unadmitted(input, recipe, limits)
}

/// Apply supported decoder recipes while the caller retains the output charge
///
/// The lease must outlive the returned report, including reports with a failed step
/// Errors leave the original lease unchanged after temporary buffers are dropped
/// Charges cover logical buffer capacities and bounded workspace, not allocator overhead or RSS
///
/// # Errors
/// Returns an error for invalid requests, unsupported recipes, or denied memory admission
pub fn run_with_memory(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
    memory: &mut MemoryLease,
) -> Result<DerivationReport, AdmittedDerivationError> {
    validate_plain_request(input, recipe, limits).map_err(AdmittedDerivationError::Derivation)?;
    if !supports_admission(recipe) {
        return Err(AdmittedDerivationError::UnsupportedOperation);
    }
    match run_validated(input, recipe, limits, Shared(memory)) {
        Ok(report) => Ok(report),
        Err(EngineError::Derivation(error)) => Err(AdmittedDerivationError::Derivation(error)),
        Err(EngineError::Admission(AdmissionError::Memory(error))) => {
            Err(AdmittedDerivationError::Memory(error))
        }
        Err(EngineError::Admission(AdmissionError::UnsupportedOperation)) => {
            Err(AdmittedDerivationError::UnsupportedOperation)
        }
    }
}

/// Apply a recipe after resolving retained node ranges from one evidence case
///
/// The returned reports keep each original reference and include the provider range hash
///
/// # Errors
/// Rejects invalid budgets, missing provider nodes or blobs, invalid byte ranges,
/// or recipe sizes that exceed the configured limits
pub fn run_with_case(
    input: &[u8],
    recipe: &Recipe,
    case: &Case,
    limits: DerivationLimits,
) -> Result<DerivationReport, DerivationError> {
    if operands::first_external_reference(recipe).is_none() {
        return run_with_limits(input, recipe, limits);
    }
    // Bound declared operand lengths before cloning the recipe or copying retained ranges
    validate_request(input, recipe, limits)?;
    let resolved = operands::resolve(recipe, case, None)?;
    Ok(retain_operand_provenance(
        run_unadmitted(input, &resolved.recipe, limits)?,
        recipe,
        resolved,
    ))
}

/// Apply a recipe to a selected retained node, resolving ranges relative to that node
///
/// This entry point binds selected-input ranges to the node's current retained blob
///
/// # Errors
/// Rejects missing input nodes or blobs, invalid budgets, unresolved operand nodes,
/// or recipe sizes that exceed the configured limits
pub fn run_with_selected_input(
    input_node_id: u64,
    recipe: &Recipe,
    case: &Case,
    limits: DerivationLimits,
) -> Result<DerivationReport, DerivationError> {
    let node = case
        .node(input_node_id)
        .ok_or(DerivationError::SelectedInputNodeMissing {
            node_id: input_node_id,
        })?;
    let blob_id = node
        .blob
        .as_deref()
        .ok_or(DerivationError::SelectedInputBlobMissing {
            node_id: input_node_id,
        })?;
    let input = case.blob(blob_id).map(|blob| blob.bytes.as_slice()).ok_or(
        DerivationError::SelectedInputBlobMissing {
            node_id: input_node_id,
        },
    )?;
    if operands::first_external_reference(recipe).is_none() {
        return run_with_limits(input, recipe, limits);
    }
    // Validate declared lengths before copying selected or external operand ranges
    validate_request(input, recipe, limits)?;
    let resolved = operands::resolve(recipe, case, Some(input_node_id))?;
    Ok(retain_operand_provenance(
        run_unadmitted(input, &resolved.recipe, limits)?,
        recipe,
        resolved,
    ))
}

fn run_unadmitted(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
) -> Result<DerivationReport, DerivationError> {
    match run_validated(input, recipe, limits, Unrestricted) {
        Ok(report) => Ok(report),
        Err(EngineError::Derivation(error)) => Err(error),
        Err(EngineError::Admission(never)) => match never {},
    }
}

fn run_validated<A: Admission>(
    input: &[u8],
    recipe: &Recipe,
    limits: DerivationLimits,
    admission: A,
) -> Result<DerivationReport, EngineError<A::Error>> {
    // The copied input stays charged before any hashing or report allocation
    let mut current =
        Buffer::with_capacity(input.len(), &admission).map_err(|error| match error {
            BufferError::Allocation => EngineError::Derivation(DerivationError::AllocationFailed),
            BufferError::Admission(error) => EngineError::Admission(error),
        })?;
    current.bytes.extend_from_slice(input);
    let metadata_bytes = if admission.is_active() {
        metadata_bound(recipe).map_err(EngineError::Derivation)?
    } else {
        0
    };
    let mut metadata = admission
        .reserve(metadata_bytes)
        .map_err(EngineError::Admission)?;
    let input_sha256 = crate::sha256(input);
    let execution = execute_steps(current, recipe, limits, input_sha256.clone(), &admission)?;

    let constraint_reports = constraints::evaluate(
        &recipe.constraints,
        &execution.output.bytes,
        &execution.output_sha256,
        execution.failed_step,
        limits.max_output_bytes,
    );
    let (output, lease) = execution.output.into_parts();
    let report = DerivationReport {
        status: execution
            .failed_step
            .map_or(DerivationStatus::Completed, |step_index| {
                DerivationStatus::Failed { step_index }
            }),
        input_length: input.len(),
        input_sha256,
        output,
        output_sha256: execution.output_sha256,
        steps: execution.steps,
        constraints: constraint_reports,
        intermediate_bytes: execution.intermediate_bytes,
        work_bytes: execution.work_bytes,
    };
    if admission.is_active() {
        let retained = report_metadata_bytes(&report).map_err(EngineError::Derivation)?;
        if retained > metadata_bytes {
            // Reconcile actual capacities while the report still owns its allocations
            admission
                .resize(&mut metadata, retained)
                .map_err(EngineError::Admission)?;
        }
    }
    // Transfer both charges only after the report owns their allocations
    admission.finish(lease, metadata);
    Ok(report)
}

fn retain_operand_provenance(
    mut report: DerivationReport,
    recipe: &Recipe,
    resolved: operands::ResolvedOperands,
) -> DerivationReport {
    for ((step, original_operation), operand_provenance) in report
        .steps
        .iter_mut()
        .zip(&recipe.steps)
        .zip(resolved.step_provenance)
    {
        step.operation = original_operation.clone();
        step.operand_provenance = operand_provenance;
    }
    for ((constraint, original_constraint), operand_provenance) in report
        .constraints
        .iter_mut()
        .zip(&recipe.constraints)
        .zip(resolved.constraint_provenance)
    {
        constraint.constraint = original_constraint.clone();
        constraint.operand_provenance = operand_provenance;
    }
    report
}

struct ExecutionResult<A: Admission> {
    output: Buffer<A>,
    output_sha256: String,
    steps: Vec<StepReport>,
    intermediate_bytes: usize,
    work_bytes: usize,
    failed_step: Option<usize>,
}

struct StepExecution<A: Admission> {
    output: Option<(Buffer<A>, String)>,
    report: StepReport,
    intermediate_bytes: usize,
    work_bytes: usize,
    failed: bool,
}

#[derive(Clone, Copy)]
struct StepBudget {
    remaining_intermediate: usize,
    remaining_work: usize,
    reserved_work: usize,
}

fn execute_steps<A: Admission>(
    mut current: Buffer<A>,
    recipe: &Recipe,
    limits: DerivationLimits,
    input_sha256: String,
    admission: &A,
) -> Result<ExecutionResult<A>, EngineError<A::Error>> {
    let mut current_sha256 = input_sha256;
    let mut intermediate_bytes = 0_usize;
    let mut work_bytes = 0_usize;
    let mut failed_step = None;
    let mut steps = Vec::new();
    steps
        .try_reserve_exact(recipe.steps.len())
        .map_err(|_| EngineError::Derivation(DerivationError::AllocationFailed))?;

    for (step_index, operation) in recipe.steps.iter().enumerate() {
        if let Some(after_step) = failed_step {
            steps.push(skipped_step(operation, after_step));
            continue;
        }
        let execution = execute_step(
            &current.bytes,
            &current_sha256,
            operation,
            limits,
            intermediate_bytes,
            work_bytes,
            admission,
        )?;
        if execution.failed {
            failed_step = Some(step_index);
        }
        if let Some((output, output_sha256)) = execution.output {
            current_sha256 = output_sha256;
            current = output;
        }
        intermediate_bytes += execution.intermediate_bytes;
        work_bytes += execution.work_bytes;
        steps.push(execution.report);
    }

    Ok(ExecutionResult {
        output: current,
        output_sha256: current_sha256,
        steps,
        intermediate_bytes,
        work_bytes,
        failed_step,
    })
}

fn execute_step<A: Admission>(
    input: &[u8],
    input_sha256: &str,
    operation: &Operation,
    limits: DerivationLimits,
    intermediate_bytes: usize,
    work_bytes: usize,
    admission: &A,
) -> Result<StepExecution<A>, EngineError<A::Error>> {
    let input_length = input.len();
    let remaining_intermediate = limits.max_intermediate_bytes - intermediate_bytes;
    let remaining_work = limits.max_work_bytes - work_bytes;
    let reserved_work = match reserve_operation_work(input_length, operation, remaining_work) {
        Ok(reserved_work) => reserved_work,
        Err(charged_work) => {
            return Ok(failed_step_execution(
                operation,
                input_length,
                input_sha256,
                StepFailure::WorkBudgetExceeded {
                    limit: limits.max_work_bytes,
                },
                charged_work,
            ));
        }
    };
    execute_reserved_step(
        input,
        input_sha256,
        operation,
        limits,
        StepBudget {
            remaining_intermediate,
            remaining_work,
            reserved_work,
        },
        admission,
    )
}

fn reserve_operation_work(
    input_length: usize,
    operation: &Operation,
    remaining_work: usize,
) -> Result<usize, usize> {
    if input_length > remaining_work {
        return Err(0);
    }
    let Some(operation_overhead) = transform::crypto_work_overhead(input_length, operation) else {
        return Err(input_length);
    };
    let Some(reserved_work) = input_length.checked_add(operation_overhead) else {
        return Err(input_length);
    };
    if reserved_work > remaining_work {
        return Err(input_length);
    }
    Ok(reserved_work)
}

fn execute_reserved_step<A: Admission>(
    input: &[u8],
    input_sha256: &str,
    operation: &Operation,
    limits: DerivationLimits,
    step_budget: StepBudget,
    admission: &A,
) -> Result<StepExecution<A>, EngineError<A::Error>> {
    let input_length = input.len();
    let work_output_limit = step_budget.remaining_work - step_budget.reserved_work;
    let ordinary_output_limit = limits
        .max_output_bytes
        .min(step_budget.remaining_intermediate);
    let work_limited_output = work_output_limit < ordinary_output_limit;
    let output_limit = ordinary_output_limit.min(work_output_limit);
    // Reserve input scanning before applying a decoder, then cap output by remaining work
    let budget = transform::OutputBudget {
        remaining_intermediate: step_budget.remaining_intermediate,
        max_output: output_limit,
        max_intermediate: limits.max_intermediate_bytes,
        max_key_bytes: limits.max_input_bytes,
    };
    match transform::apply(input, operation, budget, admission) {
        Ok(output) => {
            let output_length = output.bytes.len();
            let output_sha256 = crate::sha256(&output.bytes);
            Ok(StepExecution {
                report: StepReport {
                    operation: operation.clone(),
                    operand_provenance: Vec::new(),
                    input_length: Some(input_length),
                    input_sha256: Some(input_sha256.to_owned()),
                    output_length: Some(output_length),
                    output_sha256: Some(output_sha256.clone()),
                    status: StepStatus::Applied,
                },
                output: Some((output, output_sha256)),
                intermediate_bytes: output_length,
                work_bytes: step_budget.reserved_work + output_length,
                failed: false,
            })
        }
        Err(TransformError::Step(StepFailure::OutputLimitExceeded { .. }, discarded))
            if work_limited_output =>
        {
            Ok(failed_step_execution(
                operation,
                input_length,
                input_sha256,
                StepFailure::WorkBudgetExceeded {
                    limit: limits.max_work_bytes,
                },
                input_length + discarded,
            ))
        }
        // A trailer can fail after decoding the whole body. Charge those bytes
        // under the same work ceiling even when the output must be discarded
        Err(TransformError::Step(error, discarded)) => Ok(failed_step_execution(
            operation,
            input_length,
            input_sha256,
            error,
            step_budget.reserved_work + discarded,
        )),
        Err(TransformError::Admission(error)) => Err(EngineError::Admission(error)),
    }
}

fn failed_step_execution<A: Admission>(
    operation: &Operation,
    input_length: usize,
    input_sha256: &str,
    error: StepFailure,
    work_bytes: usize,
) -> StepExecution<A> {
    StepExecution {
        output: None,
        report: failed_step_report(operation, input_length, input_sha256.to_owned(), error),
        intermediate_bytes: 0,
        work_bytes,
        failed: true,
    }
}

fn failed_step_report(
    operation: &Operation,
    input_length: usize,
    input_sha256: String,
    error: StepFailure,
) -> StepReport {
    StepReport {
        operation: operation.clone(),
        operand_provenance: Vec::new(),
        input_length: Some(input_length),
        input_sha256: Some(input_sha256),
        output_length: None,
        output_sha256: None,
        status: StepStatus::Failed { error },
    }
}

fn skipped_step(operation: &Operation, after_step: usize) -> StepReport {
    StepReport {
        operation: operation.clone(),
        operand_provenance: Vec::new(),
        input_length: None,
        input_sha256: None,
        output_length: None,
        output_sha256: None,
        status: StepStatus::Skipped { after_step },
    }
}
