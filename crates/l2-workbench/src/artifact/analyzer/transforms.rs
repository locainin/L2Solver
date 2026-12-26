//! Whole-object and region-scoped canonical transform proposals and execution

use super::{
    helpers::{complete_range, derivation_limits},
    memory,
    model::{
        AnalysisStage, AnalyzerError, ArtifactAnalysis, ArtifactOrigin,
        ArtifactRegionTransformReport,
    },
    omission::AnalysisOmission,
    queue::{AnalysisBudget, ArtifactContext, PendingArtifact, PendingArtifacts, push_omission},
    stages::charge_work_or_omit,
};
use crate::{
    artifact::{FileRange, origin_memory},
    derivation::{self, DerivationStatus},
    recovery::{
        proposals::{
            ProposalMemoryError, TransformProposal, TransformProposalBudget, propose_transforms,
            propose_transforms_with_memory, transform_proposal_scan_work_bound,
        },
        regions::{
            RegionCueOrigin, RegionMemoryError, TransformRegionLimits, propose_region_transforms,
            propose_region_transforms_with_memory, transform_region_scan_work_bound,
        },
    },
};

#[derive(Clone, Copy)]
struct TransformExecutionCandidate<'a> {
    proposal: &'a TransformProposal,
    input_range: FileRange,
    cue_origins: &'a [RegionCueOrigin],
}

// The derivation report drops before the charge that covers its buffers
struct AdmittedDerivation {
    report: derivation::DerivationReport,
    memory: memory::Charge,
}

pub(super) fn derive_candidates(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    if context.input_bytes.len() > context.limits.max_transform_input_bytes {
        push_omission(
            report,
            memory,
            AnalysisOmission::TransformInputLimit {
                artifact_index: context.index,
                length: context.input_bytes.len(),
                maximum: context.limits.max_transform_input_bytes,
            },
        )?;
        return Ok(());
    }
    if !charge_work_or_omit(
        budget,
        context.index,
        AnalysisStage::TransformProposal,
        transform_proposal_scan_work_bound(context.input_bytes.len()),
        report,
        memory,
    )? {
        return Ok(());
    }

    let proposal_budget = TransformProposalBudget {
        max_candidates: 7,
        max_reports: 7,
    };
    let mut proposal_memory = memory::sibling(memory, 0)?;
    let proposals = if let Some(lease) = &mut proposal_memory {
        propose_transforms_with_memory(context.input_bytes, proposal_budget, lease)
            .map_err(proposal_memory_error)?
    } else {
        propose_transforms(context.input_bytes, proposal_budget)
    };
    let candidates = proposals
        .proposals
        .iter()
        .map(|proposal| TransformExecutionCandidate {
            proposal,
            input_range: complete_range(context.input_bytes.len()),
            cue_origins: &[],
        });
    execute_transform_candidates(context, budget, report, found, candidates, memory)?;
    drop(proposals);
    drop(proposal_memory);
    derive_region_candidates(context, budget, report, found, memory)
}

fn derive_region_candidates(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    let region_limits = TransformRegionLimits::for_input(context.input_bytes.len());
    if !charge_work_or_omit(
        budget,
        context.index,
        AnalysisStage::TransformProposal,
        transform_region_scan_work_bound(region_limits),
        report,
        memory,
    )? {
        return Ok(());
    }

    let proposal_budget = TransformProposalBudget {
        max_candidates: 7,
        max_reports: 7,
    };
    let mut region_memory = memory::sibling(memory, 0)?;
    let region_report = if let Some(lease) = &mut region_memory {
        propose_region_transforms_with_memory(
            context.input_bytes,
            &[],
            region_limits,
            proposal_budget,
            lease,
        )
        .map_err(region_memory_error)?
    } else {
        propose_region_transforms(context.input_bytes, &[], region_limits, proposal_budget)
    };
    let candidates = region_report.regions.iter().flat_map(|region| {
        region
            .proposal_report
            .proposals
            .iter()
            .map(move |proposal| TransformExecutionCandidate {
                proposal,
                input_range: FileRange {
                    offset: region.range.start,
                    length: region.range.end - region.range.start,
                },
                cue_origins: &region.cue_origins,
            })
    });
    execute_transform_candidates(context, budget, report, found, candidates, memory)?;
    memory::reserve_one(&mut report.region_transform_reports, memory)?;
    report
        .region_transform_reports
        .push(ArtifactRegionTransformReport {
            artifact_index: context.index,
            report: region_report,
        });
    memory::absorb(memory, region_memory);
    Ok(())
}

const fn proposal_memory_error(error: ProposalMemoryError) -> AnalyzerError {
    match error {
        ProposalMemoryError::Memory(error) => AnalyzerError::Memory(error),
        ProposalMemoryError::Allocation => AnalyzerError::AllocationFailure,
    }
}

const fn region_memory_error(error: RegionMemoryError) -> AnalyzerError {
    match error {
        RegionMemoryError::Memory(error) => AnalyzerError::Memory(error),
        RegionMemoryError::Allocation => AnalyzerError::AllocationFailure,
    }
}

fn execute_transform_candidates<'a>(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    proposals: impl IntoIterator<Item = TransformExecutionCandidate<'a>>,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    for proposal in proposals {
        let operation = proposal
            .proposal
            .recipe
            .steps
            .last()
            .ok_or(AnalyzerError::AllocationFailure)?;
        if budget.work.remaining == 0 {
            push_omission(
                report,
                memory,
                AnalysisOmission::WorkLimit {
                    artifact_index: context.index,
                    stage: AnalysisStage::TransformExecution,
                    requested: 1,
                    remaining: 0,
                },
            )?;
            break;
        }
        let derivation_limits = derivation_limits(context.limits, budget.work.remaining);
        let mut result_memory = memory::sibling(memory, 0)?;
        let result = run_candidate_derivation(
            context.input_bytes,
            &proposal.proposal.recipe,
            derivation_limits,
            &mut result_memory,
        )?;
        match result {
            Ok(derivation) => {
                if !charge_work_or_omit(
                    budget,
                    context.index,
                    AnalysisStage::TransformExecution,
                    Some(derivation.work_bytes),
                    report,
                    memory,
                )? {
                    continue;
                }
                record_transform_result(
                    context,
                    proposal,
                    AdmittedDerivation {
                        report: derivation,
                        memory: result_memory,
                    },
                    report,
                    found,
                    memory,
                )?;
            }
            Err(error) => {
                let message = memory::format_message(format_args!("{error}"), memory)?;
                push_omission(
                    report,
                    memory,
                    AnalysisOmission::TransformFailed {
                        artifact_index: context.index,
                        operation: operation.clone(),
                        message,
                    },
                )?;
            }
        }
    }
    Ok(())
}

fn run_candidate_derivation(
    input: &[u8],
    recipe: &derivation::Recipe,
    limits: derivation::DerivationLimits,
    memory: &mut memory::Charge,
) -> Result<Result<derivation::DerivationReport, derivation::DerivationError>, AnalyzerError> {
    memory.as_mut().map_or_else(
        || Ok(derivation::run_with_limits(input, recipe, limits)),
        |lease| match derivation::run_with_memory(input, recipe, limits, lease) {
            Ok(result) => Ok(Ok(result)),
            Err(derivation::AdmittedDerivationError::Derivation(error)) => Ok(Err(error)),
            Err(derivation::AdmittedDerivationError::Memory(error)) => Err(error.into()),
            Err(derivation::AdmittedDerivationError::UnsupportedOperation) => {
                Err(AnalyzerError::UnsupportedMemoryOperation)
            }
        },
    )
}

fn record_transform_result(
    context: &ArtifactContext<'_>,
    proposal: TransformExecutionCandidate<'_>,
    mut result: AdmittedDerivation,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    let operation = proposal
        .proposal
        .recipe
        .steps
        .last()
        .ok_or(AnalyzerError::AllocationFailure)?;
    if result.report.status != DerivationStatus::Completed {
        let message = memory::format_message(
            format_args!(
                "canonical operation stopped at step {:?}",
                result.report.status
            ),
            memory,
        )?;
        push_omission(
            report,
            memory,
            AnalysisOmission::TransformFailed {
                artifact_index: context.index,
                operation: operation.clone(),
                message,
            },
        )?;
    } else if !result.report.output.is_empty() && result.report.output != context.input_bytes {
        // Move the output charge with its bytes before releasing derivation metadata
        let mut candidate_memory =
            memory::split(&mut result.memory, result.report.output.capacity())?;
        let output = std::mem::take(&mut result.report.output);
        let (cue_origins, cue_memory) = memory::copy_cues(proposal.cue_origins, memory)?;
        memory::absorb(&mut candidate_memory, cue_memory);
        let op_bytes =
            origin_memory::operation_bytes(operation).ok_or(AnalyzerError::AllocationFailure)?;
        // Charge cloned operation heap storage before creating the retained origin
        memory::grow(&mut candidate_memory, op_bytes)?;
        let origin = ArtifactOrigin::Transformation {
            parent_index: context.index,
            input_range: proposal.input_range,
            operation: operation.clone(),
            evidence: proposal.proposal.evidence.clone(),
            cue_origins,
        };
        let retained = output
            .capacity()
            .checked_add(
                origin
                    .owned_heap_bytes()
                    .ok_or(AnalyzerError::AllocationFailure)?,
            )
            .ok_or(AnalyzerError::AllocationFailure)?;
        memory::resize(&mut candidate_memory, retained)?;
        drop(result);
        found.push(PendingArtifact {
            bytes: output,
            origin,
            depth: context.depth.saturating_add(1),
            memory: candidate_memory,
        })?;
    }
    Ok(())
}
