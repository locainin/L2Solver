//! Signature scanning, structural validation, ZIP expansion, and embedded discovery stages

use super::{
    helpers::{
        archive_member_origin, embedded_limits, format_label, summarize_validation,
        unsupported_validation, validator_for,
    },
    memory,
    model::{
        AnalysisBoundary, AnalysisFormat, AnalysisStage, AnalyzerError, ArtifactAnalysis,
        ArtifactOrigin, ArtifactValidationState, ValidationSummary,
    },
    omission::AnalysisOmission,
    queue::{
        AnalysisBudget, ArtifactContext, ArtifactInspection, PendingArtifact, PendingArtifacts,
        push_omission,
    },
    transforms::derive_candidates,
};
use crate::artifact::{
    ArtifactStructure, ArtifactValidationFormat, ArtifactValidationOutcome, EmbeddedFormat,
    embedded::{
        EmbeddedCandidate, EmbeddedDiscoveryMemoryError,
        discover_embedded_objects_with_work_and_skip_start,
        discover_embedded_objects_with_work_and_skip_start_with_memory,
    },
    signatures::count_file_signature_matches,
    zip::{ZipArtifactEntryMetadata, ZipArtifactReport},
};

pub(super) fn inspect_artifact(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<ArtifactInspection, AnalyzerError> {
    let (signature_match_count, signatures_scanned) =
        scan_signatures(context, budget, report, memory)?;
    let validation = validate_and_expand_zip(context, budget, report, found, memory)?;
    discover_embedded_objects(context, validation, budget, report, found, memory)?;
    derive_candidates(context, budget, report, found, memory)?;
    Ok(ArtifactInspection {
        signature_match_count,
        signatures_scanned,
        validation,
    })
}

pub(super) fn charge_work_or_omit(
    budget: &mut AnalysisBudget,
    artifact_index: usize,
    stage: AnalysisStage,
    requested: Option<usize>,
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
) -> Result<bool, AnalyzerError> {
    if let Some(amount) = requested
        && budget.work.charge(amount)
    {
        return Ok(true);
    }
    push_omission(
        report,
        memory,
        AnalysisOmission::WorkLimit {
            artifact_index,
            stage,
            requested: requested.unwrap_or(usize::MAX),
            remaining: budget.work.remaining,
        },
    )?;
    Ok(false)
}

fn scan_signatures(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
) -> Result<(usize, bool), AnalyzerError> {
    let scan_charge = context.input_bytes.len();
    if scan_charge > budget.signature_scan_remaining {
        push_omission(
            report,
            memory,
            AnalysisOmission::SignatureScanLimit {
                artifact_index: context.index,
                requested: scan_charge,
                remaining: budget.signature_scan_remaining,
            },
        )?;
        return Ok((0, false));
    }
    if !charge_work_or_omit(
        budget,
        context.index,
        AnalysisStage::SignatureScan,
        Some(scan_charge),
        report,
        memory,
    )? {
        return Ok((0, false));
    }
    budget.signature_scan_remaining -= scan_charge;
    Ok((count_file_signature_matches(context.input_bytes), true))
}

fn validate_and_expand_zip(
    context: &ArtifactContext<'_>,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<ValidationSummary, AnalyzerError> {
    if !charge_work_or_omit(
        budget,
        context.index,
        AnalysisStage::ArtifactValidation,
        Some(context.input_bytes.len()),
        report,
        memory,
    )? {
        return Ok(unsupported_validation());
    }

    let validator = validator_for(context.limits)?;
    let mut parser_zip_remaining = budget.zip_remaining.min(budget.work.remaining);
    let parser_zip_start = parser_zip_remaining;
    let mut validation_memory = memory::sibling(memory, 0)?;
    let validation = if let Some(lease) = &mut validation_memory {
        validator.validate_with_zip_budget_and_memory(
            context.input_bytes,
            &mut parser_zip_remaining,
            lease,
        )
    } else {
        Ok(validator.validate_with_zip_budget(context.input_bytes, &mut parser_zip_remaining))
    };
    let zip_work = parser_zip_start - parser_zip_remaining;
    budget.zip_remaining -= zip_work;
    let charged_zip_work = budget.work.charge(zip_work);
    debug_assert!(charged_zip_work);
    let validation = validation?;

    let summary = summarize_validation(&validation);
    match validation {
        ArtifactValidationOutcome::Validated {
            format: ArtifactValidationFormat::Zip,
            structure: ArtifactStructure::Zip(mut zip_report),
            ..
        } => {
            append_zip_omissions(context.index, &zip_report, report, memory)?;
            for entry in std::mem::take(&mut zip_report.entries) {
                if let Some(member_bytes) = entry.content {
                    found.push(zip_member_candidate(
                        context,
                        member_bytes,
                        &entry.metadata,
                        &mut validation_memory,
                    )?)?;
                }
            }
        }
        ArtifactValidationOutcome::Omitted { format, reason, .. } => {
            let reason = memory::format_message(format_args!("{reason:?}"), memory)?;
            push_omission(
                report,
                memory,
                AnalysisOmission::ValidationLimit {
                    artifact_index: context.index,
                    format: format.map(format_label),
                    reason,
                },
            )?;
        }
        _ => {}
    }
    Ok(summary)
}

fn append_zip_omissions(
    artifact_index: usize,
    zip_report: &ZipArtifactReport,
    report: &mut ArtifactAnalysis,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    if zip_report.omitted_entry_count == 0 {
        return Ok(());
    }
    for entry in &zip_report.entries {
        if let Some(reason) = entry.omission {
            push_omission(
                report,
                memory,
                AnalysisOmission::ZipMember {
                    artifact_index,
                    entry_index: entry.metadata.index,
                    reason,
                },
            )?;
        }
    }
    Ok(())
}

fn zip_member_candidate(
    context: &ArtifactContext<'_>,
    bytes: Vec<u8>,
    metadata: &ZipArtifactEntryMetadata,
    parser_memory: &mut memory::Charge,
) -> Result<PendingArtifact, AnalyzerError> {
    let mut owned = memory::Bytes {
        memory: memory::split(parser_memory, bytes.capacity())?,
        bytes,
    };
    let preview = metadata.raw_name.len().min(32) * 2;
    // Digest formatting and the bounded name preview can coexist during construction
    memory::grow(&mut owned.memory, 128 + preview)?;
    let origin = archive_member_origin(context.index, context.input_bytes.len(), metadata);
    let retained = owned
        .bytes
        .capacity()
        .checked_add(
            origin
                .owned_heap_bytes()
                .ok_or(AnalyzerError::AllocationFailure)?,
        )
        .ok_or(AnalyzerError::AllocationFailure)?;
    memory::resize(&mut owned.memory, retained)?;
    Ok(PendingArtifact {
        bytes: owned.bytes,
        origin,
        depth: context.depth.saturating_add(1),
        memory: owned.memory,
    })
}

fn discover_embedded_objects(
    context: &ArtifactContext<'_>,
    validation: ValidationSummary,
    budget: &mut AnalysisBudget,
    report: &mut ArtifactAnalysis,
    found: &mut PendingArtifacts,
    memory: &mut memory::Charge,
) -> Result<(), AnalyzerError> {
    if !charge_work_or_omit(
        budget,
        context.index,
        AnalysisStage::EmbeddedDiscovery,
        Some(context.input_bytes.len()),
        report,
        memory,
    )? {
        return Ok(());
    }

    let mut discovery_limits = embedded_limits(context.limits);
    // ZIP members were expanded by validation; discovery only finds exact ranges
    discovery_limits.max_zip_operation_expanded_bytes = 0;
    let skip_start_format =
        embedded_format_for_validated_full_range(validation, context.input_bytes.len());
    let mut discovery_memory = memory::sibling(memory, 0)?;
    let discovery = if let Some(lease) = &mut discovery_memory {
        discover_embedded_objects_with_work_and_skip_start_with_memory(
            context.input_bytes,
            discovery_limits,
            budget.work.remaining,
            skip_start_format,
            lease,
        )
        .map_err(|error| match error {
            EmbeddedDiscoveryMemoryError::Discovery(_) => AnalyzerError::AllocationFailure,
            EmbeddedDiscoveryMemoryError::Memory(error) => AnalyzerError::Memory(error),
        })?
    } else {
        discover_embedded_objects_with_work_and_skip_start(
            context.input_bytes,
            discovery_limits,
            budget.work.remaining,
            skip_start_format,
        )
        .map_err(|_| AnalyzerError::AllocationFailure)?
    };
    let charged_discovery_work = budget.work.charge(discovery.validation_input_bytes);
    debug_assert!(charged_discovery_work);
    if discovery.omissions.output_candidate_count > 0
        || discovery.omissions.unvalidated_candidate_count > 0
        || discovery.omissions.unscanned_range.is_some()
    {
        push_omission(
            report,
            memory,
            AnalysisOmission::EmbeddedDiscovery {
                artifact_index: context.index,
                output_candidates: discovery.omissions.output_candidate_count,
                unvalidated_candidates: discovery.omissions.unvalidated_candidate_count,
                zip_entry_count_limited: discovery.omissions.zip_entry_count_limited,
                unscanned_range: discovery.omissions.unscanned_range,
            },
        )?;
    }
    retain_embedded_objects(context, discovery.candidates, found, memory)
}

fn retain_embedded_objects(
    context: &ArtifactContext<'_>,
    candidates: Vec<EmbeddedCandidate>,
    found: &mut PendingArtifacts,
    memory: &memory::Charge,
) -> Result<(), AnalyzerError> {
    for candidate in candidates {
        if candidate.validation.is_err() {
            continue;
        }
        // A full-range candidate is the current object again, so it adds no provenance
        if candidate.range.offset == 0 && candidate.range.length == context.input_bytes.len() {
            continue;
        }
        let Some(end) = candidate.range.offset.checked_add(candidate.range.length) else {
            continue;
        };
        let Some(candidate_bytes) = context.input_bytes.get(candidate.range.offset..end) else {
            continue;
        };
        let memory::Bytes {
            memory: candidate_memory,
            bytes,
        } = memory::copy_bytes(candidate_bytes, memory)?;
        found.push(PendingArtifact {
            bytes,
            origin: ArtifactOrigin::EmbeddedObject {
                parent_index: context.index,
                range: candidate.range,
                format: candidate.format,
            },
            depth: context.depth.saturating_add(1),
            memory: candidate_memory,
        })?;
    }
    Ok(())
}

const fn embedded_format_for_validated_full_range(
    validation: ValidationSummary,
    input_length: usize,
) -> Option<EmbeddedFormat> {
    match (
        validation.state,
        validation.format,
        validation.boundary,
        validation.range,
    ) {
        (
            ArtifactValidationState::Validated,
            Some(AnalysisFormat::Png),
            Some(AnalysisBoundary::PngIend),
            Some(range),
        ) if range.offset == 0 && range.length == input_length => Some(EmbeddedFormat::Png),
        (
            ArtifactValidationState::Validated,
            Some(AnalysisFormat::Zip),
            Some(AnalysisBoundary::ZipEndRecord),
            Some(range),
        ) if range.offset == 0 && range.length == input_length => Some(EmbeddedFormat::Zip),
        _ => None,
    }
}
