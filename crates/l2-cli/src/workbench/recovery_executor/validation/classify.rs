use crate::workbench::recovery_executor::{RecoveryCandidateId, RecoveryExecutionError};
use l2_workbench::{
    artifact::{
        ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
        ArtifactValidationFormat, ArtifactValidationOutcome, FileRange,
        zip::{ZipArtifactOmissionReason, ZipArtifactReport},
    },
    evidence::{Case, Node},
};
use serde_json::Value;
use std::collections::BTreeSet;

pub(in crate::workbench::recovery_executor) enum ValidationDecision {
    Validated {
        format: ArtifactValidationFormat,
        range: FileRange,
        boundary: ArtifactBoundaryEvidence,
    },
    BoundaryUnproven {
        format: ArtifactValidationFormat,
        input_range: FileRange,
    },
    Rejected {
        format: ArtifactValidationFormat,
        input_range: FileRange,
        reason: String,
    },
    Unsupported,
    Omitted {
        reason: ArtifactResourceOmissionReason,
    },
}

pub(in crate::workbench::recovery_executor) struct ValidationAttempt {
    pub(in crate::workbench::recovery_executor) decision: ValidationDecision,
    pub(in crate::workbench::recovery_executor) zip_work_bytes: usize,
    pub(in crate::workbench::recovery_executor) global_zip_work_request: Option<usize>,
}

#[derive(Clone, Copy)]
pub(super) struct ValidatedArtifact {
    pub(super) format: ArtifactValidationFormat,
    pub(super) range: FileRange,
    pub(super) boundary: ArtifactBoundaryEvidence,
    pub(super) input_length: usize,
}

pub(super) enum RetainedValidatedRange {
    OutputLimit,
    FullInput,
    ExactBytes(Vec<u8>),
}

pub(super) struct ValidationReceipt {
    pub(super) details: Value,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct RetainedArtifactBytes {
    pub(super) exact_bytes: Option<Vec<u8>>,
    pub(super) blob_id: String,
}

pub(super) struct RelationalRecordArtifact {
    pub(super) report_node_id: u64,
    pub(super) candidate_index: usize,
    pub(super) parser_format: String,
    pub(super) expected_session_orders: Vec<u64>,
    pub(super) input_frame_node_ids: Vec<u64>,
    pub(super) record_group_identifier_sha256: Option<String>,
}

struct RelationalFrameMetadata {
    report_node_id: u64,
    candidate_index: usize,
    parser_format: String,
    expected_session_orders: Vec<u64>,
    session_order: u64,
}

pub(super) struct ValidatedEvidenceCommit<'a> {
    pub(super) candidate_id: RecoveryCandidateId,
    pub(super) origins: &'a [u64],
    pub(super) input_node: u64,
    pub(super) artifact: ValidatedArtifact,
    pub(super) receipt: ValidationReceipt,
    pub(super) exact_bytes: Option<Vec<u8>>,
    pub(super) relational_record_artifact: Option<RelationalRecordArtifact>,
}

pub(in crate::workbench::recovery_executor) fn classify_validation(
    outcome: ArtifactValidationOutcome<'_>,
    global_zip_work_limited: bool,
) -> Result<ValidationAttempt, RecoveryExecutionError> {
    let mut zip_work_bytes = 0;
    let mut global_zip_work_request = None;
    let decision = match outcome {
        ArtifactValidationOutcome::Validated {
            format,
            range,
            boundary,
            structure: ArtifactStructure::Zip(report),
        } => {
            zip_work_bytes = report.expanded_work_byte_count;
            if global_zip_work_limited {
                global_zip_work_request = zip_limited_request(&report)?;
            }
            ValidationDecision::Validated {
                format,
                range,
                boundary,
            }
        }
        ArtifactValidationOutcome::Validated {
            format,
            range,
            boundary,
            ..
        } => ValidationDecision::Validated {
            format,
            range,
            boundary,
        },
        ArtifactValidationOutcome::BoundaryUnproven {
            format,
            input_range,
            ..
        } => ValidationDecision::BoundaryUnproven {
            format,
            input_range,
        },
        ArtifactValidationOutcome::Rejected {
            format,
            input_range,
            reason,
        } => ValidationDecision::Rejected {
            format,
            input_range,
            reason: format!("{reason:?}"),
        },
        ArtifactValidationOutcome::Unsupported { .. } => ValidationDecision::Unsupported,
        ArtifactValidationOutcome::Omitted { reason, .. } => ValidationDecision::Omitted { reason },
    };
    Ok(ValidationAttempt {
        decision,
        zip_work_bytes,
        global_zip_work_request,
    })
}

fn zip_limited_request(
    report: &ZipArtifactReport,
) -> Result<Option<usize>, RecoveryExecutionError> {
    let mut requested = 0_usize;
    let mut limited = false;
    for entry in &report.entries {
        if entry.omission != Some(ZipArtifactOmissionReason::TotalExpandedByteLimit) {
            continue;
        }
        limited = true;
        let entry_work = usize::try_from(entry.metadata.expanded_size).map_err(|_| {
            RecoveryExecutionError::InvalidPolicy(
                "ZIP member work exceeds the platform's addressable range".to_owned(),
            )
        })?;
        requested = requested.checked_add(entry_work).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy("ZIP member work count overflowed".to_owned())
        })?;
    }
    Ok(limited.then_some(requested))
}

pub(super) fn relational_record_artifact(
    case: &Case,
    input_node_id: u64,
    format: ArtifactValidationFormat,
) -> Result<Option<RelationalRecordArtifact>, RecoveryExecutionError> {
    let Some(input) = case.node(input_node_id) else {
        return Ok(None);
    };
    if !matches!(input.kind.as_str(), "record_candidate" | "record_object") {
        return Ok(None);
    }
    // A storage error must not be interpreted as a missing relational origin
    let frame_node_ids = case.record_origins(input_node_id).map_err(|source| {
        RecoveryExecutionError::Operational {
            stage: crate::workbench::recovery_executor::RecoveryStage::StructuralValidation,
            source: Box::new(source),
        }
    })?;
    Ok(match_relational_frames(
        case,
        input,
        format,
        frame_node_ids.into_iter().collect(),
    ))
}

fn match_relational_frames(
    case: &Case,
    input: &Node,
    format: ArtifactValidationFormat,
    frame_node_ids: Vec<u64>,
) -> Option<RelationalRecordArtifact> {
    let first_id = *frame_node_ids.first()?;
    let first = relational_frame_metadata(case, first_id, format)?;
    let expected_set = unique_session_orders(&first.expected_session_orders)?;
    let mut observed_session_orders = BTreeSet::new();
    for frame_node_id in &frame_node_ids {
        let frame = relational_frame_metadata(case, *frame_node_id, format)?;
        if frame.report_node_id != first.report_node_id
            || frame.candidate_index != first.candidate_index
            || frame.parser_format != first.parser_format
            || frame.expected_session_orders != first.expected_session_orders
        {
            return None;
        }
        observed_session_orders.insert(frame.session_order);
    }
    if observed_session_orders != expected_set {
        return None;
    }
    Some(RelationalRecordArtifact {
        report_node_id: first.report_node_id,
        candidate_index: first.candidate_index,
        parser_format: first.parser_format,
        expected_session_orders: first.expected_session_orders,
        input_frame_node_ids: frame_node_ids,
        record_group_identifier_sha256: input
            .details
            .get("identifier_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn relational_frame_metadata(
    case: &Case,
    frame_node_id: u64,
    format: ArtifactValidationFormat,
) -> Option<RelationalFrameMetadata> {
    let frame = case.node(frame_node_id)?;
    if frame.kind != "relational_decoded_frame"
        || frame.details.get("relational_decoded_frame") != Some(&Value::Bool(true))
    {
        return None;
    }
    let parser_format = frame
        .details
        .get("relational_parser_format")
        .and_then(Value::as_str)?
        .to_owned();
    if parser_format != format!("{format:?}") {
        return None;
    }
    let expected_session_orders = frame
        .details
        .get("expected_session_orders")
        .and_then(Value::as_array)?
        .iter()
        .map(Value::as_u64)
        .collect::<Option<Vec<_>>>()?;
    Some(RelationalFrameMetadata {
        report_node_id: frame
            .details
            .get("relational_report_node_id")
            .and_then(Value::as_u64)?,
        candidate_index: usize::try_from(
            frame
                .details
                .get("relational_candidate_index")
                .and_then(Value::as_u64)?,
        )
        .ok()?,
        parser_format,
        expected_session_orders,
        session_order: frame.details.get("session_order").and_then(Value::as_u64)?,
    })
}

fn unique_session_orders(orders: &[u64]) -> Option<BTreeSet<u64>> {
    let unique = orders.iter().copied().collect::<BTreeSet<_>>();
    (unique.len() == orders.len() && !unique.is_empty()).then_some(unique)
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/validation/classify.rs"]
mod tests;
