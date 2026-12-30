use super::classify::{
    RetainedArtifactBytes, RetainedValidatedRange, ValidatedArtifact, ValidatedEvidenceCommit,
    ValidationDecision, ValidationReceipt, relational_record_artifact,
};
use crate::workbench::recovery_executor::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
    evidence::{add_transaction_edge, add_transaction_links},
    format::{validation_boundary, validation_format},
    runner::JsonReceiptSpec,
};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, FileRange},
    evidence::{Case, Edge, EvidenceStatus},
    recovery::{RecoveryError, RecoveryResult, RecoveryStage},
};
use serde_json::json;

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn run_validation(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
        input_length: usize,
        decision: ValidationDecision,
    ) -> Result<(), RecoveryExecutionError> {
        match decision {
            ValidationDecision::Validated {
                format,
                range,
                boundary,
            } => self.finish_validated(
                candidate_id,
                origins,
                input_node,
                ValidatedArtifact {
                    format,
                    range,
                    boundary,
                    input_length,
                },
            ),
            ValidationDecision::BoundaryUnproven {
                format,
                input_range,
            } => self.finish_boundary_unproven(
                candidate_id,
                origins,
                input_node,
                format,
                input_range,
            ),
            ValidationDecision::Rejected {
                format,
                input_range,
                reason,
            } => self.finish_validation_rejected(
                candidate_id,
                origins,
                input_node,
                format,
                input_range,
                &reason,
            ),
            ValidationDecision::Unsupported => {
                self.finish(candidate_id, RecoveryResult::Unsupported)
            }
            ValidationDecision::Omitted { reason } => {
                self.omissions.push(RecoveryOmission::ArtifactValidation {
                    input_node_id: input_node,
                    reason,
                });
                self.finish(candidate_id, RecoveryResult::Omitted)
            }
        }
    }

    fn finish_validated(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
        artifact: ValidatedArtifact,
    ) -> Result<(), RecoveryExecutionError> {
        let relational_record_artifact = if self.case_index.has_relational_frames
            && artifact.range.offset == 0
            && artifact.range.length == artifact.input_length
        {
            relational_record_artifact(self.case, input_node, artifact.format)?
        } else {
            None
        };
        if relational_record_artifact.is_some()
            && !self.check_output(
                candidate_id,
                &RecoveryTask::StructuralValidation,
                origins,
                artifact.input_length,
            )?
        {
            return Ok(());
        }
        let receipt = ValidationReceipt::new(input_node, artifact)?;
        let Some(retained) =
            self.retain_validated_artifact(candidate_id, origins, input_node, artifact)?
        else {
            return Ok(());
        };
        let expansion_node = self.commit_validated_evidence(ValidatedEvidenceCommit {
            candidate_id,
            origins,
            input_node,
            artifact,
            receipt,
            exact_bytes: retained.exact_bytes,
            relational_record_artifact,
        })?;
        // The set and progress count only exact artifacts whose evidence transaction committed
        if self.validated_artifacts.insert(retained.blob_id)
            && let Some(progress) = &self.job
        {
            progress.validated_artifact_committed()?;
        }
        self.enqueue_validation_expansion(candidate_id, artifact.format, expansion_node)?;
        Ok(())
    }

    fn retain_validated_artifact(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
        artifact: ValidatedArtifact,
    ) -> Result<Option<RetainedArtifactBytes>, RecoveryExecutionError> {
        let exact_bytes = match self.validated_range_bytes(candidate_id, origins, artifact)? {
            RetainedValidatedRange::OutputLimit => return Ok(None),
            RetainedValidatedRange::FullInput => None,
            RetainedValidatedRange::ExactBytes(bytes) => Some(bytes),
        };
        let blob_id = match &exact_bytes {
            Some(bytes) => format!("sha256:{}", l2_workbench::sha256(bytes)),
            None => self.node_blob_id(input_node)?.to_owned(),
        };
        Ok(Some(RetainedArtifactBytes {
            exact_bytes,
            blob_id,
        }))
    }

    fn commit_validated_evidence(
        &mut self,
        commit: ValidatedEvidenceCommit<'_>,
    ) -> Result<u64, RecoveryExecutionError> {
        let ValidatedEvidenceCommit {
            candidate_id,
            origins,
            input_node,
            artifact,
            receipt,
            exact_bytes,
            relational_record_artifact,
        } = commit;
        self.case_transaction_and_finish(candidate_id, |case| {
            // The full input gets a validated-range edge below, so omit its reciprocal link
            let validated_input = exact_bytes.is_none().then_some(input_node);
            let receipt_node =
                add_validation_receipt(case, origins, validated_input, receipt)?;
            let expansion_node = add_validated_range(
                case,
                input_node,
                receipt_node,
                artifact,
                exact_bytes,
            )?;
            if let Some(relational_artifact) = relational_record_artifact {
                let input_blob = case
                    .node(input_node)
                    .and_then(|node| node.blob.as_deref())
                    .and_then(|blob_id| case.blob(blob_id))
                    .ok_or(RecoveryError::InvariantFailure)?;
                let input_digest = input_blob
                    .id
                    .strip_prefix("sha256:")
                    .ok_or(RecoveryError::InvariantFailure)?;
                let details = json!({
                    "representation":"raw_bytes",
                    "report_node_id":relational_artifact.report_node_id,
                    "candidate_index":relational_artifact.candidate_index,
                    "parser_format":relational_artifact.parser_format,
                    "parser_scope":"after_cross_session_record_assembly",
                    "record_group_identifier_sha256":relational_artifact.record_group_identifier_sha256,
                    "input_record_candidate":input_node,
                    "input_frame_node_ids":relational_artifact.input_frame_node_ids,
                    "session_orders":relational_artifact.expected_session_orders,
                    "length":input_blob.bytes.len(),
                    "sha256":input_digest,
                    "terminal_sequence":"unknown",
                });
                // Validation adds an interpretation of these retained bytes, so reuse their identity
                let input_blob_id = input_blob.id.clone();
                let output_node = case.add_node(
                    "relational_transform_output",
                    Some(&input_blob_id),
                    Vec::new(),
                    details,
                )?;
                add_transaction_links(
                    case,
                    output_node,
                    &[input_node],
                    "validated_record_assembly",
                    EvidenceStatus::Observed,
                    "This exact parser-validated artifact is the output of cross-session record assembly",
                )?;
                add_transaction_edge(
                    case,
                    Edge {
                        from: relational_artifact.report_node_id,
                        to: output_node,
                        relation: "supports_relational_output".to_owned(),
                        status: EvidenceStatus::Hypothesis,
                        reason: "The frozen relational rule contributed decoded frame payloads to this parser-validated record assembly".to_owned(),
                    },
                )?;
            }
            Ok((
                expansion_node,
                RecoveryResult::ObservedValidation {
                    node_id: receipt_node,
                },
            ))
        })
    }

    fn enqueue_validation_expansion(
        &mut self,
        candidate_id: RecoveryCandidateId,
        format: ArtifactValidationFormat,
        expansion_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        if matches!(
            format,
            ArtifactValidationFormat::Der
                | ArtifactValidationFormat::Png
                | ArtifactValidationFormat::Zip
        ) {
            self.enqueue_validated_task(
                candidate_id,
                expansion_node,
                &RecoveryTask::RecursiveExpansion,
            )?;
        }
        Ok(())
    }

    fn validated_range_bytes(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        artifact: ValidatedArtifact,
    ) -> Result<RetainedValidatedRange, RecoveryExecutionError> {
        if artifact.range.offset == 0 && artifact.range.length == artifact.input_length {
            return Ok(RetainedValidatedRange::FullInput);
        }
        if !self.check_output(
            candidate_id,
            &RecoveryTask::StructuralValidation,
            origins,
            artifact.range.length,
        )? {
            return Ok(RetainedValidatedRange::OutputLimit);
        }
        let end = artifact
            .range
            .offset
            .checked_add(artifact.range.length)
            .ok_or(RecoveryError::InvariantFailure)?;
        let input = self.coordinator.input_blob(self.case, candidate_id)?;
        let source_bytes = input
            .bytes
            .get(artifact.range.offset..end)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(source_bytes.len())
            .map_err(|source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::StructuralValidation,
                source: Box::new(source),
            })?;
        bytes.extend_from_slice(source_bytes);
        Ok(RetainedValidatedRange::ExactBytes(bytes))
    }

    fn finish_boundary_unproven(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
        format: ArtifactValidationFormat,
        input_range: FileRange,
    ) -> Result<(), RecoveryExecutionError> {
        let details = json!({
            "input_node":input_node,
            "status":"boundary_unproven",
            "format":validation_format(format),
            "range":input_range
        });
        self.finish_json_receipt(
            candidate_id,
            origins,
            JsonReceiptSpec {
                stage: RecoveryStage::StructuralValidation,
                node_kind: "artifact_validation_receipt",
                details,
                relation: "validation_hypothesis",
                status: EvidenceStatus::Hypothesis,
                reason: "The parser inspected the selected executable structures but did not establish a whole-file boundary",
            },
            |node_id| RecoveryResult::Hypothesis { node_id },
        )
    }

    fn finish_validation_rejected(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
        format: ArtifactValidationFormat,
        input_range: FileRange,
        reason: &str,
    ) -> Result<(), RecoveryExecutionError> {
        let details = json!({
            "input_node":input_node,
            "status":"rejected",
            "format":validation_format(format),
            "range":input_range,
            "reason":reason
        });
        self.finish_json_receipt(
            candidate_id,
            origins,
            JsonReceiptSpec {
                stage: RecoveryStage::StructuralValidation,
                node_kind: "artifact_validation_receipt",
                details,
                relation: "validation_rejected",
                status: EvidenceStatus::ConstraintFailed,
                reason: "The existing structural parser rejected this exact candidate range",
            },
            |node_id| RecoveryResult::Rejected { node_id },
        )
    }
}

impl ValidationReceipt {
    fn new(input_node: u64, artifact: ValidatedArtifact) -> Result<Self, RecoveryExecutionError> {
        let details = json!({
            "input_node":input_node,
            "status":"validated",
            "format":validation_format(artifact.format),
            "range":artifact.range,
            "boundary":validation_boundary(artifact.boundary)
        });
        let bytes =
            serde_json::to_vec(&details).map_err(|source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::StructuralValidation,
                source: Box::new(source),
            })?;
        Ok(Self { details, bytes })
    }
}

fn add_validation_receipt(
    case: &mut Case,
    origins: &[u64],
    validated_input: Option<u64>,
    receipt: ValidationReceipt,
) -> Result<u64, RecoveryExecutionError> {
    let receipt_node = case.add_bytes_node(
        "artifact_validation_receipt",
        &receipt.bytes,
        Vec::new(),
        receipt.details,
    )?;
    for origin in origins
        .iter()
        .copied()
        .filter(|origin| Some(*origin) != validated_input)
    {
        add_transaction_edge(
            case,
            Edge {
                from: receipt_node,
                to: origin,
                relation: "validated_by".to_owned(),
                status: EvidenceStatus::Observed,
                reason: "The existing structural parser validated the exact recorded byte range"
                    .to_owned(),
            },
        )?;
    }
    Ok(receipt_node)
}

fn add_validated_range(
    case: &mut Case,
    input_node: u64,
    receipt_node: u64,
    artifact: ValidatedArtifact,
    exact_bytes: Option<Vec<u8>>,
) -> Result<u64, RecoveryExecutionError> {
    let expansion_node = match exact_bytes {
        Some(bytes) => {
            add_exact_validated_artifact(case, input_node, receipt_node, artifact, &bytes)?
        }
        None => input_node,
    };
    add_transaction_edge(
        case,
        Edge {
            from: expansion_node,
            to: receipt_node,
            relation: "validated_range".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "These exact bytes passed structural validation".to_owned(),
        },
    )?;
    Ok(expansion_node)
}

fn add_exact_validated_artifact(
    case: &mut Case,
    input_node: u64,
    receipt_node: u64,
    artifact: ValidatedArtifact,
    bytes: &[u8],
) -> Result<u64, RecoveryExecutionError> {
    let format = validation_format(artifact.format);
    let exact_node = case.add_bytes_node(
        "validated_artifact",
        bytes,
        Vec::new(),
        json!({
            "source_node":input_node,
            "validation_node":receipt_node,
            "range":artifact.range,
            "format":format,
            "sha256":l2_workbench::sha256(bytes)
        }),
    )?;
    add_transaction_edge(
        case,
        Edge {
            from: exact_node,
            to: receipt_node,
            relation: "derived_from".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "The validated parser range identifies these exact artifact bytes".to_owned(),
        },
    )?;
    Ok(exact_node)
}
