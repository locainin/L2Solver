use crate::workbench::recovery_executor::{RecoveryExecutionError, RecoveryOmission};
use l2_workbench::{
    evidence::Case,
    job::{
        Job, MAX_RECOVERY_FUNNEL_INPUTS, RecoveryCandidateSample, RecoveryFunnelAttribution,
        RecoveryFunnelEvent, RecoveryTransition, RecoveryTransitionOutcome,
        RecoveryTransitionSample, RecoveryTransitionSourceRange, RecoveryTransitionStage,
    },
    recovery::{
        RecoveryCandidate, RecoveryCandidateId, RecoveryCandidateState, RecoveryCoordinator,
        RecoveryError, RecoveryInput, RecoveryResult, RecoveryTask,
    },
};
use sha2::{Digest, Sha256};

pub(in crate::workbench::recovery_executor) fn record_candidate(
    job: &Job,
    case: &Case,
    coordinator: &RecoveryCoordinator,
    candidate_id: RecoveryCandidateId,
    omissions: &[RecoveryOmission],
) -> Result<(), RecoveryExecutionError> {
    let candidate = coordinator
        .candidate(candidate_id)
        .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
    let (RecoveryCandidateState::Finished { result, .. }
    | RecoveryCandidateState::ContextPending { result, .. }) = candidate.state()
    else {
        return Ok(());
    };
    let stage = stage(candidate.task());
    let evidence_node_id = result
        .evidence_link_contract()
        .map(|contract| contract.node_id);
    let sample = candidate_sample(case, candidate_id, candidate, evidence_node_id)?;
    let outcome = match result {
        RecoveryResult::ObservedValidation { .. } => RecoveryTransitionOutcome::Validated,
        RecoveryResult::Derived { .. } => RecoveryTransitionOutcome::Derived,
        RecoveryResult::Hypothesis { .. } if is_discovery(candidate.task()) => {
            RecoveryTransitionOutcome::ReportRetained
        }
        RecoveryResult::Hypothesis { .. } => RecoveryTransitionOutcome::Hypothesis,
        RecoveryResult::Rejected { .. } => RecoveryTransitionOutcome::Contradicted,
        RecoveryResult::Unsupported => RecoveryTransitionOutcome::Unsupported,
        RecoveryResult::Omitted => RecoveryTransitionOutcome::WorkOmitted,
        RecoveryResult::ResourceExhausted { .. } => RecoveryTransitionOutcome::BudgetExhausted,
    };
    job.record_recovery_transition(RecoveryTransition {
        stage,
        outcome,
        sample: Some(RecoveryTransitionSample::Candidate(sample)),
    })?;
    // A merged discovery may produce a different report for each source cohort
    if candidate.task() != &RecoveryTask::RecordDiscovery
        || outcome != RecoveryTransitionOutcome::ReportRetained
    {
        let mut funnel_outcome =
            funnel_candidate_outcome(case, candidate.task(), outcome, evidence_node_id);
        if matches!(candidate.task(), RecoveryTask::AssembleRecords(_))
            && funnel_outcome == RecoveryTransitionOutcome::Derived
            && omissions
                .iter()
                .any(|omission| matches!(omission, RecoveryOmission::RecordInputRejected { .. }))
        {
            // A partial parse cannot establish assembly of the complete session
            funnel_outcome = RecoveryTransitionOutcome::ReportRetained;
        }
        record_funnel_candidate(job, case, candidate, stage, funnel_outcome, sample)?;
    }

    // A discovery receipt can describe an empty search instead of a surviving schema
    if candidate.task() == &RecoveryTask::RecordDiscovery
        && evidence_node_id
            .and_then(|id| case.node(id))
            .is_some_and(|node| {
                node.details
                    .get("result")
                    .and_then(serde_json::Value::as_str)
                    == Some("hypotheses_found")
            })
    {
        job.record_recovery_transition(RecoveryTransition {
            stage,
            outcome: RecoveryTransitionOutcome::Hypothesis,
            sample: Some(RecoveryTransitionSample::Candidate(sample)),
        })?;
    }
    record_omission_transitions(job, case, candidate, stage, sample, omissions)
}

pub(super) fn funnel_candidate_outcome(
    case: &Case,
    task: &RecoveryTask,
    outcome: RecoveryTransitionOutcome,
    evidence_node_id: Option<u64>,
) -> RecoveryTransitionOutcome {
    if outcome != RecoveryTransitionOutcome::Derived {
        return outcome;
    }
    let details = evidence_node_id
        .and_then(|id| case.node(id))
        .map(|node| &node.details);
    let complete_output = match task {
        RecoveryTask::MaterializeFraming(_) => details
            .and_then(|details| details.get("frame_count"))
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|count| count > 0),
        RecoveryTask::AssembleRecords(_) => details.is_some_and(|details| {
            let groups = details
                .get("group_count")
                .and_then(serde_json::Value::as_u64);
            let complete = details
                .get("complete_group_count")
                .and_then(serde_json::Value::as_u64);
            let incomplete = details
                .get("incomplete_group_count")
                .and_then(serde_json::Value::as_u64);
            groups.is_some_and(|count| count > 0) && groups == complete && incomplete == Some(0)
        }),
        _ => true,
    };
    if complete_output {
        outcome
    } else {
        // A receipt can describe an empty output or an incomplete record group
        RecoveryTransitionOutcome::ReportRetained
    }
}

// Rejected input positions count selected occurrences. A compact run occupies
// one coordinator slot and can span many logical positions. Advance monotonically
// through ordered rejections to keep attribution linear in the number of inputs
fn record_input_for_position<'a>(
    case: &Case,
    inputs: &mut &'a [RecoveryInput],
    first: &mut usize,
    position: usize,
) -> Result<&'a RecoveryInput, RecoveryError> {
    while let Some((input, rest)) = inputs.split_first() {
        let node = input
            .origin_node_ids()
            .first()
            .and_then(|id| case.node(*id))
            .ok_or(RecoveryError::InvariantFailure)?;
        let count = if node.kind == crate::workbench::records::service::RecordRun::KIND {
            super::super::case_input::json_usize(&node.details, "selected")
                .ok_or(RecoveryError::InvariantFailure)?
        } else {
            1
        };
        let end = first
            .checked_add(count)
            .ok_or(RecoveryError::InvariantFailure)?;
        if (*first..end).contains(&position) {
            return Ok(input);
        }
        *first = end;
        *inputs = rest;
    }
    Err(RecoveryError::InvariantFailure)
}

fn record_omission_transitions(
    job: &Job,
    case: &Case,
    candidate: &RecoveryCandidate,
    stage: RecoveryTransitionStage,
    sample: RecoveryCandidateSample,
    omissions: &[RecoveryOmission],
) -> Result<(), RecoveryExecutionError> {
    let mut inputs = candidate.inputs();
    let mut first = 0;
    for omission in omissions {
        match omission {
            RecoveryOmission::RecordInputRejected {
                input_index,
                input_node_id,
                ..
            } => {
                let input = record_input_for_position(case, &mut inputs, &mut first, *input_index)?;
                if !input.origin_node_ids().contains(input_node_id) {
                    return Err(RecoveryError::InvariantFailure.into());
                }
                let rejected = RecoveryCandidateSample {
                    input_node_id: *input_node_id,
                    input_blob_sha256: parse_digest(input.blob_id())?,
                    source_range: source_range(case, *input_node_id)?,
                    ..sample
                };
                job.record_recovery_transition(RecoveryTransition {
                    stage: RecoveryTransitionStage::Assembly,
                    outcome: RecoveryTransitionOutcome::InputContradicted,
                    sample: Some(RecoveryTransitionSample::Candidate(rejected)),
                })?;
                job.record_recovery_funnel_candidate(RecoveryFunnelEvent {
                    stage: RecoveryTransitionStage::Assembly,
                    outcome: RecoveryTransitionOutcome::InputContradicted,
                    candidate: &rejected,
                    input_nodes: &[*input_node_id],
                    parent_candidates: &[],
                    attribution_complete: true,
                    attribution: RecoveryFunnelAttribution::ExactInputs,
                    validated_artifact_sha256: None,
                })?;
            }
            RecoveryOmission::RecordDiscoveryAnalysis {
                search_exhaustive_within_plan: false,
                ..
            }
            | RecoveryOmission::FramingDiscoveryAnalysis {
                search_exhaustive_within_plan: false,
                ..
            }
            | RecoveryOmission::TransformDiscoveryAnalysis {
                omitted_candidates: 1..,
                ..
            }
            | RecoveryOmission::XorSearchLimit { .. }
            | RecoveryOmission::XorMessageOmission { .. } => {
                job.record_recovery_transition(RecoveryTransition {
                    stage,
                    outcome: RecoveryTransitionOutcome::WorkOmitted,
                    sample: Some(RecoveryTransitionSample::Candidate(sample)),
                })?;
                if candidate.task() != &RecoveryTask::RecordDiscovery {
                    record_funnel_candidate(
                        job,
                        case,
                        candidate,
                        stage,
                        RecoveryTransitionOutcome::WorkOmitted,
                        sample,
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn record_funnel_candidate(
    job: &Job,
    case: &Case,
    candidate: &RecoveryCandidate,
    stage: RecoveryTransitionStage,
    outcome: RecoveryTransitionOutcome,
    sample: RecoveryCandidateSample,
) -> Result<(), RecoveryExecutionError> {
    // A capped association list bounds diagnostic work independently of recovery work
    let mut inputs = candidate
        .inputs()
        .iter()
        .flat_map(|input| input.origin_node_ids().iter().copied())
        .take(MAX_RECOVERY_FUNNEL_INPUTS + 1)
        .collect::<Vec<_>>();
    let mut parents = candidate
        .parent_ids()
        .iter()
        .take(MAX_RECOVERY_FUNNEL_INPUTS + 1)
        .map(|id| u64::try_from(id.index()).map_err(|_| RecoveryError::InvariantFailure))
        .collect::<Result<Vec<_>, _>>()?;
    let attribution_complete =
        inputs.len() <= MAX_RECOVERY_FUNNEL_INPUTS && parents.len() <= MAX_RECOVERY_FUNNEL_INPUTS;
    inputs.truncate(MAX_RECOVERY_FUNNEL_INPUTS);
    parents.truncate(MAX_RECOVERY_FUNNEL_INPUTS);
    job.record_recovery_funnel_candidate(RecoveryFunnelEvent {
        stage,
        outcome,
        candidate: &sample,
        input_nodes: &inputs,
        parent_candidates: &parents,
        attribution_complete,
        attribution: RecoveryFunnelAttribution::CandidateAndParents,
        validated_artifact_sha256: (outcome == RecoveryTransitionOutcome::Validated)
            .then(|| validated_full_input_digest(case, sample))
            .flatten(),
    })?;
    Ok(())
}

pub(super) fn validated_full_input_digest(
    case: &Case,
    sample: RecoveryCandidateSample,
) -> Option<[u8; 32]> {
    if sample.input_count != 1 {
        return None;
    }
    let receipt = case.node(sample.evidence_node_id?)?;
    let range = receipt.details.get("range")?;
    let offset = range.get("offset")?.as_u64()?;
    let length = range.get("length")?.as_u64()?;
    let input = case.node(sample.input_node_id)?;
    let blob = case.blob(input.blob.as_deref()?)?;
    // A validated subrange cannot establish publication of the complete input blob
    (offset == 0 && usize::try_from(length).ok()? == blob.bytes.len())
        .then_some(sample.input_blob_sha256)
}

const fn stage(task: &RecoveryTask) -> RecoveryTransitionStage {
    match task {
        RecoveryTask::FramingDiscovery | RecoveryTask::MaterializeFraming(_) => {
            RecoveryTransitionStage::Framing
        }
        RecoveryTask::Transform(_)
        | RecoveryTask::TransformDiscovery
        | RecoveryTask::RelationalTransformDiscovery
        | RecoveryTask::RelationalTransformDiscoveryIncremental => {
            RecoveryTransitionStage::Transform
        }
        RecoveryTask::RecordDiscovery => RecoveryTransitionStage::Schema,
        RecoveryTask::AssembleRecords(_) => RecoveryTransitionStage::Assembly,
        RecoveryTask::StructuralValidation => RecoveryTransitionStage::Validation,
        RecoveryTask::EmbeddedDiscovery | RecoveryTask::RecursiveExpansion => {
            RecoveryTransitionStage::Expansion
        }
    }
}

const fn is_discovery(task: &RecoveryTask) -> bool {
    matches!(
        task,
        RecoveryTask::FramingDiscovery
            | RecoveryTask::RecordDiscovery
            | RecoveryTask::TransformDiscovery
            | RecoveryTask::RelationalTransformDiscovery
            | RecoveryTask::RelationalTransformDiscoveryIncremental
    )
}

pub(in crate::workbench::recovery_executor) fn candidate_sample(
    case: &Case,
    candidate_id: RecoveryCandidateId,
    candidate: &RecoveryCandidate,
    evidence_node_id: Option<u64>,
) -> Result<RecoveryCandidateSample, RecoveryExecutionError> {
    let first = candidate
        .inputs()
        .first()
        .ok_or(RecoveryError::InvariantFailure)?;
    let input_node_id = *first
        .origin_node_ids()
        .first()
        .ok_or(RecoveryError::InvariantFailure)?;
    let batch = input_batch_digest(
        candidate.inputs().len(),
        candidate
            .inputs()
            .iter()
            .map(|input| (input.blob_id(), input.origin_node_ids())),
    )?;
    let mut task = crate::io_writers::DigestWriter::new();
    serde_json::to_writer(&mut task, candidate.task())
        .map_err(|_| RecoveryError::IdentityEncoding)?;
    Ok(RecoveryCandidateSample {
        candidate_index: u64::try_from(candidate_id.index())
            .map_err(|_| RecoveryError::InvariantFailure)?,
        input_node_id,
        input_blob_sha256: parse_digest(first.blob_id())?,
        input_batch_sha256: batch,
        task_sha256: task.finalize_bytes(),
        source_range: source_range(case, input_node_id)?,
        input_count: u64::try_from(candidate.inputs().len())
            .map_err(|_| RecoveryError::InvariantFailure)?,
        evidence_node_id,
    })
}

pub(super) fn input_batch_digest<'a>(
    input_count: usize,
    inputs: impl Iterator<Item = (&'a str, &'a [u64])>,
) -> Result<[u8; 32], RecoveryError> {
    let mut batch = Sha256::new();
    batch.update(b"l2-recovery-input-batch-v1\0");
    batch.update(
        u64::try_from(input_count)
            .map_err(|_| RecoveryError::InvariantFailure)?
            .to_be_bytes(),
    );
    for (blob_id, origins) in inputs {
        batch.update(parse_digest(blob_id)?);
        batch.update(
            u64::try_from(origins.len())
                .map_err(|_| RecoveryError::InvariantFailure)?
                .to_be_bytes(),
        );
        for node_id in origins {
            batch.update(node_id.to_be_bytes());
        }
    }
    Ok(batch.finalize().into())
}

pub(super) fn source_range(
    case: &Case,
    input_node_id: u64,
) -> Result<Option<RecoveryTransitionSourceRange>, RecoveryError> {
    let node = case
        .node(input_node_id)
        .ok_or(RecoveryError::InvariantFailure)?;
    node.ranges
        .first()
        .map(|range| {
            Ok(RecoveryTransitionSourceRange {
                source_sha256: parse_digest(&range.source)?,
                packet: range.packet,
                offset: range.offset,
                length: range.length,
            })
        })
        .transpose()
}

pub(super) fn parse_digest(blob_id: &str) -> Result<[u8; 32], RecoveryError> {
    blob_id
        .strip_prefix("sha256:")
        .and_then(l2_workbench::parse_sha256_digest)
        .ok_or(RecoveryError::InvariantFailure)
}
