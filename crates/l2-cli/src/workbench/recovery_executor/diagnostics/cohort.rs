use super::candidate::candidate_sample;
use crate::workbench::recovery_executor::{Executor, RecoveryExecutionError};
use l2_workbench::{
    evidence::Case,
    job::{
        Job, RecoveryCohortReason, RecoveryCohortSample, RecoveryTransition,
        RecoveryTransitionOutcome, RecoveryTransitionSample, RecoveryTransitionStage,
    },
    recovery::{EnqueueOutcome, RecoveryCandidateId, RecoveryCoordinator, RecoveryError},
};

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor) struct CohortObservation<'a> {
    pub stage: RecoveryTransitionStage,
    pub source_id: Option<&'a str>,
    pub input_node_id: Option<u64>,
    pub input_count: usize,
    pub candidate_id: Option<RecoveryCandidateId>,
    pub reason: RecoveryCohortReason,
    pub outcome: RecoveryTransitionOutcome,
}

pub(in crate::workbench::recovery_executor) fn record_cohort(
    job: &Job,
    case: &Case,
    coordinator: &RecoveryCoordinator,
    observation: CohortObservation<'_>,
) -> Result<(), RecoveryExecutionError> {
    let source_sha256 = observation
        .source_id
        .and_then(|source| source.strip_prefix("sha256:"))
        .and_then(l2_workbench::parse_sha256_digest);
    let input_blob_sha256 = observation
        .input_node_id
        .and_then(|id| case.node(id))
        .and_then(|node| node.blob.as_deref())
        .and_then(|blob| blob.strip_prefix("sha256:"))
        .and_then(l2_workbench::parse_sha256_digest);
    let candidate = observation
        .candidate_id
        .map(|id| {
            let candidate = coordinator
                .candidate(id)
                .ok_or(RecoveryError::UnknownCandidate { id })?;
            candidate_sample(case, id, candidate, None)
        })
        .transpose()?;
    let sample = RecoveryCohortSample {
        source_sha256,
        input_node_id: observation.input_node_id,
        input_blob_sha256,
        input_count: u64::try_from(observation.input_count)
            .map_err(|_| RecoveryError::InvariantFailure)?,
        candidate_index: candidate.map(|sample| sample.candidate_index),
        input_batch_sha256: candidate.map(|sample| sample.input_batch_sha256),
        task_sha256: candidate.map(|sample| sample.task_sha256),
        reason: observation.reason,
    };
    job.record_recovery_transition(RecoveryTransition {
        stage: observation.stage,
        outcome: observation.outcome,
        sample: Some(RecoveryTransitionSample::Cohort(sample)),
    })?;
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn cohort_reason(reason: &str) -> RecoveryCohortReason {
    use RecoveryCohortReason as Reason;
    match reason {
        "missing_source" => Reason::MissingSource,
        "mixed_source" => Reason::MixedSource,
        "missing_blob" => Reason::MissingBlob,
        "invalid_run" => Reason::InvalidRun,
        "empty_run" => Reason::EmptyRun,
        "invalid_frame" => Reason::InvalidFrame,
        "missing_context" | "missing_conversation_context" => Reason::MissingContext,
        "ambiguous_context" | "ambiguous_conversation_context" => Reason::AmbiguousContext,
        "invalid_context" | "invalid_conversation_context" => Reason::InvalidContext,
        "generation_ambiguous" => Reason::GenerationAmbiguous,
        "run_too_large" => Reason::RunTooLarge,
        "too_many_samples" => Reason::TooManySamples,
        "total_bytes" => Reason::TotalBytes,
        "missing_materialization_receipt" => Reason::MissingMaterializationReceipt,
        "ambiguous_materialization_receipt" => Reason::AmbiguousMaterializationReceipt,
        "invalid_materialization_receipt" => Reason::InvalidMaterializationReceipt,
        "incomplete_framing" => Reason::IncompleteFraming,
        "missing_framing_selection_evidence" => Reason::MissingFramingSelectionEvidence,
        "ambiguous_framing_selection_evidence" => Reason::AmbiguousFramingSelectionEvidence,
        "invalid_framing_selection_evidence" => Reason::InvalidFramingSelectionEvidence,
        "missing_framing_input_link" => Reason::MissingFramingInputLink,
        "ambiguous_framing_input_link" => Reason::AmbiguousFramingInputLink,
        "duplicate_receipt_frame_index" => Reason::DuplicateReceiptFrameIndex,
        "learning_prefix_message_count_limit" => Reason::LearningPrefixMessageCountLimit,
        "learning_prefix_aggregate_byte_limit" => Reason::LearningPrefixAggregateByteLimit,
        "learning_prefix_message_and_byte_limits" => Reason::LearningPrefixMessageAndByteLimits,
        _ => Reason::Other,
    }
}

pub(in crate::workbench::recovery_executor) fn record_cohort_enqueue(
    executor: &Executor<'_>,
    stage: RecoveryTransitionStage,
    source_id: &str,
    node_ids: &[u64],
    result: EnqueueOutcome,
) -> Result<(), RecoveryExecutionError> {
    let Some(progress) = &executor.job else {
        return Ok(());
    };
    let (outcome, reason, candidate_id) = match result {
        EnqueueOutcome::Queued(id)
        | EnqueueOutcome::Merged(id)
        | EnqueueOutcome::MergedNeedsContext(id) => (
            RecoveryTransitionOutcome::CohortAdmitted,
            RecoveryCohortReason::Admitted,
            Some(id),
        ),
        EnqueueOutcome::CycleSkipped { .. } => (
            RecoveryTransitionOutcome::CohortOmitted,
            RecoveryCohortReason::CoordinatorCycle,
            None,
        ),
        EnqueueOutcome::ResourceExhausted { .. } => (
            RecoveryTransitionOutcome::CohortOmitted,
            RecoveryCohortReason::CoordinatorLimit,
            None,
        ),
    };
    record_cohort(
        &progress.job,
        executor.case,
        &executor.coordinator,
        CohortObservation {
            stage,
            source_id: Some(source_id),
            input_node_id: node_ids.first().copied(),
            input_count: node_ids.len(),
            candidate_id,
            reason,
            outcome,
        },
    )
}

pub(in crate::workbench::recovery_executor) fn record_cohort_omission(
    executor: &Executor<'_>,
    stage: RecoveryTransitionStage,
    source_id: Option<&str>,
    input_node_id: Option<u64>,
    input_count: usize,
    reason: &str,
) -> Result<(), RecoveryExecutionError> {
    let Some(progress) = &executor.job else {
        return Ok(());
    };
    let reason = cohort_reason(reason);
    let outcome = match reason {
        RecoveryCohortReason::LearningPrefixMessageCountLimit
        | RecoveryCohortReason::LearningPrefixAggregateByteLimit
        | RecoveryCohortReason::LearningPrefixMessageAndByteLimits => {
            RecoveryTransitionOutcome::LearningSampleOmitted
        }
        _ => RecoveryTransitionOutcome::CohortOmitted,
    };
    record_cohort(
        &progress.job,
        executor.case,
        &executor.coordinator,
        CohortObservation {
            stage,
            source_id,
            input_node_id,
            input_count,
            candidate_id: None,
            reason,
            outcome,
        },
    )
}
