use super::candidate::{candidate_sample, input_batch_digest, parse_digest, source_range};
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError, record_discovery::RecordFrameInput,
};
use l2_workbench::{
    job::{
        MAX_RECOVERY_FUNNEL_INPUTS, RecoveryFunnelAdmission, RecoveryFunnelIdentity,
        RecoveryFunnelInput, RecoveryFunnelRegistration, RecoveryTransitionOutcome,
        RecoveryTransitionStage,
    },
    protocol::Direction,
    recovery::{EnqueueOutcome, RecoveryCandidateId, RecoveryError},
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor) struct FunnelCohortKey<'a> {
    pub source_id: &'a str,
    pub scope: &'a str,
    pub endpoints: &'a str,
    pub direction: Direction,
}

pub(in crate::workbench::recovery_executor) fn register_funnel_cohort(
    executor: &Executor<'_>,
    key: FunnelCohortKey<'_>,
    inputs: impl Iterator<Item = RecoveryFunnelInput>,
    total_inputs: usize,
    result: EnqueueOutcome,
) -> Result<(), RecoveryExecutionError> {
    let Some(progress) = &executor.job else {
        return Ok(());
    };
    let identity = funnel_identity(key)?;
    let inputs = inputs.take(MAX_RECOVERY_FUNNEL_INPUTS).collect::<Vec<_>>();
    let candidate_id = match result {
        EnqueueOutcome::Queued(id)
        | EnqueueOutcome::Merged(id)
        | EnqueueOutcome::MergedNeedsContext(id) => Some(id),
        _ => None,
    };
    let candidate = candidate_id
        .map(|id| {
            let candidate = executor
                .coordinator
                .candidate(id)
                .ok_or(RecoveryError::UnknownCandidate { id })?;
            candidate_sample(executor.case, id, candidate, None)
        })
        .transpose()?;
    let admission = match result {
        EnqueueOutcome::Queued(_)
        | EnqueueOutcome::Merged(_)
        | EnqueueOutcome::MergedNeedsContext(_) => RecoveryFunnelAdmission::Admitted(
            candidate.as_ref().ok_or(RecoveryError::InvariantFailure)?,
        ),
        EnqueueOutcome::CycleSkipped { .. } => RecoveryFunnelAdmission::CycleSkipped,
        EnqueueOutcome::ResourceExhausted { .. } => RecoveryFunnelAdmission::ResourceExhausted,
    };
    progress
        .job
        .register_recovery_cohort(RecoveryFunnelRegistration {
            identity,
            inputs: &inputs,
            total_inputs,
            admission,
        })?;
    Ok(())
}

fn funnel_identity(
    key: FunnelCohortKey<'_>,
) -> Result<RecoveryFunnelIdentity, RecoveryExecutionError> {
    let source_sha256 = parse_digest(key.source_id)?;
    let mut digest = Sha256::new();
    digest.update(b"l2-recovery-funnel-cohort-v1\0");
    digest.update(source_sha256);
    for field in [key.scope, key.endpoints] {
        digest.update(
            u64::try_from(field.len())
                .map_err(|_| RecoveryError::InvariantFailure)?
                .to_be_bytes(),
        );
        digest.update(field.as_bytes());
    }
    let mut writer = crate::io_writers::DigestWriter::from_digest(digest);
    serde_json::to_writer(&mut writer, &key.direction)
        .map_err(|_| RecoveryError::IdentityEncoding)?;
    Ok(RecoveryFunnelIdentity {
        source_sha256,
        cohort_sha256: writer.finalize_bytes(),
    })
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor) struct FunnelSchemaReport<'a> {
    pub key: FunnelCohortKey<'a>,
    pub candidate_id: RecoveryCandidateId,
    pub report_node: u64,
    pub result: &'a str,
    pub reason: Option<&'a str>,
    pub exhaustive: bool,
    pub inputs: &'a [RecordFrameInput],
}

pub(in crate::workbench::recovery_executor) fn record_funnel_schema_report(
    executor: &Executor<'_>,
    report: FunnelSchemaReport<'_>,
) -> Result<(), RecoveryExecutionError> {
    let Some(progress) = &executor.job else {
        return Ok(());
    };
    let FunnelSchemaReport {
        key,
        candidate_id,
        report_node,
        result,
        reason,
        exhaustive,
        inputs,
    } = report;
    let identity = funnel_identity(key)?;
    let candidate = executor
        .coordinator
        .candidate(candidate_id)
        .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
    let mut sample = candidate_sample(executor.case, candidate_id, candidate, Some(report_node))?;
    let first = inputs.first().ok_or(RecoveryError::InvariantFailure)?;
    // A family report represents its selected input batch, not the enclosing mixed batch
    sample.input_node_id = first.node_id;
    sample.input_blob_sha256 = parse_digest(&first.blob_id)?;
    sample.source_range = source_range(executor.case, first.node_id)?;
    sample.input_count =
        u64::try_from(inputs.len()).map_err(|_| RecoveryError::InvariantFailure)?;
    sample.input_batch_sha256 = input_batch_digest(
        inputs.len(),
        inputs
            .iter()
            .map(|input| (input.blob_id.as_str(), std::slice::from_ref(&input.node_id))),
    )?;
    let mut outcomes = vec![RecoveryTransitionOutcome::ReportRetained];
    if result == "hypotheses_found" {
        outcomes.push(RecoveryTransitionOutcome::Hypothesis);
    }
    match reason {
        Some("insufficient_training_messages") => {
            outcomes.push(RecoveryTransitionOutcome::InsufficientTrainingMessages);
        }
        Some("no_structural_candidate_space") => {
            outcomes.push(RecoveryTransitionOutcome::NoStructuralCandidateSpace);
        }
        Some("no_schema_survived_strict_parsing") => {
            outcomes.push(RecoveryTransitionOutcome::NoSchemaSurvivedStrictParsing);
        }
        _ => {}
    }
    outcomes.push(if exhaustive {
        RecoveryTransitionOutcome::SearchCompleteWithinPlan
    } else {
        RecoveryTransitionOutcome::WorkOmitted
    });
    for outcome in outcomes {
        progress.job.record_recovery_funnel_cohort_candidate(
            identity,
            RecoveryTransitionStage::Schema,
            outcome,
            sample,
        )?;
    }
    Ok(())
}
