use crate::support::TestResult;
use l2_workbench::job::{
    Job, RecoveryCandidateSample, RecoveryCohortReason, RecoveryCohortSample,
    RecoveryFunnelAdmission, RecoveryFunnelIdentity, RecoveryFunnelInput,
    RecoveryFunnelRegistration, RecoveryTransition, RecoveryTransitionOutcome,
    RecoveryTransitionSample, RecoveryTransitionStage,
};
use serde_json::{Value, json};

pub(super) const fn candidate_sample(candidate_index: u64) -> RecoveryCandidateSample {
    RecoveryCandidateSample {
        candidate_index,
        input_node_id: 7,
        input_blob_sha256: [0x42; 32],
        input_batch_sha256: [0x24; 32],
        task_sha256: [0x13; 32],
        source_range: None,
        input_count: 2,
        evidence_node_id: Some(11),
    }
}

pub const fn sample(candidate_index: u64) -> RecoveryTransitionSample {
    RecoveryTransitionSample::Candidate(candidate_sample(candidate_index))
}

pub(super) const fn cohort_id(cohort_byte: u8) -> RecoveryFunnelIdentity {
    RecoveryFunnelIdentity {
        source_sha256: [1; 32],
        cohort_sha256: [cohort_byte; 32],
    }
}

pub(super) const DEFAULT_INPUTS: [RecoveryFunnelInput; 1] = [RecoveryFunnelInput {
    node_id: 20,
    session_node_id: 30,
}];

pub(super) fn transitions_wire(job: &Job) -> TestResult<Value> {
    Ok(serde_json::to_value(job.snapshot()?.recovery_transitions)?)
}

pub(super) fn find_stage<'a>(stages: &'a Value, name: &str) -> TestResult<&'a Value> {
    stages
        .as_array()
        .and_then(|arr| arr.iter().find(|s| s.get("stage") == Some(&json!(name))))
        .ok_or_else(|| format!("stage {name} is missing").into())
}

pub(super) fn register_default(
    job: &Job,
    identity: RecoveryFunnelIdentity,
    total_inputs: usize,
    admission: RecoveryFunnelAdmission<'_>,
) -> TestResult {
    job.register_recovery_cohort(RecoveryFunnelRegistration {
        identity,
        inputs: &DEFAULT_INPUTS,
        total_inputs,
        admission,
    })?;
    Ok(())
}

pub(super) const fn cohort_sample(
    source_sha256: Option<[u8; 32]>,
    node_id: u64,
    input_blob_sha256: Option<[u8; 32]>,
    reason: RecoveryCohortReason,
) -> RecoveryTransitionSample {
    RecoveryTransitionSample::Cohort(RecoveryCohortSample {
        source_sha256,
        input_node_id: Some(node_id),
        input_blob_sha256,
        input_count: 1,
        candidate_index: None,
        input_batch_sha256: None,
        task_sha256: None,
        reason,
    })
}

pub(super) fn record_transition(
    job: &Job,
    stage: RecoveryTransitionStage,
    outcome: RecoveryTransitionOutcome,
    sample: RecoveryTransitionSample,
) -> TestResult {
    job.record_recovery_transition(RecoveryTransition {
        stage,
        outcome,
        sample: Some(sample),
    })?;
    Ok(())
}
