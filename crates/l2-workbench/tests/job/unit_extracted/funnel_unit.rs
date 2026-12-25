use super::super::{RecoveryCandidateSample, RecoveryTransitionOutcome, RecoveryTransitionStage};
use super::*;

fn sample_identity(byte: u8) -> RecoveryFunnelIdentity {
    RecoveryFunnelIdentity {
        source_sha256: [byte; 32],
        cohort_sha256: [byte.wrapping_add(1); 32],
    }
}

fn sample_candidate(index: u64, batch: u8, task: u8) -> RecoveryCandidateSample {
    RecoveryCandidateSample {
        candidate_index: index,
        input_node_id: 1,
        input_blob_sha256: [batch; 32],
        input_batch_sha256: [batch; 32],
        task_sha256: [task; 32],
        source_range: None,
        input_count: 1,
        evidence_node_id: Some(index),
    }
}

#[test]
fn frozen_funnel_respects_merge_compact_and_omit() {
    let mut left = Funnel::default();
    left.register(RecoveryFunnelRegistration {
        identity: sample_identity(1),
        inputs: &[RecoveryFunnelInput {
            node_id: 10,
            session_node_id: 20,
        }],
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Admitted(&sample_candidate(1, 1, 1)),
    });
    left.freeze(None);

    // Merging into a frozen funnel preserves existing frozen cohorts
    let mut right = Funnel::default();
    right.register(RecoveryFunnelRegistration {
        identity: sample_identity(2),
        inputs: &[RecoveryFunnelInput {
            node_id: 30,
            session_node_id: 40,
        }],
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Admitted(&sample_candidate(2, 2, 2)),
    });
    left.merge(right);
    assert_eq!(left.cohorts().len(), 2);

    // Compacting a frozen funnel compacts its frozen cohorts
    let mut compacted = left.clone();
    compacted.freeze(None);
    compacted.compact_checkpoint();
    assert_eq!(compacted.cohorts().len(), 2);
    assert!(
        compacted
            .cohorts()
            .iter()
            .all(|cohort| cohort.checkpoint.is_some() && cohort.hypotheses.is_empty())
    );

    // Omitting a frozen funnel clears frozen cohorts and counts them
    let mut omitted = left;
    omitted.freeze(None);
    omitted.omit_cohorts(FunnelOmissionReason::CheckpointSize);
    assert_eq!(omitted.cohorts(), []);
    assert_eq!(omitted.omission_reasons.checkpoint_size, 2);
}

#[test]
fn validated_artifact_sha256_is_order_independent() {
    let candidate = sample_candidate(7, 3, 4);
    let small = [0x11; 32];
    let large = [0xee; 32];

    let mut forward = Cohort::new(sample_identity(1));
    forward.record(
        RecoveryTransitionStage::Validation,
        RecoveryTransitionOutcome::Validated,
        candidate,
        Some(small),
    );
    forward.record(
        RecoveryTransitionStage::Validation,
        RecoveryTransitionOutcome::Validated,
        candidate,
        Some(large),
    );

    let mut reverse = Cohort::new(sample_identity(1));
    reverse.record(
        RecoveryTransitionStage::Validation,
        RecoveryTransitionOutcome::Validated,
        candidate,
        Some(large),
    );
    reverse.record(
        RecoveryTransitionStage::Validation,
        RecoveryTransitionOutcome::Validated,
        candidate,
        Some(small),
    );

    assert_eq!(forward.hypotheses, reverse.hypotheses);
    assert_eq!(
        forward
            .hypotheses
            .first()
            .and_then(|item| item.validated_artifact_sha256),
        Some(small)
    );
}
