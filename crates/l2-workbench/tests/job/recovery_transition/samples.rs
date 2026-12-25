use super::helpers::{cohort_sample, record_transition, sample};
use crate::support::TestResult;
use l2_workbench::job::{
    Job, JobSnapshot, RecoveryArtifactSample, RecoveryCohortReason, RecoveryPublicationSample,
    RecoveryPublicationSourceBasis, RecoveryTransition, RecoveryTransitionOutcome,
    RecoveryTransitionSample, RecoveryTransitionStage,
};
use serde_json::{Value, json};

#[test]
fn transition_summary_checkpoint_round_trip_and_invalid_wire_rejections() -> TestResult {
    let job = Job::new("diagnostic transitions");
    for outcome in [
        RecoveryTransitionOutcome::Contradicted,
        RecoveryTransitionOutcome::WorkOmitted,
        RecoveryTransitionOutcome::Contradicted,
    ] {
        job.record_recovery_transition(RecoveryTransition {
            stage: RecoveryTransitionStage::Assembly,
            outcome,
            sample: Some(sample(4)),
        })?;
    }
    let snapshot = job.snapshot()?;
    let records = snapshot.recovery_transitions.records();
    assert_eq!(records.len(), 2);
    assert!(records.iter().any(|r| {
        r.stage() == RecoveryTransitionStage::Assembly
            && r.outcome() == RecoveryTransitionOutcome::Contradicted
            && r.count() == 2
            && r.sample() == Some(&sample(4))
    }));
    assert!(
        records
            .iter()
            .any(|r| { r.outcome() == RecoveryTransitionOutcome::WorkOmitted && r.count() == 1 })
    );

    // Round trip through JSON and restore
    let decoded: JobSnapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot)?)?;
    let resumed = Job::new("resumed");
    resumed.restore(decoded)?;
    assert_eq!(
        resumed.snapshot()?.recovery_transitions,
        snapshot.recovery_transitions
    );

    // Reject duplicate transition categories and invalid digest
    let base_wire = serde_json::to_value(&snapshot)?;
    let mut dup_wire = base_wire.clone();
    let recs = dup_wire
        .pointer_mut("/recovery_transitions/records")
        .and_then(Value::as_array_mut)
        .ok_or("missing records")?;
    recs.push(recs.first().ok_or("missing first record")?.clone());
    assert!(serde_json::from_value::<JobSnapshot>(dup_wire).is_err());

    let mut bad_digest = base_wire;
    *bad_digest
        .pointer_mut("/recovery_transitions/records/0/sample/detail/input_blob_sha256")
        .ok_or("missing input digest")? = json!("A".repeat(64));
    assert!(serde_json::from_value::<JobSnapshot>(bad_digest).is_err());
    Ok(())
}

#[test]
fn cohort_and_publication_samples_keep_identities_and_order_independence() -> TestResult {
    let pub_sample = RecoveryTransitionSample::Publication(RecoveryPublicationSample {
        source_set_sha256: Some([0x31; 32]),
        source_basis: RecoveryPublicationSourceBasis::StagedManifest,
        artifact: Some(RecoveryArtifactSample {
            sha256: [0x52; 32],
            byte_length: 7,
        }),
        artifact_count: Some(1),
    });
    let job = Job::new("source and artifact diagnostics");
    let qualified_init = cohort_sample(
        Some([0x31; 32]),
        17,
        Some([0x42; 32]),
        RecoveryCohortReason::MissingContext,
    );
    record_transition(
        &job,
        RecoveryTransitionStage::Framing,
        RecoveryTransitionOutcome::CohortOmitted,
        qualified_init,
    )?;
    record_transition(
        &job,
        RecoveryTransitionStage::Publication,
        RecoveryTransitionOutcome::Published,
        pub_sample,
    )?;
    let snapshot = job.snapshot()?;
    let wire = serde_json::to_value(&snapshot)?;
    let records = wire
        .pointer("/recovery_transitions/records")
        .and_then(Value::as_array)
        .ok_or("transition records are missing")?;
    for kind in ["cohort", "publication"] {
        assert!(
            records
                .iter()
                .any(|r| r.pointer("/sample/kind").and_then(Value::as_str) == Some(kind))
        );
    }
    assert_eq!(
        serde_json::from_value::<JobSnapshot>(wire)?.recovery_transitions,
        snapshot.recovery_transitions
    );

    let unqualified = cohort_sample(None, 1, None, RecoveryCohortReason::MissingSource);
    let qualified = cohort_sample(
        Some([7; 32]),
        2,
        Some([8; 32]),
        RecoveryCohortReason::MissingContext,
    );
    let (first, second) = (Job::new("forward"), Job::new("reverse"));
    for (j, pair) in [
        (&first, [unqualified, qualified]),
        (&second, [qualified, unqualified]),
    ] {
        for s in pair {
            record_transition(
                j,
                RecoveryTransitionStage::Framing,
                RecoveryTransitionOutcome::CohortOmitted,
                s,
            )?;
        }
    }
    let f = first.snapshot()?.recovery_transitions;
    assert_eq!(f, second.snapshot()?.recovery_transitions);
    assert_eq!(
        f.records()
            .first()
            .and_then(l2_workbench::job::RecoveryTransitionRecord::sample),
        Some(&qualified)
    );
    Ok(())
}
