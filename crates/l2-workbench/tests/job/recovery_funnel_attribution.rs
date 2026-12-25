use super::recovery_transition::sample;
use crate::support::TestResult;
use l2_workbench::job::{
    Job, RecoveryArtifactSample, RecoveryCandidateSample, RecoveryFunnelAdmission,
    RecoveryFunnelAttribution, RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput,
    RecoveryFunnelRegistration, RecoveryPublicationSample, RecoveryPublicationSourceBasis,
    RecoveryTransition, RecoveryTransitionOutcome, RecoveryTransitionSample,
    RecoveryTransitionStage, WorkSnapshot,
};
use serde_json::{Value, json};

type CohortFixture = (Job, Vec<Job>, Vec<RecoveryCandidateSample>);

fn first_artifact(candidates: &[RecoveryCandidateSample]) -> TestResult<RecoveryArtifactSample> {
    Ok(RecoveryArtifactSample {
        sha256: candidates
            .first()
            .ok_or("candidate is missing")?
            .input_blob_sha256,
        byte_length: 5,
    })
}

fn independently_validated_cohorts() -> TestResult<CohortFixture> {
    let job = Job::new("independently validated cohorts");
    let mut workers = Vec::new();
    let mut candidates = Vec::new();
    for index in 1..=2_u8 {
        let worker = job.work_scope(&format!("{index:064x}"))?;
        let input = RecoveryFunnelInput {
            node_id: u64::from(index) + 20,
            session_node_id: u64::from(index) + 30,
        };
        let RecoveryTransitionSample::Candidate(base) = sample(u64::from(index)) else {
            return Err("test candidate is missing".into());
        };
        let candidate = RecoveryCandidateSample {
            input_node_id: input.node_id,
            input_blob_sha256: [index; 32],
            input_batch_sha256: [index; 32],
            task_sha256: [index + 2; 32],
            input_count: 1,
            ..base
        };
        worker.register_recovery_cohort(RecoveryFunnelRegistration {
            identity: RecoveryFunnelIdentity {
                source_sha256: [1; 32],
                cohort_sha256: [2; 32],
            },
            inputs: &[input],
            total_inputs: 1,
            admission: RecoveryFunnelAdmission::Admitted(&candidate),
        })?;
        worker.record_recovery_funnel_candidate(RecoveryFunnelEvent {
            stage: RecoveryTransitionStage::Validation,
            outcome: RecoveryTransitionOutcome::Validated,
            candidate: &candidate,
            input_nodes: &[input.node_id],
            parent_candidates: &[],
            attribution_complete: true,
            attribution: RecoveryFunnelAttribution::CandidateAndParents,
            validated_artifact_sha256: Some(candidate.input_blob_sha256),
        })?;
        workers.push(worker);
        candidates.push(candidate);
    }
    Ok((job, workers, candidates))
}

fn record_publication_outcome(
    job: &Job,
    outcome: RecoveryTransitionOutcome,
    artifact: Option<RecoveryArtifactSample>,
    artifact_count: Option<u64>,
) -> TestResult {
    job.record_recovery_transition(RecoveryTransition {
        stage: RecoveryTransitionStage::Publication,
        outcome,
        sample: Some(RecoveryTransitionSample::Publication(
            RecoveryPublicationSample {
                source_set_sha256: None,
                source_basis: RecoveryPublicationSourceBasis::Unavailable,
                artifact,
                artifact_count,
            },
        )),
    })?;
    Ok(())
}

fn record_publication(
    job: &Job,
    artifact: Option<RecoveryArtifactSample>,
    artifact_count: Option<u64>,
) -> TestResult {
    record_publication_outcome(
        job,
        RecoveryTransitionOutcome::Published,
        artifact,
        artifact_count,
    )
}

fn assert_publication_lower_bound(wire: &Value, expected: bool) -> TestResult {
    let stage = wire
        .get("funnel_stages")
        .and_then(Value::as_array)
        .and_then(|stages| {
            stages
                .iter()
                .find(|s| s.get("stage") == Some(&json!("publication")))
        })
        .ok_or("publication stage is missing")?;
    assert_eq!(stage.get("counts_are_lower_bounds"), Some(&json!(expected)));
    assert_eq!(
        wire.pointer("/publication_attribution/complete"),
        Some(&json!(!expected))
    );
    Ok(())
}

#[test]
fn source_registration_without_an_admission_outcome_stays_unknown() -> TestResult {
    let job = Job::new("unresolved cohort admission");
    let input = RecoveryFunnelInput {
        node_id: 20,
        session_node_id: 30,
    };
    job.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: RecoveryFunnelIdentity {
            source_sha256: [1; 32],
            cohort_sha256: [2; 32],
        },
        inputs: &[input],
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    let wire = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
    let cohort = wire.pointer("/cohorts/0").ok_or("cohort is missing")?;
    assert_eq!(
        (cohort.get("sessions"), cohort.get("last_viable_stage")),
        (Some(&json!([30])), Some(&json!(null)))
    );
    let stage = cohort
        .get("stages")
        .and_then(Value::as_array)
        .and_then(|stages| {
            stages
                .iter()
                .find(|s| s.get("stage") == Some(&json!("cohort")))
        })
        .ok_or("cohort stage is missing")?;
    assert_eq!(
        (
            stage.get("candidates_with_survivors"),
            stage.get("omitted_candidates"),
            stage.get("search_complete_within_plan")
        ),
        (Some(&json!(0)), Some(&json!(0)), Some(&json!(null)))
    );
    Ok(())
}

#[test]
fn publication_samples_collapsed_events_and_omission_attribution() -> TestResult {
    // 1. One sample from a 2-artifact set reports 1 unrepresented artifact & splits cohort stages
    let (job, _workers, candidates) = independently_validated_cohorts()?;
    record_publication(&job, Some(first_artifact(&candidates)?), Some(2))?;
    let wire = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
    assert_publication_lower_bound(&wire, true)?;
    assert_eq!(
        (
            wire.pointer("/publication_attribution/basis"),
            wire.pointer("/publication_attribution/unrepresented_artifacts_at_least"),
            wire.pointer("/publication_attribution/unrepresented_events")
        ),
        (
            Some(&json!("artifact_digest")),
            Some(&json!(1)),
            Some(&json!(0))
        )
    );
    let stages = wire
        .get("cohorts")
        .and_then(Value::as_array)
        .ok_or("cohorts missing")?;
    assert_eq!(
        stages
            .iter()
            .filter(|c| c.get("last_viable_stage") == Some(&json!("publication")))
            .count(),
        1
    );
    assert_eq!(
        stages
            .iter()
            .filter(|c| c.get("last_viable_stage") == Some(&json!("validation")))
            .count(),
        1
    );

    // 2. Collapsed cross-scope publication events stay lower-bounded
    let (job, _workers, candidates) = independently_validated_cohorts()?;
    for candidate in candidates {
        record_publication(
            &job,
            Some(RecoveryArtifactSample {
                sha256: candidate.input_blob_sha256,
                byte_length: 5,
            }),
            Some(1),
        )?;
    }
    let wire = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
    assert_publication_lower_bound(&wire, true)?;
    assert_eq!(
        (
            wire.pointer("/publication_attribution/unrepresented_events"),
            wire.pointer("/publication_attribution/artifact_count_unknown_events")
        ),
        (Some(&json!(1)), Some(&json!(1)))
    );
    Ok(())
}

#[test]
fn publication_missing_failed_contradictory_and_exact_sets() -> TestResult {
    // Missing examples, failed publications, and contradictory counts stay at validation
    for (outcome, with_artifact, count, omitted, unknown, check_validation) in [
        (
            RecoveryTransitionOutcome::Published,
            false,
            Some(2),
            Some(2),
            Some(0),
            false,
        ),
        (
            RecoveryTransitionOutcome::Published,
            false,
            None,
            Some(0),
            Some(1),
            false,
        ),
        (
            RecoveryTransitionOutcome::PublicationFailed,
            true,
            Some(2),
            Some(1),
            None,
            true,
        ),
        (
            RecoveryTransitionOutcome::Published,
            true,
            Some(0),
            None,
            Some(1),
            true,
        ),
    ] {
        let (job, _workers, candidates) = independently_validated_cohorts()?;
        let artifact = if with_artifact {
            Some(first_artifact(&candidates)?)
        } else {
            None
        };
        record_publication_outcome(&job, outcome, artifact, count)?;
        let wire = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
        assert_publication_lower_bound(&wire, true)?;
        if let Some(val) = omitted {
            assert_eq!(
                wire.pointer("/publication_attribution/unrepresented_artifacts_at_least"),
                Some(&json!(val))
            );
        }
        if let Some(val) = unknown {
            assert_eq!(
                wire.pointer("/publication_attribution/artifact_count_unknown_events"),
                Some(&json!(val))
            );
        }
        if check_validation {
            let cohorts = wire
                .get("cohorts")
                .and_then(Value::as_array)
                .ok_or("cohorts missing")?;
            assert!(
                !cohorts.is_empty()
                    && cohorts
                        .iter()
                        .all(|c| c.get("last_viable_stage") == Some(&json!("validation")))
            );
        }
    }

    // 4. Exact or empty publication sets report complete sample coverage
    for has_artifact in [true, false] {
        let (job, _workers, candidates) = independently_validated_cohorts()?;
        let artifact = if has_artifact {
            Some(first_artifact(&candidates)?)
        } else {
            None
        };
        record_publication(&job, artifact, Some(u64::from(has_artifact)))?;
        let wire = serde_json::to_value(job.snapshot()?.recovery_transitions)?;
        assert_publication_lower_bound(&wire, false)?;
    }
    Ok(())
}

#[test]
fn compacted_and_minimal_checkpoints_preserve_publication_attribution_bounds() -> TestResult {
    // 1. Compacted validation identities leave publication correlation unknown
    let (_job, workers, candidates) = independently_validated_cohorts()?;
    let worker = workers.first().ok_or("worker is missing")?;
    let inputs: Vec<_> = (1000..1256)
        .map(|node_id| RecoveryFunnelInput {
            node_id,
            session_node_id: 31,
        })
        .collect();
    worker.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: RecoveryFunnelIdentity {
            source_sha256: [1; 32],
            cohort_sha256: [2; 32],
        },
        inputs: &inputs,
        total_inputs: inputs.len(),
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    let projected = serde_json::to_value(worker.work_snapshot()?.checkpoint_view(8 * 1024))?;
    assert_eq!(
        projected.pointer("/counts/recovery_transitions/checkpoint_projection_version"),
        Some(&json!(1)),
        "the test must exercise compact projection"
    );
    let resumed = Job::new("compacted validation");
    resumed
        .work_scope(&format!("{:064x}", 1_u8))?
        .restore_work(serde_json::from_value::<WorkSnapshot>(projected)?)?;
    record_publication(&resumed, Some(first_artifact(&candidates)?), Some(1))?;
    let wire = serde_json::to_value(resumed.snapshot()?.recovery_transitions)?;
    assert_publication_lower_bound(&wire, true)?;
    assert_eq!(
        (
            wire.pointer("/publication_attribution/validation_identities_unavailable"),
            wire.pointer("/cohorts/0/last_viable_stage")
        ),
        (Some(&json!(true)), Some(&json!("validation")))
    );

    // 2. Minimal checkpoint preserves demonstrated missing artifacts
    let (_job, workers, candidates) = independently_validated_cohorts()?;
    let worker = workers.first().ok_or("worker is missing")?;
    record_publication(worker, Some(first_artifact(&candidates)?), Some(2))?;
    let projected = serde_json::to_value(worker.work_snapshot()?.checkpoint_view(0))?;
    assert_eq!(
        projected.pointer(
            "/counts/recovery_transitions/publication_attribution/unrepresented_artifacts_at_least"
        ),
        Some(&json!(1)),
        "a minimal checkpoint must preserve a demonstrated missing artifact"
    );
    let resumed = Job::new("minimal publication checkpoint");
    resumed
        .work_scope(&format!("{:064x}", 1_u8))?
        .restore_work(serde_json::from_value::<WorkSnapshot>(projected)?)?;
    let wire = serde_json::to_value(resumed.snapshot()?.recovery_transitions)?;
    assert_eq!(
        (
            wire.pointer("/publication_attribution/unrepresented_artifacts_at_least"),
            wire.pointer("/publication_attribution/complete")
        ),
        (Some(&json!(1)), Some(&json!(false)))
    );
    Ok(())
}
