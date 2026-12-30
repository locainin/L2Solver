use super::{Fixture, TestResult, read_manifest};
use crate::publish;
use l2_workbench::job::{
    Counter, Job, MemoryBudget, MemoryClass, MemoryError, RecoveryCandidateSample,
    RecoveryFunnelAdmission, RecoveryFunnelAttribution, RecoveryFunnelEvent,
    RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
    RecoveryPublicationSample, RecoveryPublicationSourceBasis, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionSample, RecoveryTransitionStage,
};
use serde_json::Value;
use std::{fs, io};

fn sample(job: &Job, outcome: RecoveryTransitionOutcome) -> TestResult<RecoveryPublicationSample> {
    let snapshot = job.snapshot()?;
    let record = snapshot
        .recovery_transitions
        .records()
        .iter()
        .find(|r| r.stage() == RecoveryTransitionStage::Publication && r.outcome() == outcome)
        .ok_or("publication transition is missing")?;
    match record.sample() {
        Some(RecoveryTransitionSample::Publication(sample)) => Ok(*sample),
        _ => Err("publication identity sample is missing".into()),
    }
}

fn expected_source(fixture: &Fixture) -> TestResult<[u8; 32]> {
    l2_workbench::parse_sha256_digest(fixture.sha256_source()?)
        .ok_or_else(|| "invalid fixture source digest".into())
}

const fn funnel_candidate(input_node_id: u64) -> RecoveryCandidateSample {
    RecoveryCandidateSample {
        candidate_index: 0,
        input_node_id,
        input_blob_sha256: [1; 32],
        input_batch_sha256: [2; 32],
        task_sha256: [3; 32],
        input_count: 1,
        source_range: None,
        evidence_node_id: None,
    }
}

fn publish_artifact(fixture: &Fixture, job: &Job, bytes: &[u8]) -> TestResult {
    fixture
        .inspect()?
        .publish(&fixture.identity, job, |staging| {
            fixture.write_output(staging, "complete", bytes)
        })
        .map(|((), _)| ())
}

#[test]
fn successful_atomic_publication_binds_the_exact_artifact_and_source() -> TestResult {
    let fixture = Fixture::new()?;
    let job = Job::new("published result");
    let bytes = b"publication transition artifact";
    publish_artifact(&fixture, &job, bytes)?;

    let sample = sample(&job, RecoveryTransitionOutcome::Published)?;
    assert_eq!(sample.source_set_sha256, Some(expected_source(&fixture)?));
    assert_eq!(
        sample.source_basis,
        RecoveryPublicationSourceBasis::StagedManifest
    );
    assert_eq!(sample.artifact_count, Some(1));
    let artifact = sample.artifact.ok_or("published artifact is missing")?;
    assert_eq!(
        artifact.sha256,
        l2_workbench::parse_sha256_digest(&l2_workbench::sha256(bytes))
            .ok_or("invalid artifact digest")?
    );
    assert_eq!(artifact.byte_length, u64::try_from(bytes.len())?);
    assert_eq!(fs::read(fixture.output.join("artifact.bin"))?, bytes);
    Ok(())
}

#[test]
fn receipt_publication_obeys_and_reports_memory_budget() -> TestResult {
    let ok_fixture = Fixture::new()?;
    let memory = MemoryBudget::new(3 * 1024 * 1024);
    let bytes = b"small receipt artifact";
    publish_artifact(
        &ok_fixture,
        &Job::with_memory_budget("small receipt", &memory),
        bytes,
    )?;
    assert_eq!(fs::read(ok_fixture.output.join("artifact.bin"))?, bytes);
    ok_fixture.inspect()?;
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    let full_fixture = Fixture::new()?;
    let limit = 3 * 1024 * 1024;
    let tight = MemoryBudget::new(limit);
    let occupied = tight.try_reserve(MemoryClass::Base, limit)?;
    let error = publish_artifact(
        &full_fixture,
        &Job::with_memory_budget("receipt under pressure", &tight),
        b"unpublished artifact",
    )
    .err()
    .ok_or("publication should report the exhausted budget")?;
    assert!(matches!(
        crate::memory_error::find(error.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert!(!full_fixture.output.exists());
    drop(occupied);
    assert_eq!(tight.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn publication_retains_funnel_counts_when_candidate_details_exceed_receipt_limits() -> TestResult {
    let fixture = Fixture::new()?;
    let job = Job::new("bounded publication receipt");
    let worker = job.work_scope(&format!("{:064x}", 3))?;
    let input = RecoveryFunnelInput {
        node_id: 20,
        session_node_id: 30,
    };
    let mut candidate = funnel_candidate(input.node_id);
    worker.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: RecoveryFunnelIdentity {
            source_sha256: [4; 32],
            cohort_sha256: [5; 32],
        },
        inputs: &[input],
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Admitted(&candidate),
    })?;
    for index in 0..140_u8 {
        candidate.candidate_index = u64::from(index) + 1;
        candidate.task_sha256 = [index; 32];
        worker.record_recovery_funnel_candidate(RecoveryFunnelEvent {
            stage: RecoveryTransitionStage::Schema,
            outcome: RecoveryTransitionOutcome::Hypothesis,
            candidate: &candidate,
            input_nodes: &[input.node_id],
            parent_candidates: &[],
            attribution_complete: true,
            attribution: RecoveryFunnelAttribution::CandidateAndParents,
            validated_artifact_sha256: None,
        })?;
    }
    worker.increment(Counter::CandidatesExamined, 140)?;
    let bytes = b"bounded receipt artifact";
    publish_artifact(&fixture, &job, bytes)?;

    assert_eq!(fs::read(fixture.output.join("artifact.bin"))?, bytes);
    fixture.inspect()?;
    let manifest = read_manifest(&fixture.output)?;
    assert_eq!(
        manifest.pointer("/l2solver_result/job/counters/candidates_examined"),
        Some(&Value::from(140))
    );
    let schema = manifest
        .pointer("/l2solver_result/job/recovery_transitions/cohorts/0/stages")
        .and_then(Value::as_array)
        .and_then(|s| {
            s.iter()
                .find(|st| st.get("stage").and_then(Value::as_str) == Some("schema"))
        })
        .ok_or("schema stage is missing from the publication receipt")?;
    assert_eq!(schema.get("observed_candidates"), Some(&Value::from(140)));
    assert_eq!(
        schema.get("candidates_with_survivors"),
        Some(&Value::from(140))
    );
    assert_eq!(schema.get("omitted_candidates"), Some(&Value::from(0)));
    assert_eq!(
        manifest.pointer(
            "/l2solver_result/job/recovery_transitions/cohorts/0/checkpoint_omitted_hypotheses"
        ),
        Some(&Value::from(141))
    );
    // An oversized receipt still has an exact machine-readable diagnostic report
    assert_eq!(
        manifest
            .pointer("/recovery_diagnostics/cohorts/0/hypotheses")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(141)
    );
    Ok(())
}

#[test]
fn publication_reports_omitted_cohorts_when_the_compact_receipt_is_still_too_large() -> TestResult {
    let fixture = Fixture::new()?;
    let job = Job::new("large bounded publication receipt");
    let worker = job.work_scope(&format!("{:064x}", 4))?;
    for index in 0..64_u8 {
        let inputs: Vec<_> = (0..128_u64)
            .map(|off| {
                let id = u64::from(index) * 128 + off + 1;
                RecoveryFunnelInput {
                    node_id: id,
                    session_node_id: id,
                }
            })
            .collect();
        let candidate = funnel_candidate(inputs.first().ok_or("cohort input missing")?.node_id);
        worker.register_recovery_cohort(RecoveryFunnelRegistration {
            identity: RecoveryFunnelIdentity {
                source_sha256: [4; 32],
                cohort_sha256: [index; 32],
            },
            total_inputs: inputs.len(),
            inputs: &inputs,
            admission: RecoveryFunnelAdmission::Admitted(&candidate),
        })?;
    }
    worker.increment(Counter::Cohorts, 64)?;
    worker.record_recovery_transition(RecoveryTransition {
        stage: RecoveryTransitionStage::Schema,
        outcome: RecoveryTransitionOutcome::Hypothesis,
        sample: None,
    })?;
    let bytes = b"large bounded receipt artifact";
    publish_artifact(&fixture, &job, bytes)?;

    assert_eq!(fs::read(fixture.output.join("artifact.bin"))?, bytes);
    fixture.inspect()?;
    let manifest = read_manifest(&fixture.output)?;
    assert_eq!(
        manifest.pointer("/l2solver_result/job/counters/cohorts"),
        Some(&Value::from(64))
    );
    assert!(
        manifest
            .pointer("/l2solver_result/job/recovery_transitions/records")
            .and_then(Value::as_array)
            .is_some_and(|records| records.iter().any(|r| {
                r.get("stage").and_then(Value::as_str) == Some("schema")
                    && r.get("outcome").and_then(Value::as_str) == Some("hypothesis")
            }))
    );
    for (reason, expected) in [
        ("receipt_size", 64),
        ("checkpoint_size", 0),
        ("memory_admission", 0),
    ] {
        assert_eq!(
            manifest.pointer(&format!(
                "/l2solver_result/job/recovery_transitions/funnel_omission_reasons/{reason}"
            )),
            Some(&Value::from(expected))
        );
    }
    // Scoped identities are digest ordered. Check the complete set of retained
    // sessions independently of the position of a particular cohort
    let rows = manifest
        .pointer("/recovery_diagnostics/cohorts")
        .and_then(Value::as_array)
        .ok_or("missing cohort report")?;
    assert_eq!(rows.len(), 64);
    let mut sessions = Vec::new();
    for row in rows {
        let ids = row
            .get("sessions")
            .and_then(Value::as_array)
            .ok_or("sessions")?;
        assert_eq!(ids.len(), 128);
        sessions.extend(ids.iter().filter_map(Value::as_u64));
    }
    sessions.sort_unstable();
    assert!(sessions.into_iter().eq(1..=8192));
    Ok(())
}

#[test]
fn failed_and_uncertain_publications_record_typed_transitions() -> TestResult {
    let fixture = Fixture::new()?;
    let job = Job::new("failed result");
    let res = fixture.inspect()?.publish(&fixture.identity, &job, |_| {
        Err::<(), _>(io::Error::other("synthetic writer failure").into())
    });
    assert!(res.is_err());
    assert!(!fixture.output.exists());
    let failed = sample(&job, RecoveryTransitionOutcome::PublicationFailed)?;
    assert_eq!(failed.source_set_sha256, Some(expected_source(&fixture)?));
    assert_eq!(
        failed.source_basis,
        RecoveryPublicationSourceBasis::RequestedIdentity
    );
    assert_eq!(failed.artifact, None);
    assert_eq!(failed.artifact_count, None);

    #[cfg(target_os = "linux")]
    {
        let sync_fixture = Fixture::new()?;
        let sync_job = Job::new("uncertain durability");
        publish::test_hooks::TEST_FAULT
            .with(|slot| slot.set(Some(publish::test_hooks::TestFault::DirectorySync)));
        let bytes = b"committed before sync failure";
        assert!(publish_artifact(&sync_fixture, &sync_job, bytes).is_err());
        assert_eq!(fs::read(sync_fixture.output.join("artifact.bin"))?, bytes);
        let sync = sample(
            &sync_job,
            RecoveryTransitionOutcome::PublishedDurabilityUncertain,
        )?;
        assert_eq!(
            sync.source_set_sha256,
            Some(expected_source(&sync_fixture)?)
        );
        assert_eq!(
            sync.artifact.map(|a| a.sha256),
            l2_workbench::parse_sha256_digest(&l2_workbench::sha256(bytes))
        );
    }

    let replace_job = Job::new("uncertain replacement");
    let result: Result<(), publish::DirectoryPublishError> = Err(
        publish::DirectoryPublishError::PublishedReplacementUncertain {
            source: io::Error::other("synthetic replacement uncertainty"),
            retained_path: std::path::PathBuf::from("private-recovery-name"),
        },
    );
    crate::publication_transition::record_result(
        &replace_job,
        &result,
        crate::publication_transition::initial_sample(None),
    );
    let recorded = sample(
        &replace_job,
        RecoveryTransitionOutcome::PublishedReplacementUncertain,
    )?;
    assert_eq!(recorded.source_set_sha256, None);
    assert!(!serde_json::to_string(&replace_job.snapshot()?)?.contains("private-recovery-name"));
    Ok(())
}
