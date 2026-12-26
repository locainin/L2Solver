use super::*;

#[test]
fn funnel_keeps_separate_cohorts_and_sessions_with_observed_schema_survivors() -> TestResult<()> {
    let first = aligned_archive(b"funnel first cohort private bytes")?;
    let second = aligned_archive(b"funnel second cohort private bytes")?;
    let mut case = Case::new();
    let source = capture(&mut case, "funnel separate cohorts")?;
    let sessions = add_unframed_sessions(
        &mut case,
        &source,
        vec![
            (
                "first",
                vec![
                    message_parts(&first, *b"A5m")?,
                    message_parts(&first, *b"B6n")?,
                ],
            ),
            (
                "second",
                vec![
                    message_parts(&second, *b"C7p")?,
                    message_parts(&second, *b"D8q")?,
                ],
            ),
        ],
    )?;
    let mut policy = normal_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 11 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let job = Job::new("cohort funnel");
    let progress = JobProgress::new(job.clone());
    execute_internal(&mut case, &plan, &policy, true, Some(&progress), None, None)?;

    let encoded = serde_json::to_string(&job.snapshot()?.recovery_transitions)?;
    assert!(
        !encoded.contains("private bytes"),
        "diagnostics must not contain captured bytes"
    );
    let summary: serde_json::Value = serde_json::from_str(&encoded)?;
    assert_distinct_funnel_cohorts(&summary, &source, &sessions)
}

#[test]
fn independent_alternative_order_reaches_schema_assembly_and_exact_validated_artifacts()
-> TestResult<()> {
    let archives = [
        aligned_archive(b"first external session")?,
        aligned_archive(b"second external session")?,
    ];
    let sessions = vec![
        message_parts(&archives[0], *b"A7p")?,
        message_parts(&archives[1], *b"B3q")?,
    ];
    let mut case = Case::new();
    let source_id = capture(&mut case, "alternative-order-diagnostics")?;
    add_unframed_sessions(&mut case, &source_id, vec![("independent", sessions)])?;
    let mut policy = normal_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 11 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let job = Job::new("alternative order inference");
    let progress = JobProgress::new(job.clone());
    let outcome = execute_internal(&mut case, &plan, &policy, true, Some(&progress), None, None)?;
    assert!(
        outcome.candidates.iter().any(|candidate| {
            candidate.task() == &RecoveryTask::RecordDiscovery
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Hypothesis { .. },
                        ..
                    }
                )
        }),
        "a framed cohort must reach schema discovery"
    );
    assert!(
        outcome.candidates.iter().any(|candidate| {
            matches!(candidate.task(), RecoveryTask::AssembleRecords(_))
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
        }),
        "a discovered schema must reach actual record assembly"
    );
    for archive in &archives {
        assert!(
            case.blobs().iter().any(|blob| blob.bytes == *archive),
            "an independent session's exact archive is missing"
        );
    }
    assert!(
        outcome.validated_artifact_count >= 2,
        "the full independent archives must pass structural validation"
    );
    assert_pipeline_progress(&case, &job)
}

#[test]
fn late_record_family_is_learned_after_uninformative_prefix_without_using_held_out_sessions()
-> TestResult<()> {
    let archives = [
        aligned_archive(b"late-family-first")?,
        aligned_archive(b"late-family-second")?,
    ];
    let mut sessions = Vec::new();
    for (archive, identifier) in archives.iter().zip([*b"P2r", *b"Q8s"]) {
        let mut frames = vec![vec![0; 11]; 3];
        frames.extend(message_parts(archive, identifier)?);
        sessions.push(frames);
    }
    let mut case = Case::new();
    let source_id = capture(&mut case, "late-record-family")?;
    add_unframed_sessions(&mut case, &source_id, vec![("late-family", sessions)])?;
    let mut policy = normal_policy(&case)?;
    policy.record_schema_proposal_limits.discovery.max_messages = 4;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 11 }],
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let outcome = execute_internal(&mut case, &plan, &policy, true, None, None, None)?;
    for archive in &archives {
        assert!(
            case.blobs().iter().any(|blob| blob.bytes == *archive),
            "a later repeated record family must recover the exact independent session artifact"
        );
    }
    assert!(outcome.validated_artifact_count >= 2);
    let reports = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "recovery_record_discovery_report")
        .map(|node| decode_report(&case, node.id))
        .collect::<TestResult<Vec<_>>>()?;
    assert!(
        reports
            .iter()
            .any(|report| report.get("result") == Some(&serde_json::json!("no_candidates")))
    );
    let later = reports
        .iter()
        .find(|report| {
            report.pointer("/partition/sampling") == Some(&serde_json::json!("session_suffix"))
                && report.get("result") == Some(&serde_json::json!("hypotheses_found"))
        })
        .ok_or("later session samples must produce an independently checked schema report")?;
    let training = later
        .pointer("/partition/training_session_nodes")
        .and_then(serde_json::Value::as_array)
        .ok_or("training sessions missing")?;
    let heldout = later
        .pointer("/partition/held_out_session_nodes")
        .and_then(serde_json::Value::as_array)
        .ok_or("held-out sessions missing")?;
    assert!(!training.is_empty() && !heldout.is_empty());
    assert!(
        training.iter().all(|session| !heldout.contains(session)),
        "the sampled held-out session cannot train a rule"
    );
    Ok(())
}
