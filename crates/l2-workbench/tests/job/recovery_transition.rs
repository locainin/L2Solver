use l2_workbench::job::{
    Job, JobSnapshot, MemoryBudget, RecoveryArtifactSample, RecoveryCandidateSample,
    RecoveryCohortReason, RecoveryCohortSample, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
    RecoveryPublicationSample, RecoveryPublicationSourceBasis, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionSample, RecoveryTransitionStage,
};
use serde_json::{Value, json};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn candidate_sample(candidate_index: u64) -> RecoveryCandidateSample {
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

const fn cohort_id(cohort_byte: u8) -> RecoveryFunnelIdentity {
    RecoveryFunnelIdentity {
        source_sha256: [1; 32],
        cohort_sha256: [cohort_byte; 32],
    }
}

const DEFAULT_INPUTS: [RecoveryFunnelInput; 1] = [RecoveryFunnelInput {
    node_id: 20,
    session_node_id: 30,
}];

fn transitions_wire(job: &Job) -> TestResult<Value> {
    Ok(serde_json::to_value(job.snapshot()?.recovery_transitions)?)
}

fn find_stage<'a>(stages: &'a Value, name: &str) -> TestResult<&'a Value> {
    stages
        .as_array()
        .and_then(|arr| arr.iter().find(|s| s.get("stage") == Some(&json!(name))))
        .ok_or_else(|| format!("stage {name} is missing").into())
}

fn register_default(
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

#[test]
fn empty_funnel_and_admission_bounds_and_scope_isolation() -> TestResult {
    // 1. Empty funnel stays minimal
    assert_eq!(
        transitions_wire(&Job::new("empty funnel"))?,
        json!({"records": []})
    );

    // 2. Funnel admission is bounded across all active work scopes
    let job = Job::new("aggregate funnel admission");
    let mut workers = Vec::new();
    for index in 0..80_u64 {
        let scope = job.work_scope(&format!("{index:064x}"))?;
        scope.register_recovery_cohort(RecoveryFunnelRegistration {
            identity: cohort_id(2),
            inputs: &DEFAULT_INPUTS,
            total_inputs: 1,
            admission: RecoveryFunnelAdmission::Unknown,
        })?;
        workers.push(scope);
    }
    let mut active_cohorts = 0_usize;
    for worker in &workers {
        let contrib = serde_json::to_value(worker.work_snapshot()?)?;
        active_cohorts += contrib
            .pointer("/counts/recovery_transitions/cohorts")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
    }
    assert_eq!(active_cohorts, 64);
    let wire = transitions_wire(&job)?;
    assert_eq!(
        wire.get("cohorts").and_then(Value::as_array).map(Vec::len),
        Some(64)
    );
    assert_eq!(wire.get("funnel_omitted_events"), Some(&json!(16)));
    assert_eq!(
        wire.pointer("/funnel_omission_reasons/cohort_limit"),
        Some(&json!(16))
    );
    drop(workers);

    // 3. Same case-local session numbers in different work scopes remain distinct
    let isolated = Job::new("independent cases");
    let first = isolated.work_scope(&"1".repeat(64))?;
    let second = isolated.work_scope(&"2".repeat(64))?;
    for worker in [&first, &second] {
        worker.register_recovery_cohort(RecoveryFunnelRegistration {
            identity: cohort_id(2),
            inputs: &DEFAULT_INPUTS,
            total_inputs: 1,
            admission: RecoveryFunnelAdmission::Unknown,
        })?;
    }
    assert_eq!(
        transitions_wire(&isolated)?
            .get("cohorts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    Ok(())
}

#[test]
fn funnel_memory_pressure_lifetime_and_restore_omissions() -> TestResult {
    // 1. Memory pressure omits diagnostics without stopping work
    let zero = MemoryBudget::new(0);
    let denied = Job::with_memory_budget("funnel memory denial", &zero);
    register_default(&denied, cohort_id(2), 1, RecoveryFunnelAdmission::Unknown)?;
    let wire = transitions_wire(&denied)?;
    assert_eq!(wire.get("funnel_omitted_events"), Some(&json!(1)));
    assert_eq!(
        wire.pointer("/funnel_omission_reasons/memory_admission"),
        Some(&json!(1))
    );
    assert!(wire.get("cohorts").is_none());
    assert_eq!(zero.snapshot()?.used_bytes, 0);

    // 2. Memory charge survives work scope retirement and releases with job
    let big = MemoryBudget::new(64 * 1024 * 1024);
    let live_job = Job::with_memory_budget("funnel memory lifetime", &big);
    let worker = live_job.work_scope(&"1".repeat(64))?;
    worker.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: cohort_id(2),
        inputs: &DEFAULT_INPUTS,
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    let charged = big.snapshot()?.used_bytes;
    assert!(charged > 0);
    drop(worker);
    assert_eq!(big.snapshot()?.used_bytes, charged);
    drop(live_job);
    assert_eq!(big.snapshot()?.used_bytes, 0);

    // 3. Restoring both scoped and root funnels under pressure drops only diagnostics
    let scope_id = "1".repeat(64);
    let first_scoped = Job::new("saved funnel");
    let sw = first_scoped.work_scope(&scope_id)?;
    sw.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: cohort_id(2),
        inputs: &DEFAULT_INPUTS,
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    let resumed_scoped = Job::with_memory_budget("resumed funnel", &zero);
    resumed_scoped
        .work_scope(&scope_id)?
        .restore_work(sw.work_snapshot()?)?;

    let first_root = Job::new("saved root funnel");
    register_default(
        &first_root,
        cohort_id(2),
        1,
        RecoveryFunnelAdmission::Unknown,
    )?;
    let resumed_root = Job::with_memory_budget("resumed root funnel", &zero);
    resumed_root.restore(first_root.snapshot()?)?;

    for resumed in [&resumed_scoped, &resumed_root] {
        let w = transitions_wire(resumed)?;
        assert!(w.get("cohorts").is_none());
        assert_eq!(w.get("funnel_omitted_events"), Some(&json!(1)));
    }
    Ok(())
}

#[test]
fn diagnostic_association_limit_leaves_search_completeness_unknown() -> TestResult {
    let job = Job::new("diagnostic association limit");
    let candidate = candidate_sample(4);
    register_default(
        &job,
        cohort_id(2),
        2,
        RecoveryFunnelAdmission::Admitted(&candidate),
    )?;
    job.record_recovery_funnel_cohort_candidate(
        cohort_id(2),
        RecoveryTransitionStage::Schema,
        RecoveryTransitionOutcome::SearchCompleteWithinPlan,
        candidate,
    )?;
    let summary = transitions_wire(&job)?;
    let schema = find_stage(
        summary
            .pointer("/cohorts/0/stages")
            .ok_or("stages missing")?,
        "schema",
    )?;
    assert_eq!(schema.get("omitted_candidates"), Some(&json!(0)));
    assert_eq!(
        schema.get("search_complete_within_plan"),
        Some(&Value::Null)
    );
    Ok(())
}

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

const fn cohort_sample(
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

fn record_transition(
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

#[test]
fn cohort_funnel_follows_parent_candidates_and_separates_limits_from_rejections() -> TestResult {
    let job = Job::new("cohort funnel");
    let first = candidate_sample(4);
    register_default(
        &job,
        cohort_id(2),
        1,
        RecoveryFunnelAdmission::Admitted(&first),
    )?;
    let child = |idx: u8| RecoveryCandidateSample {
        candidate_index: u64::from(idx),
        task_sha256: [idx; 32],
        ..first
    };
    for (stage, outcome, cand, input_nodes, parent_candidates) in [
        (
            RecoveryTransitionStage::Schema,
            RecoveryTransitionOutcome::Hypothesis,
            first,
            &[20_u64][..],
            &[][..],
        ),
        (
            RecoveryTransitionStage::Assembly,
            RecoveryTransitionOutcome::Contradicted,
            child(5),
            &[99],
            &[4],
        ),
        (
            RecoveryTransitionStage::Assembly,
            RecoveryTransitionOutcome::WorkOmitted,
            child(6),
            &[99],
            &[4],
        ),
        (
            RecoveryTransitionStage::Assembly,
            RecoveryTransitionOutcome::Unsupported,
            child(7),
            &[99],
            &[4],
        ),
    ] {
        job.record_recovery_funnel_candidate(RecoveryFunnelEvent {
            stage,
            outcome,
            candidate: &cand,
            input_nodes,
            parent_candidates,
            attribution_complete: true,
            attribution: RecoveryFunnelAttribution::CandidateAndParents,
            validated_artifact_sha256: None,
        })?;
    }
    let wire = transitions_wire(&job)?;
    let cohort = wire.pointer("/cohorts/0").ok_or("cohort missing")?;
    assert_eq!(cohort.get("sessions"), Some(&json!([30])));
    assert_eq!(cohort.get("last_viable_stage"), Some(&json!("schema")));
    let assembly = find_stage(cohort.get("stages").ok_or("stages missing")?, "assembly")?;
    assert_eq!(assembly.get("rejected_candidates"), Some(&json!(1)));
    assert_eq!(assembly.get("omitted_candidates"), Some(&json!(1)));
    assert_eq!(assembly.get("unsupported_candidates"), Some(&json!(1)));
    assert_eq!(
        assembly.get("search_complete_within_plan"),
        Some(&json!(false))
    );
    let totals = find_stage(
        wire.get("funnel_stages").ok_or("totals missing")?,
        "assembly",
    )?;
    assert_eq!(totals.get("cohorts_with_rejections"), Some(&json!(1)));
    assert_eq!(totals.get("cohorts_with_omissions"), Some(&json!(1)));
    Ok(())
}

#[test]
fn cohort_funnel_checkpoint_restores_and_rejects_unbounded_session_lists() -> TestResult {
    let job = Job::new("funnel checkpoint");
    let inputs = [RecoveryFunnelInput {
        node_id: 7,
        session_node_id: 9,
    }];
    job.register_recovery_cohort(RecoveryFunnelRegistration {
        identity: cohort_id(2),
        inputs: &inputs,
        total_inputs: 1,
        admission: RecoveryFunnelAdmission::Unknown,
    })?;
    let snapshot = job.snapshot()?;
    let mut wire = serde_json::to_value(&snapshot)?;
    let restored: JobSnapshot = serde_json::from_value(wire.clone())?;
    assert_eq!(restored.recovery_transitions, snapshot.recovery_transitions);
    let sessions = wire
        .pointer_mut("/recovery_transitions/cohorts/0/sessions")
        .and_then(Value::as_array_mut)
        .ok_or("sessions missing")?;
    sessions.extend((10..140).map(Value::from));
    assert!(serde_json::from_value::<JobSnapshot>(wire).is_err());
    Ok(())
}

#[test]
fn cohort_isolation_for_shared_discovery_and_input_contradictions() -> TestResult {
    let cand = candidate_sample(4);
    let setup_two = |label| -> TestResult<Job> {
        let job = Job::new(label);
        for index in 0..2_u64 {
            let inputs = [RecoveryFunnelInput {
                node_id: 20 + index,
                session_node_id: 30 + index,
            }];
            job.register_recovery_cohort(RecoveryFunnelRegistration {
                identity: cohort_id(u8::try_from(index + 2)?),
                inputs: &inputs,
                total_inputs: 1,
                admission: RecoveryFunnelAdmission::Admitted(&cand),
            })?;
        }
        Ok(job)
    };

    // 1. Shared discovery candidate does not leak across cohorts
    let disc = setup_two("shared discovery candidate")?;
    disc.record_recovery_funnel_cohort_candidate(
        cohort_id(2),
        RecoveryTransitionStage::Schema,
        RecoveryTransitionOutcome::Hypothesis,
        cand,
    )?;
    for (idx, cohort) in transitions_wire(&disc)?
        .get("cohorts")
        .and_then(Value::as_array)
        .ok_or("cohorts")?
        .iter()
        .enumerate()
    {
        let schema = find_stage(cohort.get("stages").ok_or("stages")?, "schema")?;
        assert_eq!(
            schema.get("candidates_with_survivors"),
            Some(&json!(i32::from(idx == 0)))
        );
    }

    // 2. Input contradiction is attributed only to its own cohort
    let contra = setup_two("rejected input provenance")?;
    contra.record_recovery_funnel_candidate(RecoveryFunnelEvent {
        stage: RecoveryTransitionStage::Assembly,
        outcome: RecoveryTransitionOutcome::InputContradicted,
        candidate: &cand,
        input_nodes: &[20],
        parent_candidates: &[],
        attribution_complete: true,
        attribution: RecoveryFunnelAttribution::ExactInputs,
        validated_artifact_sha256: None,
    })?;
    for (idx, cohort) in transitions_wire(&contra)?
        .get("cohorts")
        .and_then(Value::as_array)
        .ok_or("cohorts")?
        .iter()
        .enumerate()
    {
        let assembly = find_stage(cohort.get("stages").ok_or("stages")?, "assembly")?;
        assert_eq!(assembly.get("rejected_candidates"), Some(&json!(0)));
        assert_eq!(
            assembly.get("input_contradictions"),
            Some(&json!(i32::from(idx == 0)))
        );
    }
    Ok(())
}

#[test]
fn publication_attribution_requires_exact_validated_artifact_identity() -> TestResult {
    let cand = candidate_sample(4);
    for (validated_sha, artifact_count, expected_stage, expect_unavailable) in [
        (Some(cand.input_blob_sha256), 2_u64, "publication", false),
        (None, 1, "validation", true),
    ] {
        let job = Job::new("publication attribution");
        register_default(
            &job,
            cohort_id(2),
            1,
            RecoveryFunnelAdmission::Admitted(&cand),
        )?;
        job.record_recovery_funnel_candidate(RecoveryFunnelEvent {
            stage: RecoveryTransitionStage::Validation,
            outcome: RecoveryTransitionOutcome::Validated,
            candidate: &cand,
            input_nodes: &[20],
            parent_candidates: &[],
            attribution_complete: true,
            attribution: RecoveryFunnelAttribution::CandidateAndParents,
            validated_artifact_sha256: validated_sha,
        })?;
        job.record_recovery_transition(RecoveryTransition {
            stage: RecoveryTransitionStage::Publication,
            outcome: RecoveryTransitionOutcome::Published,
            sample: Some(RecoveryTransitionSample::Publication(
                RecoveryPublicationSample {
                    source_set_sha256: None,
                    source_basis: RecoveryPublicationSourceBasis::Unavailable,
                    artifact: Some(RecoveryArtifactSample {
                        sha256: cand.input_blob_sha256,
                        byte_length: 5,
                    }),
                    artifact_count: Some(artifact_count),
                },
            )),
        })?;
        let wire = transitions_wire(&job)?;
        assert_eq!(
            wire.pointer("/cohorts/0/last_viable_stage"),
            Some(&json!(expected_stage))
        );
        if expect_unavailable {
            assert_eq!(
                wire.pointer("/publication_attribution/validation_identities_unavailable"),
                Some(&json!(true))
            );
        }
    }
    Ok(())
}
