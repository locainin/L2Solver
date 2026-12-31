use super::*;

#[test]
fn invalid_state_policy() -> TestResult {
    for legacy in [None, Some(1), Some(2)] {
        for strict_cache in [false, true] {
            let o = RecoveryOptions {
                profile: RecoveryProfile::Fast,
                strict_cache,
                ..RecoveryOptions::default()
            };
            let (tmp, key) = (
                tempfile::tempdir()?,
                stage_key("invalid_executor_state", "b", &json!({}))?,
            );
            let cache = open_cache(tmp.path(), o.cache_max_bytes)?;
            let mut native = Case::new();
            native.add_bytes_node("http_body", b"4142", Vec::new(), json!({}))?;
            let mut expected = native.try_clone()?;
            recover_case_with_job(
                &mut expected,
                o.profile,
                o.memory_limit,
                None,
                None,
                None,
                &std::env::temp_dir(),
            )?;
            let original = native.to_json()?;
            let mut poisoned = native.try_clone()?;
            poisoned.add_bytes_node(
                "invalid_checkpoint_extension",
                b"not recovered",
                Vec::new(),
                json!({}),
            )?;
            let saved = saved_executor_state(&native, &mut poisoned, &o, legacy)?;
            let job = Job::new("invalid checkpoint fallback");
            let scoped = job.work_scope(key.as_str())?;
            let mut lease = cache.lease(&key)?;
            save_invalid_gen(&mut lease, &poisoned, &o, &job, &scoped, &saved)?;
            let mut resume = RecoveryResume::new(&mut lease, &o, None);
            let res = recover_case_with_job(
                &mut native,
                o.profile,
                o.memory_limit,
                Some(&scoped),
                None,
                Some(&mut resume),
                &std::env::temp_dir(),
            );
            if strict_cache {
                assert!(
                    res.is_err()
                        && native.to_json()? == original
                        && job.snapshot()?.cache_fallbacks.records().is_empty()
                );
            } else {
                res?;
                assert_eq!(native.to_json()?, expected.to_json()?);
                assert!(
                    job.snapshot()?
                        .cache_fallbacks
                        .records()
                        .iter()
                        .any(|r| r.stage() == CacheStage::Checkpoint
                            && r.kind() == CacheFallbackKind::InvalidEntry)
                );
            }
        }
    }
    Ok(())
}

#[test]
fn relational_recovery_preserves_the_admitted_prefix_on_retry() -> TestResult {
    let mut fixture = build_session_relative_fixture()?;
    let mut retry = fixture.case.try_clone()?;
    let mem = MemoryBudget::new(64 * MIB);
    fixture.case.admit_memory_budget(&mem)?;
    let prefix = fixture.case.checkpoint_prefix()?;
    let job = Job::with_memory_budget("bounded relational", &mem);
    let result = recover_case_with_job(
        &mut fixture.case,
        RecoveryProfile::Normal,
        64 * MIB,
        Some(&job),
        Some(&mem),
        None,
        &std::env::temp_dir(),
    );
    let observed = mem.snapshot()?;
    assert!(prefix.matches(&fixture.case)? && observed.peak_bytes <= 64 * MIB);
    fixture.case.validate()?;
    if let Err(error) = &result {
        assert!(matches!(
            crate::memory_error::find(error),
            Some(MemoryError::Limit { limit, used, requested })
                if limit == 64 * MIB && requested > limit.saturating_sub(used)
        ));
        assert!(observed.rejected > 0);
    }

    // Both executions must preserve the exact acquisition prefix. Only the
    // live capacity changes, so any fully admitted results must be identical
    let larger = MemoryBudget::new(512 * MIB);
    retry.admit_memory_budget(&larger)?;
    let control = recover_case_with_job(
        &mut retry,
        RecoveryProfile::Normal,
        64 * MIB,
        Some(&Job::with_memory_budget("relational retry", &larger)),
        Some(&larger),
        None,
        &std::env::temp_dir(),
    )?;
    assert!(larger.snapshot()?.peak_bytes <= 512 * MIB && !control.memory_limited);
    retry.validate()?;
    assert!(prefix.matches(&retry)?);
    let expected = format!("sha256:{}", l2_workbench::sha256(&fixture.plaintext));
    let witness = assert_recovered_png(&control, &retry, &expected, &fixture.plaintext)?;
    if let Ok(summary) = result {
        let case = &fixture.case;
        let bounded = assert_recovered_png(&summary, case, &expected, &fixture.plaintext)?;
        assert_eq!(bounded, witness);
        assert!(summary.validated_artifact_count <= control.validated_artifact_count);
        if summary.memory_limited {
            assert!(observed.rejected > 0 && !summary.discovery.search_exhaustive_within_plan);
            assert_relational_denial(&summary, case, &retry)?;
        } else {
            // A larger budget can keep receipts plain. Compare the full published
            // identity, independent of either checkpoint's physical encoding
            let identity = |case: &Case| {
                l2_workbench::evidence::write_published_case(
                    case,
                    &json!({"kind":"test"}),
                    1,
                    std::io::sink(),
                    None,
                )
            };
            assert_eq!(identity(case)?, identity(&retry)?);
            assert_eq!(summary.omissions(), control.omissions());
            assert_eq!(summary.task_dispositions, control.task_dispositions);
            assert_eq!(summary.resources, control.resources);
            assert_eq!(summary.discovery, control.discovery);
        }
    }
    Ok(())
}

fn assert_recovered_png<'a>(
    summary: &crate::workbench::RecoveryRunSummary,
    case: &'a Case,
    expected: &str,
    bytes: &[u8],
) -> TestResult<&'a l2_workbench::evidence::Node> {
    assert_eq!(case.blob(expected).ok_or("missing PNG")?.bytes, bytes);
    assert!(summary.validated_artifact_count > 0);
    assert!(
        summary
            .stages
            .accounts_for(u64::try_from(summary.candidate_count)?)
    );
    assert!(
        summary
            .stages
            .matches_dispositions(&summary.task_dispositions)
    );
    Ok(case
        .nodes()
        .iter()
        .find(|node| node.blob.as_deref() == Some(expected))
        .ok_or("missing PNG provenance")?)
}

fn assert_relational_denial(
    summary: &crate::workbench::RecoveryRunSummary,
    case: &Case,
    retry: &Case,
) -> TestResult {
    use crate::workbench::RecoveryOmission;
    use l2_workbench::recovery::RecoveryResource;

    for entry in summary.omissions() {
        if let RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            limit,
            used,
            requested,
            ..
        } = entry
        {
            assert!(!summary.discovery.input_coverage_complete);
            assert_eq!(*limit, 64 << 20);
            assert!(*requested > limit.saturating_sub(*used));
            return Ok(());
        }
    }
    // Physical blob IDs can differ before an optional family search is refused
    // Only skip a changed reference after checking the node and decoded receipt
    for (before, after) in case.nodes().iter().zip(retry.nodes()) {
        if before == after {
            continue;
        }
        assert_eq!(before.kind, after.kind);
        assert_eq!(before.id, after.id);
        assert_eq!(before.ranges, after.ranges);
        let blocked: serde_json::Value = case.read_export_receipt(before.id)?;
        let retried: serde_json::Value = retry.read_export_receipt(after.id)?;
        if blocked == retried {
            assert_eq!(before.details, after.details);
            continue;
        }
        assert_eq!(before.kind, "recovery_record_discovery_report");
        let reason = "/family_search/reason";
        let limit = json!("message_family_memory_limit");
        assert_eq!(blocked.pointer(reason), Some(&limit));
        assert_ne!(
            retried.pointer(reason).ok_or("missing retry search")?,
            &limit
        );
        return Ok(());
    }
    Err("unexplained admission rejection".into())
}

#[test]
fn bounded_relational_recovery_resumes_without_repeating_committed_candidates() -> TestResult {
    let fixture = build_session_relative_fixture()?;
    let initial = fixture.case.try_clone()?;
    let (o, tmp) = (opts(256 * MIB, 128 * MIB, true), tempfile::tempdir()?);
    let key = stage_key("executor_resume_test", "a", &json!({"profile":"normal"}))?;
    let cache = open_cache(tmp.path(), o.cache_max_bytes)?;
    let plan = RecoveryPlan {
        recipes: vec![Recipe {
            steps: vec![Operation::Reverse {}],
            constraints: Vec::new(),
        }],
        ..RecoveryPlan::default()
    };

    let mut uninterrupted = initial.try_clone()?;
    let exp_mem = MemoryBudget::new(o.memory_limit);
    uninterrupted.admit_memory_budget(&exp_mem)?;
    let exp_job = Job::with_memory_budget("uninterrupted", &exp_mem);
    let expected = execute_profile(
        &mut uninterrupted,
        &plan,
        o.profile,
        o.memory_limit,
        Some(&exp_job),
        Some(&exp_mem),
        None,
    )?;
    assert!(
        uninterrupted
            .nodes()
            .iter()
            .any(|n| n.kind == "decoding_output")
    );

    let committed = save_witness_checkpoint(fixture.case, &plan, &o, &key, &cache, None, |c| {
        c.nodes().iter().any(|n| n.kind == "decoding_output")
    })?;

    let mut resumed = initial;
    let res_mem = MemoryBudget::new(o.memory_limit);
    resumed.admit_memory_budget(&res_mem)?;
    let res_scope = Job::with_memory_budget("second", &res_mem).work_scope(key.as_str())?;
    let mut lease = cache.lease(&key)?;
    let mut resume = RecoveryResume::new(&mut lease, &o, Some(&res_mem));
    let actual = execute_profile(
        &mut resumed,
        &plan,
        o.profile,
        o.memory_limit,
        Some(&res_scope),
        Some(&res_mem),
        Some(&mut resume),
    )?;

    assert_eq!(resumed.to_json()?, uninterrupted.to_json()?);
    assert_same_outcome_summary(&actual, &expected);
    let work = res_scope.work_snapshot()?;
    assert_eq!(
        Some(work.counter(Counter::CandidatesExamined)),
        exp_job
            .snapshot()?
            .counters
            .get(&Counter::CandidatesExamined)
            .copied()
    );
    assert!(
        work.counter(Counter::CacheHits) == 1
            && work.counter(Counter::CandidatesExamined) > committed
    );
    Ok(())
}
