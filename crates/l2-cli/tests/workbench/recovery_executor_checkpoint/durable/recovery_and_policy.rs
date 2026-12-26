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
            recover_case_with_job(&mut expected, o.profile, o.memory_limit, None, None, None)?;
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
fn relational_fixture_refuses_when_the_real_budget_is_64_mib() -> TestResult {
    let mut fixture = build_session_relative_fixture()?;
    let mem = MemoryBudget::new(64 * MIB);
    fixture.case.admit_memory_budget(&mem)?;
    let prefix = fixture.case.checkpoint_prefix()?;
    let job = Job::with_memory_budget("bounded relational", &mem);
    let err = recover_case_with_job(
        &mut fixture.case,
        RecoveryProfile::Normal,
        64 * MIB,
        Some(&job),
        Some(&mem),
        None,
    )
    .err()
    .ok_or("fixture fit 64 MiB")?;
    assert_memory_limit_error(&err, Some(64 * MIB));
    assert!(prefix.matches(&fixture.case)? && mem.snapshot()?.peak_bytes <= 64 * MIB);
    fixture.case.validate()?;
    Ok(())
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
