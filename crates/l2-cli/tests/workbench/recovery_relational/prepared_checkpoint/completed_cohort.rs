use super::*;

#[test]
fn completed_cohort_preflight_and_zero_work_checkpoints() -> TestResult {
    with_prepared(|e, p| {
        check_prepared(e, p, WORK_LIMIT)?;
        assert!(check_prepared(e, p, 0).is_err());
        let mem = MemoryBudget::new(256 * 1024 * 1024);
        let mut work = RelationalRestoreBudget::new(WORK_LIMIT, 100_000);
        assert!(validate_prepared(e, p, &mem, &mut work, CHECKPOINT_LIMIT, 1).is_err());
        Ok(())
    })?;
    for (sessions, remaining, expected_reason) in [
        (1, None, None),
        (2, Some(9), Some("coordinator_work_limit")),
    ] {
        with_prepared_setup(sessions, remaining, |e, p| {
            if let Some(reason) = expected_reason {
                assert_eq!(first_prepared_mut(p)?.reason.as_deref(), Some(reason));
            }
            check_prepared(e, p, WORK_LIMIT)?;
            let tampered = p.work_remaining.checked_sub(1).ok_or("tamper")?;
            p.work_remaining = tampered;
            first_prepared_mut(p)?.work_bytes_remaining = tampered;
            assert!(check_prepared(e, p, WORK_LIMIT).is_err());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn completed_cohort_rejects_unaccounted_pending_application() -> TestResult {
    with_prepared(|executor, progress| {
        let cohort = first_prepared_mut(progress)?;
        let mut report: Value = serde_json::from_slice(&cohort.report_bytes)?;
        report
            .get_mut("application_evidence_checks")
            .and_then(Value::as_array_mut)
            .ok_or("checks")?
            .push(json!({
                "candidate_index":0, "status":"pending", "artifact_validated":false,
                "structurally_supported":false, "accepted_record_schema":null
            }));
        cohort.report_bytes = serde_json::to_vec(&report)?;
        assert_invalid_checkpoint(&check_prepared(executor, progress, WORK_LIMIT));
        Ok(())
    })
}

#[test]
fn completed_cohort_rejects_forged_application_totals() -> TestResult {
    with_prepared(|executor, progress| {
        let original = first_prepared_mut(progress)?.report_bytes.clone();
        for (field, value) in [
            ("/application_coverage_complete", json!(null)),
            (
                "/output_application/coverage/pending_evidence_rules",
                json!(1),
            ),
        ] {
            let mut report: Value = serde_json::from_slice(&original)?;
            *report.pointer_mut(field).ok_or("coverage")? = value;
            first_prepared_mut(progress)?.report_bytes = serde_json::to_vec(&report)?;
            assert_invalid_checkpoint(&check_prepared(executor, progress, WORK_LIMIT));
        }
        Ok(())
    })
}

#[test]
fn completed_cohort_rejects_corrupt_forged_and_boundary_mutations() -> TestResult {
    with_prepared(|e, p| {
        let original = first_prepared_mut(p)?.report_bytes.clone();

        // Corrupt JSON, forged remaining work, duplicate keys, swapped partitions, published rule, missing active boundary
        first_prepared_mut(p)?.report_bytes = b"{broken".to_vec();
        assert_invalid_checkpoint(&check_prepared(e, p, WORK_LIMIT));
        first_prepared_mut(p)?.report_bytes = original.clone();

        let duplicate = std::str::from_utf8(&original)?.replacen(
            "\"uniqueness_established\":false",
            "\"uniqueness_established\":true,\"uniqueness_established\":false",
            1,
        );
        assert_ne!(duplicate.as_bytes(), original.as_slice());
        first_prepared_mut(p)?.report_bytes = duplicate.into_bytes();
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.report_bytes = original.clone();

        let mutations: Vec<ReportMutator> = vec![
            Box::new(|r| {
                *r.pointer_mut("/output_application/uniqueness_established")
                    .ok_or("u")? = json!(true);
                Ok(())
            }),
            Box::new(|r| {
                *r.pointer_mut("/prefix_probe_work_bytes").ok_or("p")? = json!(u64::MAX);
                Ok(())
            }),
            Box::new(|r| {
                *r.pointer_mut("/output_application/supported_rules")
                    .ok_or("s")? = json!(u64::MAX);
                Ok(())
            }),
            Box::new(|r| {
                r.get_mut("aggregate_parser_checks")
                    .and_then(Value::as_array_mut)
                    .ok_or("a")?
                    .push(json!({"accepted":false,"parser_work_bytes":u64::MAX}));
                Ok(())
            }),
            Box::new(|r| {
                r.get_mut("application_evidence_checks").and_then(Value::as_array_mut).ok_or("e")?.push(json!({"candidate_index":0,"status":"pending","artifact_validated":"true","structurally_supported":false,"accepted_record_schema":null}));
                Ok(())
            }),
            Box::new(|r| {
                r.as_object_mut().ok_or("obj")?.insert(
                    "all_candidates_independently_verified".to_owned(),
                    json!(true),
                );
                Ok(())
            }),
            Box::new(|r| {
                *r.get_mut("search_limits").ok_or("l")? = json!(["forged_limit"]);
                Ok(())
            }),
            Box::new(|r| {
                let d = r.get("discovery_sessions").cloned().ok_or("d")?;
                let h = r.get("heldout_sessions").cloned().ok_or("h")?;
                let obj = r.as_object_mut().ok_or("obj")?;
                obj.insert("discovery_sessions".to_owned(), h);
                obj.insert("heldout_sessions".to_owned(), d);
                Ok(())
            }),
        ];
        for mutate in mutations {
            let mut report: Value = serde_json::from_slice(&original)?;
            mutate(&mut report)?;
            first_prepared_mut(p)?.report_bytes = serde_json::to_vec(&report)?;
            assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        }
        first_prepared_mut(p)?.report_bytes = original;

        let orig_work =
            std::mem::replace(&mut first_prepared_mut(p)?.work_bytes_remaining, usize::MAX);
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.work_bytes_remaining = orig_work;

        first_prepared_mut(p)?
            .published_rules
            .push(Fixture::new()?.correct);
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        first_prepared_mut(p)?.published_rules.clear();

        p.active = None;
        assert!(check_prepared(e, p, WORK_LIMIT).is_err());
        Ok(())
    })
}

#[test]
fn live_restore_checks_completed_report_before_active_cursor() -> TestResult {
    with_prepared(|executor, progress| {
        let correct_report = std::mem::replace(
            &mut first_prepared_mut(progress)?.report_bytes,
            b"{broken".to_vec(),
        );
        let cid = progress.candidate_id;
        let saved = std::mem::replace(
            progress,
            RelationalProgress {
                candidate_id: cid,
                next_context: 0,
                work_remaining: 0,
                prepared: Vec::new(),
                active: None,
            },
        );
        let mut cursor = SchedulerCursor::default();
        cursor.phase = SchedulerPhase::Running;
        cursor.begun_relational = Some(cid);
        cursor.active_relational = Some(saved);
        cursor.restoration_pending = true;
        let dir = tempfile::tempdir()?;
        let options = RecoveryOptions {
            memory_limit: 256 * 1024 * 1024,
            ..RecoveryOptions::default()
        };
        let cache = Cache::open_at(
            dir.path().join("cache"),
            dir.path().join("state"),
            options.cache_max_bytes,
        )?;
        let source = SourceIdentity::from_sha256("c".repeat(64))?;
        let key = StageKey::new(
            "prepared_order",
            1,
            "prepared_order",
            &json!({}),
            &source,
            &[],
        )?;
        let mut lease = cache.lease(&key)?;
        let memory = MemoryBudget::new(256 * 1024 * 1024);
        let mut resume = RecoveryResume::new(&mut lease, &options, Some(&memory));

        assert_invalid_checkpoint(&super::super::checkpoint::prepare(
            executor,
            cid,
            &mut cursor,
            &mut resume,
        ));
        let prog = cursor
            .active_relational
            .as_mut()
            .ok_or("consumed progress")?;
        first_prepared_mut(prog)?.report_bytes = correct_report;
        assert!(matches!(
            super::super::checkpoint::prepare(executor, cid, &mut cursor, &mut resume),
            Err(RecoveryExecutionError::Operational { .. })
        ));
        Ok(())
    })
}

#[test]
fn applied_cohort_restores_at_next_context_or_publication() -> TestResult {
    for final_cohort in [false, true] {
        with_prepared(|executor, progress| {
            let candidate = progress.candidate_id;
            if final_cohort {
                executor
                    .relational_discoveries
                    .get_mut(&candidate)
                    .ok_or("contexts")?
                    .truncate(1);
            }
            let mut saved = serde_json::to_value(&progress)?;
            *saved.get_mut("active").ok_or("boundary")? = json!({"position":"applied"});
            let applied: RelationalProgress = serde_json::from_value(saved.clone())?;
            check_prepared(executor, &applied, WORK_LIMIT)?;
            let reference = first_prepared_mut(progress)?.report_bytes.clone();
            let mut cursor = SchedulerCursor::default();
            cursor.phase = SchedulerPhase::Running;
            cursor.begun_relational = Some(candidate);
            cursor.active_relational = Some(applied);

            let dir = tempfile::tempdir()?;
            let options = RecoveryOptions {
                memory_limit: 256 << 20,
                ..RecoveryOptions::default()
            };
            let cache = test_support::open_cache(dir.path(), options.cache_max_bytes)?;
            let key = test_support::stage_key("relational-application", "c", &json!({}))?;
            let mut lease = cache.lease(&key)?;
            let mut resume = RecoveryResume::new(&mut lease, &options, None);
            resume.prepare(executor.case)?;
            resume.save(executor, &cursor)?;
            let loaded = resume.load(dir.path())?.ok_or("checkpoint")?;
            let encoded: Value = serde_json::from_slice(&loaded.state)?;
            assert_eq!(encoded.pointer("/cursor/active_relational"), Some(&saved));
            let mut cursor: SchedulerCursor =
                serde_json::from_value(encoded.get("cursor").ok_or("cursor")?.clone())?;
            cursor.validate(executor)?;
            cursor.restoration_pending = true;
            let (cohorts, remaining) =
                super::super::checkpoint::prepare(executor, candidate, &mut cursor, &mut resume)?;
            assert!(!cursor.restoration_pending);
            assert_eq!(cohorts.len(), if final_cohort { 1 } else { 2 });
            assert_eq!(cohorts.first().ok_or("cohort")?.report_bytes, reference);
            assert_eq!(
                cohorts.last().ok_or("cohort")?.work_bytes_remaining,
                remaining
            );
            if final_cohort {
                assert_eq!(remaining, progress.work_remaining);
                assert_invalid_checkpoint(&check_prepared(executor, progress, WORK_LIMIT));
            }
            Ok(())
        })?;
    }
    Ok(())
}
