use super::*;

pub(super) fn assert_derived_framing_reports(
    case: &Case,
    contexts: &[TcpContext],
    views: &[&Node],
) -> TestResult {
    // Transport completeness survives decode with one shared ancestry ID
    let all_reports: Vec<Value> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_framing_discovery_report")
        .filter_map(|n| node_blob_bytes(case, n))
        .filter_map(|b| serde_json::from_slice(b).ok())
        .collect();
    let mut ancestry_ids = BTreeSet::new();
    for (ctx, view) in contexts.iter().zip(views) {
        assert_eq!(node_blob_bytes(case, view), Some(ctx.plaintext.as_slice()));
        let reports: Vec<_> = all_reports
            .iter()
            .filter(|r| {
                r.pointer("/input_runs")
                    .and_then(Value::as_array)
                    .is_some_and(|runs| {
                        runs.iter()
                            .any(|x| x.get("node_id").and_then(Value::as_u64) == Some(view.id))
                    })
            })
            .collect();
        let [report] = reports.as_slice() else {
            return Err(format!(
                "expected 1 derived framing report for TCP run {}, found {}",
                ctx.run,
                reports.len()
            )
            .into());
        };
        let input = report
            .pointer("/input_runs")
            .and_then(Value::as_array)
            .and_then(|rs| {
                rs.iter()
                    .find(|r| r.get("node_id").and_then(Value::as_u64) == Some(view.id))
            })
            .ok_or("missing input in derived framing report")?;
        assert_eq!(
            report
                .pointer("/input_generation/kind")
                .and_then(Value::as_str),
            Some("transformed_stream")
        );
        assert_eq!(
            input.get("end_observed").and_then(Value::as_bool),
            Some(ctx.end_observed)
        );
        assert_eq!(
            input.get("start_known").and_then(Value::as_bool),
            Some(ctx.start_known)
        );
        ancestry_ids.insert(
            report
                .pointer("/input_generation/ancestry_id")
                .and_then(Value::as_str)
                .ok_or("ancestry_id")?
                .to_owned(),
        );
    }
    assert_eq!(ancestry_ids.len(), 1);
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|n| n.kind == "tcp_byte_run")
            .count(),
        contexts.len()
    );
    Ok(())
}

pub(super) fn assert_derived_framing_and_frames<'a>(
    case: &'a Case,
    outcome: &RecoveryExecutionOutcome,
    contexts: &[TcpContext],
    views: &[&'a Node],
) -> TestResult<Vec<&'a Node>> {
    assert_derived_framing_reports(case, contexts, views)?;

    // Exact frames materialized per view & not reported as missing_source
    let expected_by_run: HashMap<u64, &[Vec<u8>]> = contexts
        .iter()
        .map(|c| (c.run, c.records.as_slice()))
        .collect();
    let mut derived_frames = Vec::new();
    for view in views {
        let mut frames = frames_for_one_view(case, view.id);
        frames.sort_by_key(|f| {
            f.details
                .get("frame_index")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX)
        });
        let bytes: Vec<_> = frames
            .iter()
            .map(|f| node_blob_bytes(case, f).ok_or("frame blob"))
            .collect::<Result<_, _>>()?;
        let exp: Vec<_> = expected_by_run
            .get(&source_input(view).ok_or("src")?)
            .ok_or("exp")?
            .iter()
            .map(Vec::as_slice)
            .collect();
        assert_eq!(bytes, exp);
        derived_frames.extend(frames);
    }
    assert_eq!(
        derived_frames.len(),
        contexts.iter().map(|c| c.records.len()).sum::<usize>()
    );
    assert!(derived_frames.iter().all(|f| f.ranges.is_empty()));
    let derived_ids: BTreeSet<u64> = derived_frames.iter().map(|f| f.id).collect();
    for omission in &outcome.omissions {
        if let RecoveryOmission::RecordDiscoveryInputs { examples, .. } = omission {
            assert!(examples.iter().all(|e| {
                e.get("reason").and_then(Value::as_str) != Some("missing_source")
                    || e.get("frame_node_id")
                        .and_then(Value::as_u64)
                        .is_none_or(|id| !derived_ids.contains(&id))
            }));
        }
    }
    Ok(derived_frames)
}

pub(super) fn assert_derived_frames_and_records<'a>(
    case: &'a Case,
    outcome: &RecoveryExecutionOutcome,
    contexts: &[TcpContext],
    views: &[&'a Node],
    sources: &[(&str, &[TcpContext])],
    transform_indexes: &[usize],
) -> TestResult {
    let derived_frames = assert_derived_framing_and_frames(case, outcome, contexts, views)?;
    let derived_ids: BTreeSet<u64> = derived_frames.iter().map(|f| f.id).collect();

    // Source-scoped record discovery candidates & reports
    let record_cands: Vec<_> = outcome
        .candidates
        .iter()
        .filter(|c| {
            c.task() == &RecoveryTask::RecordDiscovery
                && !derived_ids.is_disjoint(&candidate_origins(c))
        })
        .collect();
    assert_eq!(record_cands.len(), sources.len());
    for (source_id, sessions) in sources {
        let expected_frames: BTreeSet<u64> = derived_frames
            .iter()
            .filter(|f| {
                f.details
                    .get("input_node")
                    .and_then(Value::as_u64)
                    .and_then(|id| case.node(id))
                    .and_then(source_input)
                    .is_some_and(|src| sessions.iter().any(|s| s.run == src))
            })
            .map(|f| f.id)
            .collect();
        let selected: Vec<_> = record_cands
            .iter()
            .copied()
            .filter(|c| expected_frames.is_subset(&candidate_origins(c)))
            .collect();
        assert_eq!(selected.len(), 1);
        let cand = *selected.first().ok_or("record candidate")?;
        assert!(transform_indexes.iter().any(|i| {
            outcome
                .candidates
                .get(*i)
                .is_some_and(|t| cand.depth() > t.depth())
        }));
        assert!(cand.depth() <= DERIVED_TEST_MAX_DEPTH);
        assert!(
            transform_indexes
                .iter()
                .any(|i| has_ancestor(&outcome.candidates, cand, *i))
        );
        let RecoveryCandidateState::Finished {
            result: RecoveryResult::Hypothesis { node_id: rid },
            ..
        } = cand.state()
        else {
            return Err("missing record report".into());
        };
        assert_eq!(
            case.node(*rid).map(|n| n.kind.as_str()),
            Some("recovery_record_discovery_report")
        );
        let rep = decode_json_node(case, *rid)?;
        assert_eq!(
            rep.pointer("/cohort/source_id").and_then(Value::as_str),
            Some(*source_id)
        );
        assert_eq!(
            rep.pointer("/cohort/scope"),
            Some(&json!({"interface":"phase-three","link_type":1}))
        );
        assert_eq!(rep.pointer("/application/session_count"), Some(&json!(2)));
        let retained: BTreeSet<u64> = [
            rep.pointer("/partition/training_session_nodes"),
            rep.pointer("/partition/held_out_session_nodes"),
        ]
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
        assert_eq!(retained, sessions.iter().map(|s| s.episode).collect());
    }
    Ok(())
}

pub(super) fn assert_tcp_context_ancestry(case: &Case, ctxs: &[TcpContext]) {
    for c in ctxs {
        assert_eq!(
            case.node(c.run)
                .and_then(|n| n.ranges.first())
                .map(|r| r.source.as_str()),
            Some(c.source_id.as_str())
        );
        assert!(
            case.edges()
                .expect("read fixture relationships")
                .iter()
                .any(|e| e.from == c.episode && e.to == c.direction && e.relation == "contains")
        );
        assert!(
            case.edges()
                .expect("read fixture relationships")
                .iter()
                .any(|e| e.from == c.direction && e.to == c.run && e.relation == "contains")
        );
    }
}
