use super::*;

#[test]
fn one_run_framing_discovery_schedules_each_surviving_rule_with_combined_basis() -> TestResult {
    let mut case = Case::new();
    let source = capture(&mut case, "single")?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, b"one|two|")?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::Delimiter { byte: b'|' }],
        ..framing_plan()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;

    let report_node = discovery_report_node(&outcome, &[run])?;
    let report = decode_json_node(&case, report_node)?;
    assert_eq!(field!(&report, "case_scope"), "current_case");
    assert_bootstrap_split(&report, "discovery_only", &[run], &[])?;
    assert!(
        report.get("case_collection_complete").is_none()
            && report.get("reconstruction_complete").is_none()
    );
    assert!(
        field!(field!(&report, "bootstrap"), "hypotheses")
            .as_array()
            .is_some_and(|h| h.contains(&json!({"kind":"delimiter","byte":124})))
    );

    let execution = bootstrap_framing_with_execution_plan(
        &[ByteRunSample {
            sample: run,
            context: Some(MessageContext {
                source,
                scope: serde_json::to_string(&json!({"interface":"scope-a","link_type":1}))?,
                session: episode_for_run(&case, run)?,
                direction: Direction::FirstToSecond,
            }),
            bytes: b"one|two|",
        }],
        ProtocolLimits::default(),
    )?;

    let mats: Vec<_> = outcome
        .candidates
        .iter()
        .filter(|c| {
            matches!(c.task(), RecoveryTask::MaterializeFraming(_))
                && c.inputs().iter().any(|i| i.origin_node_ids() == [run])
        })
        .collect();
    let actual: BTreeSet<_> = mats
        .iter()
        .filter_map(|c| match c.task() {
            RecoveryTask::MaterializeFraming(r) => Some(serde_json::to_string(r)),
            _ => None,
        })
        .collect::<Result<_, _>>()?;
    let expected: BTreeSet<_> = execution
        .execution_plan
        .surviving_hypotheses
        .iter()
        .chain(&plan.framings)
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()?;
    assert_eq!(actual, expected);
    for cand in mats {
        assert_materialized_framing_receipt(&case, &plan, report_node, cand)?;
    }
    Ok(())
}

#[test]
fn multi_session_holdout_and_duplicate_packet_labels() -> TestResult {
    // Multiple sessions held out as complete groups in both directions
    let mut case = Case::new();
    let src = capture(&mut case, "sessions")?;
    let s2_0 = add_tcp_run(&mut case, &src, "scope-a", 20, 0, 0, b"red|blue|")?;
    let s2_1 = add_tcp_run(&mut case, &src, "scope-a", 20, 1, 0, b"sun|day|")?;
    let s1_0 = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let s1_1 = add_tcp_run(&mut case, &src, "scope-a", 10, 1, 0, b"up|down|")?;
    let eps_first = [episode_for_run(&case, s1_0)?, episode_for_run(&case, s2_0)?];
    let pol = framing_policy(&case)?;
    assert!(
        pol.resources.max_total_input_bytes_per_candidate >= b"one|two|".len() + b"red|blue|".len()
    );
    let outcome = execute(&mut case, &framing_plan(), &pol)?;
    for ([r1, r2], dir_name, eps) in [
        ([s1_0, s2_0], "first_to_second", Some(eps_first)),
        ([s1_1, s2_1], "second_to_first", None),
    ] {
        let rep = discovery_report_for(&outcome, &case, &[r1, r2])?;
        assert_eq!(field!(field!(&rep, "cohort"), "direction"), dir_name);
        assert_bootstrap_split(&rep, "held_out_runs", &[r1], &[r2])?;
        if let Some(expected_eps) = eps {
            assert_input_sessions(&rep, &expected_eps)?;
        }
    }

    // Duplicate packet labels keep distinct episodes separate
    let mut case = Case::new();
    let src = capture(&mut case, "dup-pkt")?;
    let f = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let s = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 100, b"red|blue|")?;
    let (ef, es) = (episode_for_run(&case, f)?, episode_for_run(&case, s)?);
    assert_ne!(ef, es);
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[f, s])?;
    assert_bootstrap_split(&rep, "held_out_runs", &[f], &[s])?;
    assert_input_sessions(&rep, &[ef, es])
}

#[test]
fn separate_sources_and_asymmetric_directions_get_separate_cohorts() -> TestResult {
    let mut case = Case::new();
    let (s1, s2) = (capture(&mut case, "first")?, capture(&mut case, "second")?);
    let r1 = add_tcp_run(&mut case, &s1, "scope-a", 1, 0, 0, b"one|two|")?;
    let r2 = add_tcp_run(&mut case, &s2, "scope-a", 1, 0, 0, b"red|blue|")?;
    let out = run_framing(&mut case)?;
    assert_eq!(
        out.candidates
            .iter()
            .filter(|c| c.task() == &RecoveryTask::FramingDiscovery)
            .count(),
        2
    );
    for r in [r1, r2] {
        assert_eq!(
            field!(&discovery_report_for(&out, &case, &[r])?, "input_runs")
                .as_array()
                .map(Vec::len),
            Some(1)
        );
    }

    let mut case = Case::new();
    let src = capture(&mut case, "asymmetric")?;
    let c_run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"a|b|c|d|")?;
    let srv_bytes = vec![b'r'; 41 * 1024];
    let s_run = add_tcp_run(&mut case, &src, "scope-a", 1, 1, 0, &srv_bytes)?;
    let out = run_framing(&mut case)?;
    for (run, dir, len) in [
        (c_run, "first_to_second", 8),
        (s_run, "second_to_first", srv_bytes.len()),
    ] {
        let rep = discovery_report_for(&out, &case, &[run])?;
        assert_eq!(
            field!(item!(field!(&rep, "input_runs"), 0), "byte_length"),
            len
        );
        assert_eq!(field!(field!(&rep, "cohort"), "direction"), dir);
        assert_eq!(
            field!(field!(&rep, "bootstrap"), "validation_basis"),
            "discovery_only"
        );
    }
    Ok(())
}

#[test]
fn framing_discovery_preserves_hypothesis_episode_ancestry_node_ids() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "hyp-anc")?;
    let dir = add_tcp_direction(
        &mut case,
        "scope-a",
        1,
        0,
        &tcp_coverage(8),
        TcpRunState::Complete,
        EvidenceStatus::Hypothesis,
    )?;
    let ep = case
        .nodes()
        .iter()
        .find(|n| n.kind == "tcp_episode")
        .map(|n| n.id)
        .ok_or("episode")?;
    let run = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        dir,
        0,
        b"one|two|",
        TcpRunOpts::COMPLETE,
    )?;
    let mut pol = framing_policy(&case)?;
    disable_root_expansion(&mut pol);
    let out = execute(&mut case, &framing_plan(), &pol)?;
    let hyp_rep = discovery_report_for(&out, &case, &[run])?;
    let anc = field!(item!(field!(&hyp_rep, "input_runs"), 0), "ancestry");
    assert_eq!(
        (
            field!(anc, "direction_node_id"),
            field!(anc, "direction_contains_status"),
            field!(anc, "episode_node_id"),
            field!(anc, "episode_contains_status")
        ),
        (
            &json!(dir),
            &json!("observed"),
            &json!(ep),
            &json!("hypothesis")
        )
    );
    Ok(())
}

#[test]
fn framing_discovery_report_stability_and_generation_invalidation() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "gen")?;
    let r1 = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"one|two|")?;
    let cached_pol = framing_policy(&case)?;
    let rep1 = discovery_report_for(
        &execute(&mut case, &framing_plan(), &cached_pol)?,
        &case,
        &[r1],
    )?;
    case.add_bytes_node(
        "unrelated_evidence",
        b"other protocol bytes",
        Vec::new(),
        json!({}),
    )?;
    let out2 = run_framing(&mut case)?;
    assert_eq!(rep1, discovery_report_for(&out2, &case, &[r1])?);

    let r2 = add_tcp_run(&mut case, &src, "scope-a", 2, 0, 0, b"red|blue|")?;
    assert!(matches!(
        execute(&mut case, &framing_plan(), &cached_pol),
        Err(RecoveryExecutionError::InvalidPolicy(_))
    ));
    let out3 = run_framing(&mut case)?;
    let rep2 = discovery_report_for(&out3, &case, &[r1, r2])?;
    assert_ne!(rep1, rep2);
    assert_eq!(
        field!(&rep2, "input_runs").as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        field!(field!(&rep2, "bootstrap"), "validation_basis"),
        "held_out_runs"
    );
    Ok(())
}

#[test]
fn partial_and_gapped_direction_runs_preserve_boundaries_and_provenance() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "partial-b")?;
    let prun = add_tcp_run_state(
        &mut case,
        &src,
        1,
        b"one|two|",
        TcpRunState::IncompleteBoundaries,
    )?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[prun])?;
    let inp = item!(field!(&rep, "input_runs"), 0);
    assert_eq!(
        (field!(inp, "start_known"), field!(inp, "end_observed")),
        (&json!(false), &json!(false))
    );

    let mut case = Case::new();
    let src = capture(&mut case, "gapped")?;
    let cov = json!({"length":8,"observed":6,"missing":2,"conflicting":0,"omitted":0,"omitted_observations":0});
    let gdir = add_tcp_direction(
        &mut case,
        "scope-a",
        1,
        0,
        &cov,
        TcpRunState::Complete,
        EvidenceStatus::Observed,
    )?;
    let f1 = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        gdir,
        0,
        b"one",
        TcpRunOpts::with_bounds(true, false),
    )?;
    let f2 = add_tcp_run_to_direction(
        &mut case,
        &src,
        1,
        gdir,
        5,
        b"two",
        TcpRunOpts::with_bounds(false, true),
    )?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[f1, f2])?;
    let ins = field!(&rep, "input_runs");
    for (idx, off, start, end) in [(0, 0, true, false), (1, 5, false, true)] {
        let entry = item!(ins, idx);
        assert_eq!(
            (
                field!(entry, "stream_offset"),
                field!(entry, "start_known"),
                field!(entry, "end_observed")
            ),
            (&json!(off), &json!(start), &json!(end))
        );
    }
    assert_gapped_frames_match_runs(&case, &src, &[f1, f2])
}

fn assert_gapped_frames_match_runs(case: &Case, src: &str, runs: &[u64]) -> TestResult {
    let frames: Vec<_> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "custom_protocol_frame")
        .collect();
    assert_ne!(frames.len(), 0);
    for fr in frames {
        let in_node = field!(&fr.details, "input_node").as_u64().ok_or("in")?;
        assert!(runs.contains(&in_node));
        let parents: Vec<_> = case
            .edges()?
            .iter()
            .filter(|e| e.to == fr.id && e.relation == "candidate_framed_as")
            .map(|e| e.from)
            .collect();
        assert_eq!(parents, vec![in_node]);
        for m in &fr.ranges {
            assert_eq!(m.source, src);
            assert!(m.offset + m.length <= 10_003 || m.offset >= 10_005);
        }
    }
    Ok(())
}
