use super::*;

#[test]
fn record_discovery_incomplete_framing_and_competing_contexts() -> TestResult<()> {
    let f14 = FramingKind::FixedSize { bytes: 14 };
    let sample_msgs = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
    ];

    // Omits frames from incomplete materialization receipts
    let mut case = Case::new();
    let src = capture(&mut case, "incomplete-framing")?;
    let mut stream = sample_msgs.concat();
    stream.push(0xff);
    let sess = add_materialized_session(&mut case, &src, "scope-inc", 10, 0, &[stream], &f14)?;
    assert_eq!(sess.frame_nodes.len(), 2);
    let pol = normal_policy(&case)?;
    let out = execute(&mut case, &recovery_plan(), &pol)?;
    assert!(
        !out.candidates
            .iter()
            .any(|c| c.task() == &RecoveryTask::RecordDiscovery)
    );
    assert!(!case.nodes().iter().any(|n| n.kind == REPORT_KIND));
    assert!(out.omissions.iter().any(|o| matches!(
        o, RecoveryOmission::RecordDiscoveryInputs { source_id: Some(s), omitted_frames: 2, reason_counts, .. }
            if s == &src && reason_counts.get("incomplete_framing") == Some(&2)
    )));

    // Independent contexts & framing rules keep competing reports separate
    let mut case = Case::new();
    let (s1, s2) = (capture(&mut case, "ctx1")?, capture(&mut case, "ctx2")?);
    let b = record(b"\x19\x82\xd1", 4, b"alpha");
    let m1 = add_materialized_session(
        &mut case,
        &s1,
        "scope-a",
        10,
        0,
        std::slice::from_ref(&b),
        &f14,
    )?;
    let m2 = add_materialized_session(
        &mut case,
        &s2,
        "scope-b",
        10,
        1,
        std::slice::from_ref(&b),
        &FramingKind::FixedSize { bytes: 7 },
    )?;
    let pol = normal_policy(&case)?;
    let out = execute(&mut case, &recovery_plan(), &pol)?;
    let cands: Vec<_> = out
        .candidates
        .iter()
        .filter(|c| c.task() == &RecoveryTask::RecordDiscovery)
        .collect();
    assert_eq!(cands.len(), 2);
    assert!(
        cands
            .iter()
            .any(|c| candidate_frame_ids(c) == m1.frame_nodes)
    );
    assert!(
        cands
            .iter()
            .any(|c| candidate_frame_ids(c) == m2.frame_nodes)
    );
    Ok(())
}

#[test]
fn record_discovery_combined_selection_basis_retains_report_receipt_path() -> TestResult<()> {
    let f14 = FramingKind::FixedSize { bytes: 14 };
    let sample_msgs = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
    ];

    let mut case = Case::new();
    let src = capture(&mut case, "combined-basis")?;
    let sel_rep = add_framing_discovery_report(&mut case, &f14)?;
    let sess = add_materialized_session_with_options(
        &mut case,
        &src,
        "scope-c",
        10,
        0,
        &sample_msgs,
        MaterializationOptions {
            framing: &f14,
            selection_basis: FramingSelectionBasis::CallerAndDiscovered {
                report_node: sel_rep,
            },
        },
    )?;
    let pol = normal_policy(&case)?;
    let out = execute(&mut case, &recovery_plan(), &pol)?;
    let rnode = report_node(record_candidate(&out, &sess.frame_nodes)?)?;
    let rep = decode_report(&case, rnode)?;
    assert_report_frame_references(&case, &rep, rnode, &sess.frame_nodes)?;
    let relationships = case.edges()?;
    let exp_basis = json!({"kind":"caller_and_discovered","report_node":sel_rep});
    assert!(
        rep.pointer("/input_frame_refs")
            .and_then(Value::as_array)
            .ok_or("refs")?
            .iter()
            .all(|r| {
                r.as_array()
                    .and_then(|a| a.first())
                    .and_then(Value::as_u64)
                    .is_some_and(|fid| {
                        relationships.iter().any(|e| {
                            e.to == fid
                                && e.relation == "materialized"
                                && case.node(e.from).is_some_and(|rc| {
                                    rc.details.get("selection_basis") == Some(&exp_basis)
                                })
                        })
                    })
            })
    );
    for r in sess.receipt_nodes {
        let edges: Vec<_> = relationships
            .iter()
            .filter(|e| e.to == r && e.relation == "framing_rule_selected_from")
            .collect();
        let [edge] = edges.as_slice() else {
            return Err(format!(
                "expected 1 framing_rule_selected_from edge, found {}",
                edges.len()
            )
            .into());
        };
        assert_eq!(
            (edge.from, edge.status),
            (sel_rep, EvidenceStatus::Observed)
        );
    }
    Ok(())
}

#[test]
fn record_discovery_no_candidates_and_budget_partial_statuses() -> TestResult<()> {
    let f14 = FramingKind::FixedSize { bytes: 14 };
    let msgs = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
    ];

    // No candidates vs budget-partial report statuses
    let mut nc_case = Case::new();
    let src = capture(&mut nc_case, "no-schema")?;
    let nc_sess = add_materialized_session(
        &mut nc_case,
        &src,
        "scope-a",
        10,
        0,
        &[vec![0x80], vec![0x81]],
        &FramingKind::FixedSize { bytes: 1 },
    )?;
    let nc_pol = normal_policy(&nc_case)?;
    let nc_out = execute(&mut nc_case, &recovery_plan(), &nc_pol)?;
    let nc_rep = decode_report(
        &nc_case,
        report_node(record_candidate(&nc_out, &nc_sess.frame_nodes)?)?,
    )?;
    assert_eq!(
        (
            nc_rep.get("result"),
            nc_rep.get("search_exhaustive_within_plan")
        ),
        (Some(&json!("no_candidates")), Some(&json!(true)))
    );
    assert_eq!(
        (
            nc_rep.pointer("/application/eligible_frame_count"),
            nc_rep.pointer("/application/not_applied_by_this_report_no_schema_frame_count")
        ),
        (Some(&json!(2)), Some(&json!(2)))
    );

    let mut p_case = Case::new();
    let src = capture(&mut p_case, "partial-search")?;
    let p_sess = add_materialized_session(&mut p_case, &src, "scope-a", 10, 0, &msgs, &f14)?;
    let mut p_pol = normal_policy(&p_case)?;
    p_pol.record_schema_proposal_limits.max_pair_checks = 1;
    let p_out = execute(&mut p_case, &recovery_plan(), &p_pol)?;
    let p_rep = decode_report(
        &p_case,
        report_node(record_candidate(&p_out, &p_sess.frame_nodes)?)?,
    )?;
    assert_eq!(
        (
            p_rep.get("result"),
            p_rep.get("search_exhaustive_within_plan"),
            p_rep.pointer("/schema_proposal/search_exhaustive_within_plan")
        ),
        (
            Some(&json!("hypotheses_found")),
            Some(&json!(false)),
            Some(&json!(false))
        )
    );
    assert!(
        p_out
            .omissions
            .iter()
            .any(|o| matches!(o, RecoveryOmission::RecordDiscoveryAnalysis { .. }))
    );
    Ok(())
}

#[test]
fn record_discovery_exhaustion_ceilings_and_default_recovery() -> TestResult<()> {
    let f14 = FramingKind::FixedSize { bytes: 14 };
    let msgs = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
    ];

    // Work and output exhaustion finish without reports
    for work_limit_case in [true, false] {
        let mut c = Case::new();
        let src = capture(&mut c, "ceiling")?;
        let sess = add_materialized_session(&mut c, &src, "scope-a", 10, 0, &msgs, &f14)?;
        let mut pol = normal_policy(&c)?;
        let expected_res = if work_limit_case {
            let wp = super::super::record_discovery::apply_input_limits(
                super::super::record_discovery::collect_input_plan(&c)?,
                pol.record_schema_proposal_limits,
            )?;
            pol.record_phase_work_limit = super::super::record_discovery::case_work_bound(
                &wp,
                pol.record_schema_proposal_limits,
            )?
            .checked_sub(1)
            .ok_or("bound")?;
            RecoveryResource::WorkBytes
        } else {
            pol.resources.max_output_bytes = 1;
            RecoveryResource::OutputBytes
        };
        let out = execute(&mut c, &recovery_plan(), &pol)?;
        assert!(matches!(
            record_candidate(&out, &sess.frame_nodes)?.state(),
            RecoveryCandidateState::Finished { result: RecoveryResult::ResourceExhausted { resource, .. }, .. } if *resource == expected_res
        ));
        assert!(!c.nodes().iter().any(|n| n.kind == REPORT_KIND));
    }

    // Default recovery enables record discovery for existing materialized frames
    let mut case = Case::new();
    let src = capture(&mut case, "default-record-discovery")?;
    add_materialized_session(&mut case, &src, "scope-a", 10, 0, &msgs, &f14)?;
    add_materialized_session(
        &mut case,
        &src,
        "scope-a",
        20,
        0,
        &[record(b"\x19\x82\xd1", 12, b"delta")],
        &f14,
    )?;
    let summary = recover_case(&mut case)?;
    assert!(
        summary.candidate_count > 0
            && case.nodes().iter().any(|n| n.kind == REPORT_KIND)
            && !case
                .nodes()
                .iter()
                .any(|n| n.kind == "record_assembly_receipt")
    );
    Ok(())
}

#[test]
fn default_recovery_retains_the_unrelated_length_prefixed_record_schema() -> TestResult<()> {
    let mut case = Case::new();
    let (artifacts, runs) = add_synthetic_protocol_fixture(&mut case)?;
    assert_eq!((artifacts.len(), runs.len()), (8, 4));
    assert_eq!(
        artifacts
            .iter()
            .map(|a| (a.session_index, a.direction_index))
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(
        runs.iter()
            .map(|r| (r.session_index, r.direction_index, r.node_id))
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );

    let summary = recover_case(&mut case)?;
    assert!(summary.candidate_count > 0);
    assert_synthetic_schema_survives_default_search(&case)?;
    let recovered = artifacts
        .iter()
        .filter(|a| case.blobs().iter().any(|b| b.bytes == a.bytes))
        .count();
    assert_eq!(recovered, artifacts.len());
    assert!(summary.validated_artifact_count >= artifacts.len());
    Ok(())
}
