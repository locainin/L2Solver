use super::*;

#[test]
fn case_scan_work_charging_and_edge_heavy_exhaustion() -> TestResult {
    let mut scan_case = Case::new();
    let s = capture(&mut scan_case, "unresolved-scan")?;
    add_unresolved_tcp_runs(&mut scan_case, &s)?;
    let mut base_case = scan_case.try_clone()?;
    let scan = run_framing(&mut scan_case)?;
    let base_pol = framing_policy(&base_case)?;
    let base = execute(&mut base_case, &RecoveryPlan::default(), &base_pol)?;
    assert!(
        !scan.complete && scan.resources.work_charged_bytes > base.resources.work_charged_bytes
    );
    assert!(
        scan.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert_eq!(
        scan.omissions
            .iter()
            .filter(|o| matches!(o, RecoveryOmission::FramingDiscoveryInputs { .. }))
            .count(),
        2
    );

    let work_for_padding = |len: usize| -> TestResult<usize> {
        let mut c = Case::new();
        let src = capture(&mut c, "detail-work")?;
        add_tcp_run(&mut c, &src, "scope-a", 1, 0, 0, b"one|two|")?;
        c.add_node(
            "unrelated_evidence",
            None,
            Vec::new(),
            json!({"padding":"x".repeat(len)}),
        )?;
        Ok(run_framing(&mut c)?.resources.work_charged_bytes)
    };
    assert!(work_for_padding(2_048)? > work_for_padding(8)?);

    let (mut c0, r0) = framing_case_with_irrelevant_edges(0)?;
    let o0 = run_framing(&mut c0)?;
    let rep0 = discovery_report_for(&o0, &c0, &[r0])?;
    let (mut c128, r128) = framing_case_with_irrelevant_edges(128)?;
    let o128 = run_framing(&mut c128)?;
    assert_eq!(rep0, discovery_report_for(&o128, &c128, &[r128])?);
    assert!(o128.resources.work_charged_bytes > o0.resources.work_charged_bytes);

    let work_limit = o0.resources.work_charged_bytes / 2;
    let edge_work = IRRELEVANT_EDGE_RELATION.len() + MAX_REASON_BYTES + 3 * size_of::<u64>();
    let (mut bounded, _) = framing_case_with_irrelevant_edges(work_limit / edge_work + 1)?;
    assert!(bounded.edge_count() <= MAX_EDGES);
    let mut bpol = framing_policy(&bounded)?;
    bpol.resources.max_work_bytes = work_limit;
    let bout = execute(&mut bounded, &framing_plan(), &bpol)?;
    assert!(!bout.complete);
    assert!(
        bout.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert!(
        bounded
            .nodes()
            .iter()
            .all(|n| n.kind != "recovery_framing_discovery_report")
    );
    assert!(bout.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::FramingDiscovery,
            resource: RecoveryResource::WorkBytes,
            limit, used: 0, requested, ..
        } if *limit == work_limit && *requested > work_limit
    )));
    Ok(())
}

#[test]
fn report_quota_exhaustion_rolls_back_and_omits_only_report_details() -> TestResult {
    for fill_nodes in [true, false] {
        let mut case = Case::new();
        let src = capture(&mut case, "quota")?;
        let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, b"one|two|")?;
        let (expected_res, expected_lim) = if fill_nodes {
            fill_case_nodes_to_quota(&mut case)?;
            (RecoveryResource::EvidenceNodes, MAX_NODES)
        } else {
            fill_case_edges_to_quota(&mut case, IRRELEVANT_EDGE_RELATION, IRRELEVANT_EDGE_REASON)?;
            (RecoveryResource::EvidenceEdges, MAX_EDGES)
        };
        let before = case.try_clone()?;
        let mut pol = framing_policy(&case)?;
        disable_root_expansion(&mut pol);
        let out = execute(&mut case, &framing_plan(), &pol)?;
        assert_eq!(
            &case, &before,
            "failed report retention must roll back atomically"
        );
        assert!(matches!(
            discovery_candidate(&out, &[run])?.state(),
            RecoveryCandidateState::Finished {
                result: RecoveryResult::ResourceExhausted { resource, limit, used, requested: 1 }, ..
            } if *resource == expected_res && *limit == expected_lim && *used == expected_lim
        ));
        assert!(out.omissions.iter().any(|o| matches!(
            o,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::FramingDiscovery,
                resource, limit, used, requested: 1, ..
            } if *resource == expected_res && *limit == expected_lim && *used == expected_lim
        )));
        assert_only_report_details_omitted(&out.omissions);
        assert!(case.collection_complete() && !out.complete);
    }

    let run_bytes = b"one|two|";
    let mut case = Case::with_blob_limit(run_bytes.len())?;
    let src = capture(&mut case, "blob-quota")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, run_bytes)?;
    let before_blobs = case.blobs().len();
    let mut pol = framing_policy(&case)?;
    disable_root_expansion(&mut pol);
    let out = execute(&mut case, &framing_plan(), &pol)?;
    assert!(matches!(
        discovery_candidate(&out, &[run])?.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::EvidenceBlobBytes, limit, used, requested
            }, ..
        } if *limit == run_bytes.len() && *used == run_bytes.len() && *requested > run_bytes.len()
    ));
    assert!(
        case.nodes()
            .iter()
            .all(|n| n.kind != "recovery_framing_discovery_report")
    );
    assert_eq!(case.blobs().len(), before_blobs);
    assert_only_report_details_omitted(&out.omissions);
    Ok(())
}

#[test]
fn framing_discovery_excludes_ambiguous_runs() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "ambig")?;
    let seq_r = add_tcp_run_state(
        &mut case,
        &src,
        1,
        b"sequence|",
        TcpRunState::SequenceAmbiguous,
    )?;
    let gen_r = add_tcp_run_state(
        &mut case,
        &src,
        2,
        b"generation|",
        TcpRunState::GenerationAmbiguous,
    )?;
    let out = run_framing(&mut case)?;
    assert!(out.candidates.iter().all(|c| {
        !(c.task() == &RecoveryTask::FramingDiscovery
            || matches!(c.task(), RecoveryTask::MaterializeFraming(_)))
            || candidate_origins(c)
                .iter()
                .all(|&o| o != seq_r && o != gen_r)
    }));
    assert_input_omission(
        &out.omissions,
        Some(&src),
        2,
        &[("invalid_context", 1), ("generation_ambiguous", 1)],
    );

    Ok(())
}

#[test]
fn framing_discovery_retains_dense_ranges_in_the_exported_report() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "dense")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 1, 0, 0, &vec![b'x'; 8_192])?;
    let out = run_framing(&mut case)?;
    assert!(
        !out.omissions
            .iter()
            .any(|o| matches!(o, RecoveryOmission::FramingDiscoveryAnalysis { .. }))
    );
    let rep = discovery_report_for(&out, &case, &[run])?;
    let bs = field!(&rep, "bootstrap");
    assert_eq!(field!(bs, "search_exhaustive_within_plan"), &json!(true));
    assert_eq!(field!(bs, "report_details_complete"), &json!(true));
    let candidates = bs
        .pointer("/discovery/0/boundaries/candidates")
        .and_then(Value::as_array)
        .ok_or("missing discovery candidates")?;
    let lengths = candidates
        .iter()
        .find_map(|candidate| {
            candidate
                .get("additional_lengths_uleb128_hex")
                .and_then(Value::as_str)
        })
        .ok_or("missing compact ranges")?;
    assert_eq!(lengths, "01".repeat(8192 - 256));
    Ok(())
}

#[test]
fn framing_discovery_deterministic_ordering_unresolved_and_conflicting_episodes() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "ordered")?;
    let later = add_tcp_run(&mut case, &src, "scope-a", 30, 0, 0, b"late|run|")?;
    let earlier = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"early|run|")?;
    add_unresolved_tcp_runs(&mut case, &src)?;
    let out = run_framing(&mut case)?;
    let rep = discovery_report_for(&out, &case, &[earlier, later])?;
    assert_eq!(
        (
            item!(field!(&rep, "input_runs"), 0).get("node_id"),
            item!(field!(&rep, "input_runs"), 1).get("node_id")
        ),
        (Some(&json!(earlier)), Some(&json!(later)))
    );
    assert_input_omission(&out.omissions, Some(&src), 1, &[("missing_context", 1)]);
    assert_input_omission(&out.omissions, None, 1, &[("mixed_source", 1)]);
    assert_eq!(
        out.omissions
            .iter()
            .filter(|o| matches!(o, RecoveryOmission::FramingDiscoveryInputs { .. }))
            .count(),
        2
    );

    let mut case = Case::new();
    let src = capture(&mut case, "ambig-ep")?;
    let run = add_tcp_run(&mut case, &src, "scope-a", 10, 0, 0, b"one|two|")?;
    let dir = observed_parent(&case, run)?;
    let ep2 = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope":{"interface":"scope-b","link_type":1},
            "endpoints":[{"address":"endpoint-a","port":1000},{"address":"endpoint-b","port":2000}],
            "first_packet":20,"generation_ambiguous":false
        }),
    )?;
    add_edge(
        &mut case,
        ep2,
        dir,
        "contains",
        EvidenceStatus::Observed,
        "Conflicting episode",
    )?;
    let out = run_framing(&mut case)?;
    assert_input_omission(&out.omissions, Some(&src), 1, &[("ambiguous_context", 1)]);
    Ok(())
}

#[test]
fn framing_discovery_only_accepts_hypothesis_episode_to_observed_direction() -> TestResult {
    let mut case = Case::new();
    let src = capture(&mut case, "unobs")?;
    let mut runs = Vec::new();
    for (pkt, ep_st, dir_st) in [
        (1, EvidenceStatus::Hypothesis, EvidenceStatus::Observed),
        (2, EvidenceStatus::Unresolved, EvidenceStatus::Observed),
        (3, EvidenceStatus::Observed, EvidenceStatus::Hypothesis),
        (4, EvidenceStatus::Observed, EvidenceStatus::Unresolved),
    ] {
        let dir = add_tcp_direction(
            &mut case,
            "scope-a",
            pkt,
            0,
            &tcp_coverage(4),
            TcpRunState::Complete,
            ep_st,
        )?;
        runs.push(add_tcp_run_to_direction(
            &mut case,
            &src,
            pkt,
            dir,
            0,
            b"run|",
            TcpRunOpts::with_edge(dir_st),
        )?);
    }
    let accepted = *runs.first().ok_or("runs")?;
    let out = run_framing(&mut case)?;
    let origins: Vec<u64> = out
        .candidates
        .iter()
        .filter(|c| {
            c.task() == &RecoveryTask::FramingDiscovery
                || matches!(c.task(), RecoveryTask::MaterializeFraming(_))
        })
        .flat_map(candidate_origins)
        .collect();
    assert!(origins.contains(&accepted) && origins.iter().all(|&o| o == accepted));
    assert_input_omission(&out.omissions, Some(&src), 3, &[("invalid_context", 3)]);
    Ok(())
}

#[test]
fn compact_and_minimal_framing_receipts_preserve_cohort_and_omission_counts() -> TestResult {
    let ctx = MessageContext {
        source: "source-identity".to_owned(),
        scope: "scope-a".to_owned(),
        session: 1,
        direction: Direction::FirstToSecond,
    };
    let bs = bootstrap_framing_with_limits(
        &[ByteRunSample {
            sample: 1,
            context: Some(ctx),
            bytes: b"one|two|",
        }],
        ProtocolLimits::default(),
    )?;
    let full = json!({
        "version": 1, "case_scope": "current_case", "source_id": "source-identity",
        "cohort": {"scope": "scope-a", "endpoint_pair": "endpoint-pair-a", "direction": "first_to_second"},
        "protocol_limits": ProtocolLimits::default(),
        "input_runs": [{"node_id":1,"details":"x".repeat(8_192)}],
        "bootstrap": &bs, "work_bound_bytes": 33,
    });
    let full_len = serde_json::to_vec(&full)?.len();
    let (compact_bytes, trunc) =
        super::super::framing_discovery::bounded_report_bytes(&full, Some(&bs), full_len - 1)?;
    let compact: Value = serde_json::from_slice(&compact_bytes)?;
    assert!(trunc && compact.get("cohort") == full.get("cohort"));
    assert_eq!(field!(&compact, "input_run_details_omitted"), 1);
    let summary = field!(&compact, "bootstrap_summary");
    let run_count = bs.discovery.len() + bs.holdout.len();
    let sample_count = bs.discovery_samples.len() + bs.holdout_samples.len();
    for (key, expected) in [
        ("hypotheses_omitted", json!(bs.hypotheses.len())),
        ("boundary_details_omitted", json!(run_count)),
        ("sample_ids_omitted", json!(sample_count)),
        ("limitations_omitted", json!(bs.limitations.len())),
        ("prefix_offset_limit", json!(bs.prefix_offset_limit)),
    ] {
        assert_eq!(summary.get(key), Some(&expected), "compact.{key}");
    }

    let max_min = compact_bytes.len() - 1;
    let (min_bytes, trunc) =
        super::super::framing_discovery::bounded_report_bytes(&full, Some(&bs), max_min)?;
    let minimal: Value = serde_json::from_slice(&min_bytes)?;
    assert!(trunc && min_bytes.len() <= max_min && minimal.get("cohort") == full.get("cohort"));
    for (key, expected) in [
        ("protocol_limits_omitted", json!(true)),
        ("bootstrap_details_omitted", json!(true)),
        ("bootstrap_prefix_offset_limit_omitted", json!(true)),
        ("input_run_details_omitted", json!(1)),
        ("work_bound_bytes", json!(33)),
        ("bootstrap_hypotheses_omitted", json!(bs.hypotheses.len())),
        ("bootstrap_run_details_omitted", json!(run_count)),
        ("bootstrap_sample_ids_omitted", json!(sample_count)),
        ("bootstrap_limitations_omitted", json!(bs.limitations.len())),
    ] {
        assert_eq!(minimal.get(key), Some(&expected), "minimal.{key}");
    }
    Ok(())
}

#[test]
fn default_recovery_uses_typed_framing_survivors_when_report_details_are_compact() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "compact-automatic-framing", 50_000_000)?;
    let mut input_runs = Vec::new();
    for packet in 1..=u32::try_from(ProtocolLimits::default().max_samples)? {
        input_runs.push(add_tcp_run(
            &mut case,
            &source,
            "scope-a",
            packet,
            0,
            0,
            b"one|two|",
        )?);
    }
    super::super::recover_case(&mut case)?;

    let report_node = case
        .nodes()
        .iter()
        .find(|n| n.kind == "recovery_framing_discovery_report")
        .ok_or("report")?;
    let report = decode_json_node(&case, report_node.id)?;
    assert_eq!(field!(&report, "report_truncated"), true);
    assert_eq!(
        field!(&report, "input_run_details_omitted"),
        input_runs.len()
    );
    assert!(report.get("bootstrap").is_none());

    let expected_rule = json!({"kind":"delimiter","byte":b'|'});
    let expected_basis = json!({"kind":"discovered","report_node":report_node.id});
    let receipt = case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "custom_protocol_framing_receipt"
                && n.details.get("framing_rule") == Some(&expected_rule)
                && n.details.get("selection_basis") == Some(&expected_basis)
        })
        .ok_or("receipt")?;
    let input_node = field!(&receipt.details, "input_node")
        .as_u64()
        .ok_or("input_node")?;
    assert!(input_runs.contains(&input_node));
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|e| {
                e.from == report_node.id
                    && e.to == receipt.id
                    && e.relation == "framing_rule_selected_from"
            })
    );
    assert!(case.nodes().iter().any(|n| {
        n.kind == "custom_protocol_frame"
            && n.details.get("input_node") == Some(&json!(input_node))
            && case
                .edges()
                .expect("read fixture relationships")
                .iter()
                .any(|e| e.from == receipt.id && e.to == n.id && e.relation == "materialized")
    }));
    Ok(())
}

#[test]
fn dense_framing_accounts_for_all_required_nodes_before_commit() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "dense", 2_000_000)?;
    let run = add_tcp_run(&mut case, &source, "scope-a", 1, 0, 0, &vec![1; MAX_NODES])?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 1 }],
        ..RecoveryPlan::default()
    };
    let policy = framing_policy(&case)?;
    let outcome = execute(&mut case, &plan, &policy)?;
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            input_node_ids,
            resource: RecoveryResource::EvidenceNodes,
            requested, ..
        } if input_node_ids == &[run] && *requested == MAX_NODES + 1
    )));
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "custom_protocol_frame")
    );
    Ok(())
}
