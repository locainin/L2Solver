use super::*;

#[test]
fn rejected_automatic_compression_proposals_do_not_omit_record_inputs() -> TestResult {
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    for (input, op) in [
        (
            [0x1f_u8, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3].as_slice(),
            Operation::GzipDecompress {},
        ),
        ([0x78, 0x9c].as_slice(), Operation::ZlibDecompress {}),
    ] {
        for tcp in [false, true] {
            let mut case = Case::new();
            let node = if tcp {
                let cap = capture_with_size(&mut case, "rejected-compression", 100_000)?;
                add_tcp_context(&mut case, &cap, 1, input, &[], &[])?.run
            } else {
                source(&mut case, "http_body", input)?
            };
            let out = execute(&mut case, &plan, &policy())?;
            assert!(out.candidates.iter().any(|c| {
                matches!(c.task(), RecoveryTask::Transform(r) if r.steps.as_slice() == std::slice::from_ref(&op))
                    && c.inputs().iter().any(|i| i.origin_node_ids().contains(&node))
                    && matches!(c.state(), RecoveryCandidateState::Finished { result: RecoveryResult::Rejected { .. }, .. })
            }));
            assert_eq!(out.omissions.len(), 0);
            assert!(out.complete);
        }
    }
    Ok(())
}

#[test]
fn automatic_discovery_keeps_merged_transform_contexts_and_schedules_derived_records() -> TestResult
{
    let ((p1, r1), (p2, r2)) = (
        delimited_records([0xa5, 0xb6]),
        delimited_records([0xc7, 0xd8]),
    );
    let (e1, e2) = (base64_encode(&p1), base64_encode(&p2));
    let mut case = Case::new();
    let imported = source(&mut case, "imported_source", &e1)?;
    let s1 = capture_with_size(&mut case, "first-capture", 100_000)?;
    let s2 = capture_with_size(&mut case, "second-capture", 100_000)?;
    let ctxs = [
        add_tcp_context(&mut case, &s1, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &s1, 2, &e2, &p2, &r2)?,
        add_tcp_context(&mut case, &s2, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &s2, 2, &e2, &p2, &r2)?,
    ];
    assert_tcp_context_ancestry(&case, &ctxs)?;
    let pol = merged_context_policy();
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let out = execute(&mut case, &plan, &pol)?;
    assert!(
        out.candidate_count <= pol.resources.max_candidates
            && out.resources.work_charged_bytes <= pol.resources.max_work_bytes
    );

    let o1: BTreeSet<u64> = std::iter::once(imported)
        .chain(ctxs.iter().filter(|c| c.end_observed).map(|c| c.run))
        .collect();
    let o2: BTreeSet<u64> = ctxs
        .iter()
        .filter(|c| !c.end_observed)
        .map(|c| c.run)
        .collect();
    let (ti1, rc1) = merged_base64_transform(&case, &out.candidates, &e1, &p1, &o1)?;
    let (ti2, rc2) = merged_base64_transform(&case, &out.candidates, &e2, &p2, &o2)?;
    let v1 = contextual_outputs(&case, rc1, &p1, &o1)?;
    let v2 = contextual_outputs(&case, rc2, &p2, &o2)?;
    let all: Vec<_> = v1.iter().chain(&v2).copied().collect();
    assert_eq!(all.len(), 5);
    assert!(all.iter().all(|v| v.ranges.is_empty()));
    for view in all.iter().filter(|v| source_input(v) == Some(imported)) {
        assert_eq!(frames_for_one_view(&case, view.id)?.len(), 0);
    }
    let tcp: Vec<_> = ctxs
        .iter()
        .map(|c| {
            all.iter()
                .copied()
                .find(|v| source_input(v) == Some(c.run))
                .ok_or("view")
        })
        .collect::<Result<_, _>>()?;
    let (s1_ctxs, s2_ctxs) = ctxs.split_at_checked(2).ok_or("split contexts")?;
    assert_derived_frames_and_records(
        &case,
        &out,
        &ctxs,
        &tcp,
        &[(&s1, s1_ctxs), (&s2, s2_ctxs)],
        &[ti1, ti2],
    )
}

#[test]
fn explicit_recipe_outputs_reenter_derived_framing_and_record_discovery() -> TestResult {
    let ((p1, r1), (p2, r2)) = (
        delimited_records([0xa5, 0xb6]),
        delimited_records([0xc7, 0xd8]),
    );
    let (e1, e2) = (base64_encode(&p1), base64_encode(&p2));
    let mut case = Case::new();
    let imported = source(&mut case, "imported_source", &e1)?;
    let src = capture_with_size(&mut case, "explicit-derived", 100_000)?;
    let ctxs = [
        add_tcp_context(&mut case, &src, 1, &e1, &p1, &r1)?,
        add_tcp_context(&mut case, &src, 2, &e2, &p2, &r2)?,
    ];
    let plan = RecoveryPlan {
        recipes: vec![base64_decode_recipe()],
        discover_transforms: false,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let pol = merged_context_policy();
    let out = execute(&mut case, &plan, &pol)?;
    assert!(
        out.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::TransformDiscovery)
    );

    let mut tis = Vec::new();
    let mut views = Vec::new();
    for (idx, (c, enc)) in ctxs.iter().zip([&e1, &e2]).enumerate() {
        let exp_orig = if idx == 0 {
            BTreeSet::from([imported, c.run])
        } else {
            BTreeSet::from([c.run])
        };
        let (ti, rc) =
            merged_base64_transform(&case, &out.candidates, enc, &c.plaintext, &exp_orig)?;
        tis.push(ti);
        let v = *contextual_outputs(&case, rc, &c.plaintext, &BTreeSet::from([c.run]))?
            .first()
            .ok_or("view")?;
        assert_eq!(v.ranges.len(), 0);
        views.push(v);
    }
    assert!(
        case.nodes()
            .iter()
            .all(|n| n.kind != "decoding_output" || source_input(n) != Some(imported))
    );
    assert_derived_frames_and_records(&case, &out, &ctxs, &views, &[(&src, &ctxs)], &tis)
}

#[test]
fn disabled_framing_discovery_keeps_explicit_framing() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "disabled-framing", 100_000)?;
    let ctx = add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    let explicit = FramingKind::Delimiter { byte: 0xff };
    let plan = RecoveryPlan {
        recipes: vec![base64_decode_recipe()],
        framings: vec![explicit.clone()],
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let out = execute(&mut case, &plan, &policy())?;
    let origins = BTreeSet::from([ctx.run]);
    let (_, rc) = merged_base64_transform(&case, &out.candidates, &enc, &pt, &origins)?;
    assert_eq!(contextual_outputs(&case, rc, &pt, &origins)?.len(), 1);
    assert!(
        out.candidates
            .iter()
            .all(|c| c.task() != &RecoveryTask::FramingDiscovery)
    );
    assert!(out.candidates.iter().any(|c| {
        c.task() == &RecoveryTask::MaterializeFraming(explicit.clone())
            && c.inputs()
                .iter()
                .any(|i| i.origin_node_ids().contains(&ctx.run))
    }));
    assert!(out.omissions.iter().all(|o| !matches!(
        o,
        RecoveryOmission::FramingDiscoveryInputs { .. }
            | RecoveryOmission::FramingDiscoveryAnalysis { .. }
            | RecoveryOmission::FramingDiscoveryReportDetails { .. }
            | RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::FramingDiscovery,
                ..
            }
    )));
    Ok(())
}

#[test]
fn native_http_coverage_eligibility_for_derived_framing() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    // Fully covered native HTTP run does NOT reopen derived framing; 1-byte uncovered tail DOES
    let full_plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    for fully_covered in [true, false] {
        let mut case = Case::new();
        let s = capture_with_size(
            &mut case,
            if fully_covered {
                "full-http"
            } else {
                "tail-http"
            },
            100_000,
        )?;
        let c = add_tcp_context(&mut case, &s, 1, &enc, &pt, &recs)?;
        add_http_coverage(
            &mut case,
            c.run,
            enc.len(),
            if fully_covered {
                enc.len()
            } else {
                enc.len() - 1
            },
        )?;
        let out = execute(&mut case, &full_plan, &policy())?;
        let orig = BTreeSet::from([c.run]);
        let (_, rc) = merged_base64_transform(&case, &out.candidates, &enc, &pt, &orig)?;
        if fully_covered {
            let edges = case.edges()?;
            let decoded = case
                .nodes()
                .iter()
                .find(|n| {
                    n.kind == "decoding_output"
                        && node_blob_bytes(&case, n) == Some(pt.as_slice())
                        && edges
                            .iter()
                            .any(|e| e.from == n.id && e.to == rc && e.relation == "derived_from")
                })
                .ok_or("decoded")?;
            assert!(out.candidates.iter().all(|cand| {
                cand.task() != &RecoveryTask::FramingDiscovery
                    || cand
                        .inputs()
                        .iter()
                        .all(|i| !i.origin_node_ids().contains(&decoded.id))
            }));
            assert!(out.omissions.iter().all(|o| !matches!(o, RecoveryOmission::FramingDiscoveryInputs { source_id: Some(os), .. } if os == &s)));
        } else {
            let view = *contextual_outputs(&case, rc, &pt, &orig)?
                .first()
                .ok_or("view")?;
            assert!(out.candidates.iter().any(|cand| {
                cand.task() == &RecoveryTask::FramingDiscovery
                    && cand
                        .inputs()
                        .iter()
                        .any(|i| i.origin_node_ids().contains(&view.id))
            }));
        }
    }
    Ok(())
}

#[test]
fn explicit_recipe_without_discovery_skips_contextual_output() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "no-disc", 100_000)?;
    add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    let out = execute(
        &mut case,
        &RecoveryPlan {
            recipes: vec![base64_decode_recipe()],
            ..RecoveryPlan::default()
        },
        &policy(),
    )?;
    assert!(
        out.candidates
            .iter()
            .any(|c| matches!(c.task(), RecoveryTask::Transform(_))
                && matches!(
                    c.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                ))
    );
    assert!(case.nodes().iter().all(|n| n.kind != "decoding_output"
        || n.details.get("shared_transform_receipt").is_none()
        || n.details.get("source_input_node").is_none()));
    Ok(())
}

#[test]
fn context_edge_quota_exhaustion_keeps_transform_and_records_omission() -> TestResult {
    let (pt, recs) = delimited_records([0xa5, 0xb6]);
    let enc = base64_encode(&pt);

    let mut case = Case::new();
    let src = capture_with_size(&mut case, "ctx-quota", 100_000)?;
    let ctx = add_tcp_context(&mut case, &src, 1, &enc, &pt, &recs)?;
    super::super::fill_edges_to_quota(&mut case, ctx.run, MAX_EDGES - 7)?;
    let recipe = base64_decode_recipe();
    let plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        discover_framing: true,
        ..RecoveryPlan::default()
    };
    let pol = policy();
    let mut executor = super::super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    let fplan = super::super::super::framing_discovery::collect_plan(
        executor.case,
        l2_workbench::protocol::ProtocolLimits::default(),
    )?;
    executor.seed_derived_tcp_contexts(&fplan)?;
    let cid = super::super::queued(executor.coordinator.enqueue(
        executor.case,
        ctx.run,
        RecoveryTask::Transform(recipe.clone()),
    )?)?;
    assert_eq!(executor.coordinator.pop_next()?, Some(cid));
    executor.run_transform(cid, ctx.run, &recipe)?;

    let RecoveryCandidateState::Finished {
        stage: super::super::RecoveryStage::Transform,
        result: RecoveryResult::Derived {
            evidence_node_id: rc,
        },
    } = executor.coordinator.candidate(cid).ok_or("cand")?.state()
    else {
        return Err("explicit transform did not finish".into());
    };
    let edges = executor.case.edges()?;
    assert!(executor.case.nodes().iter().any(|n| {
        n.kind == "decoding_output"
            && node_blob_bytes(executor.case, n) == Some(pt.as_slice())
            && edges
                .iter()
                .any(|e| e.from == n.id && e.to == *rc && e.relation == "derived_from")
    }));
    assert!(executor.case.nodes().iter().all(|n| {
        n.kind != "decoding_output"
            || n.details
                .get("shared_transform_receipt")
                .and_then(Value::as_u64)
                != Some(*rc)
            || source_input(n) != Some(ctx.run)
    }));
    let edges_after = executor.case.edge_slots();
    assert!(executor.omissions.iter().any(|o| matches!(
        o,
        RecoveryOmission::ResourceExhausted { task: RecoveryTask::Transform(r), input_node_ids, resource: RecoveryResource::EvidenceEdges, limit, used, requested }
            if r == &recipe && input_node_ids.as_slice() == std::slice::from_ref(&ctx.run) && *limit == MAX_EDGES && *used == edges_after && used + requested > *limit
    )));
    Ok(())
}

#[test]
fn one_byte_negatives_share_a_decoded_cohort_receipt() -> TestResult {
    let mut case = Case::new();
    let source = capture_with_size(&mut case, "compact", 100_000)?;
    let mut count = 0;
    for packet in 1..=4_u8 {
        let bytes = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98 + packet];
        add_tcp_context(
            &mut case,
            &source,
            u64::from(packet),
            &base64_encode(&bytes),
            &bytes,
            &[],
        )?;
        count += bytes.len();
    }
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let _ = execute(&mut case, &plan, &merged_context_policy())?;
    let reports = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "recovery_framing_discovery_report")
        .filter_map(|n| n.details.get("single_byte_negatives"))
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1);
    let report = reports.first().ok_or("grouped receipt")?;
    assert_eq!(report.get("runs"), Some(&json!(4)));
    assert_eq!(report.get("frames"), Some(&json!(count)));
    let sources = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "decoding_output" && source_input(n).is_some())
        .map(|n| n.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(sources.len(), 4);
    assert!(!case.nodes().iter().any(|node| {
        node.kind == "paged_framing_receipt"
            && node
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|id| sources.contains(&id))
    }));
    Ok(())
}

#[test]
fn pairs_require_uniform_negatives_and_a_single_session() -> TestResult {
    for (sessions, starts_with_hex) in [(1_u8, false), (2, false), (1, true)] {
        let mut case = Case::new();
        let source = capture_with_size(&mut case, "pair", 100_000)?;
        for packet in 1..=sessions {
            let mut bytes = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98 + packet];
            if starts_with_hex {
                bytes
                    .first_chunk_mut::<2>()
                    .ok_or("pair")?
                    .copy_from_slice(b"41");
            }
            add_tcp_context(
                &mut case,
                &source,
                u64::from(packet),
                &base64_encode(&bytes),
                &bytes,
                &[],
            )?;
        }
        let plan = RecoveryPlan {
            discover_transforms: true,
            discover_framing: true,
            discover_records: true,
            ..RecoveryPlan::default()
        };
        let _ = execute(&mut case, &plan, &merged_context_policy())?;
        let pairs = case
            .nodes()
            .iter()
            .find_map(|n| n.details.pointer("/single_byte_negatives/pair_frames"));
        let expected = (sessions == 1 && !starts_with_hex).then(|| json!(4));
        assert_eq!(pairs, expected.as_ref(), "{sessions} {starts_with_hex}");
    }
    Ok(())
}

#[test]
fn fast_tar_dispatch_requires_complete_decoded_archive() -> TestResult {
    use crate::{
        arguments::RecoveryProfile, tar::tests::entry,
        workbench::recovery_executor::policy_for_profile,
    };
    use std::io::Write;
    for damaged in [false, true] {
        let mut data = [
            entry("", "empty", b'0', b"")?,
            entry("pool", "item", b'0', b"north")?,
            vec![0; 1024],
        ]
        .concat();
        if damaged {
            *data.last_mut().ok_or("tail")? = 1;
        }
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        writer.write_all(&data)?;
        let mut case = Case::new();
        let source = capture_with_size(&mut case, "fast-tar", 100_000)?;
        add_tcp_context(&mut case, &source, 1, &writer.finish()?, &data, &[])?;
        let plan = RecoveryPlan {
            discover_framing: true,
            discover_transforms: true,
            discover_records: true,
            ..RecoveryPlan::default()
        };
        let policy = policy_for_profile(&case, RecoveryProfile::Fast, 512 << 20)?;
        let result = execute(&mut case, &plan, &policy)?;
        let decoded = case
            .nodes()
            .iter()
            .find(|n| {
                n.kind == "decoding_output"
                    && source_input(n).is_some()
                    && node_blob_bytes(&case, n) == Some(data.as_slice())
            })
            .ok_or("decoded tar")?;
        let members = case
            .nodes()
            .iter()
            .filter(|n| n.kind == "tar_member")
            .collect::<Vec<_>>();
        if damaged {
            assert_eq!(members.len(), 0);
            assert!(
                case.nodes()
                    .iter()
                    .any(|n| n.kind == "paged_framing_receipt"
                        && n.details.get("input_node") == Some(&json!(decoded.id)))
            );
            continue;
        }
        assert_eq!(members.len(), 2);
        let item = members.last().ok_or("file")?;
        assert_eq!(item.details.get("data_offset"), Some(&json!(1024)));
        assert_eq!(node_blob_bytes(&case, item), Some(b"north".as_slice()));
        assert!(result.candidates.iter().any(|c| {
            matches!(c.task(), RecoveryTask::StructuralValidation)
                && c.inputs()
                    .iter()
                    .any(|i| i.origin_node_ids().contains(&item.id))
        }));
        assert!(case.nodes().iter().any(|n| n.kind == "tar_framing_receipt"
            && n.details.get("input_node") == Some(&json!(decoded.id))));
    }
    Ok(())
}
