use super::*;

#[test]
fn context_links_validation_and_full_graph_stop_at_edge_quota() -> Result<(), Box<dyn Error>> {
    // 1. finish() rolls back partial context links at edge quota
    let mut case = Case::new();
    let (o1, o2) = (
        source(&mut case, "http_body", b"first origin")?,
        source(&mut case, "udp_payload", b"second origin")?,
    );
    let receipt = case.add_bytes_node(
        "recovery_test_receipt",
        b"operation receipt",
        Vec::new(),
        json!({}),
    )?;
    fill_edges_to_quota(&mut case, o1, MAX_EDGES - 1)?;
    let mut pol = policy();
    pol.resources.max_inputs_per_candidate = 2;
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue_nodes(&case, &[o1, o2], RecoveryTask::StructuralValidation)?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let plan = RecoveryPlan::default();
    let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
    let before = ex.case.try_clone()?;
    assert!(
        ex.finish(
            cid,
            RecoveryResult::Derived {
                evidence_node_id: receipt
            }
        )
        .is_err()
    );
    assert_eq!(*ex.case, before);
    assert_eq!(
        ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
        Some(&RecoveryCandidateState::Running(
            RecoveryStage::StructuralValidation
        ))
    );

    // 2. Late context link batch rolls back at edge quota
    let mut case = Case::new();
    let first = source(&mut case, "http_body", b"shared context")?;
    // A late batch must span more than one 16-link description group
    let mut origins = BTreeSet::new();
    for _ in 0..17 {
        origins.insert(source(&mut case, "udp_payload", b"shared context")?);
    }
    fill_edges_to_quota(&mut case, first, MAX_EDGES - 2)?;
    let mut pol = policy();
    pol.resources.max_origins_per_candidate = origins.len() + 1;
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let task = RecoveryTask::Transform(hex_recipe());
    let cid = queued(coord.enqueue(&case, first, task.clone())?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    finish_derived(&mut case, &mut coord, cid, first)?;
    assert_eq!(case.edge_slots(), MAX_EDGES - 1);
    let mut last = None;
    for &origin in &origins {
        let merged = coord.enqueue(&case, origin, task.clone())?;
        assert!(
            matches!(merged, l2_workbench::recovery::EnqueueOutcome::MergedNeedsContext(id) if id == cid)
        );
        last = Some((origin, merged));
    }
    let (origin, merged) = last.ok_or("missing late batch")?;
    let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
    let before = ex.case.try_clone()?;
    assert!(ex.record_enqueue(merged, &task, &[origin]).is_err());
    assert_eq!(*ex.case, before);
    let cand = ex.coordinator.candidate(cid).ok_or("cand")?;
    assert!(matches!(
        cand.state(),
        RecoveryCandidateState::ContextPending { .. }
    ));
    assert_eq!(
        cand.pending_origin_node_ids()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        origins
    );
    Ok(())
}

#[test]
fn validation_receipt_and_full_graph_stop_at_edge_quota() -> Result<(), Box<dyn Error>> {
    let plan = RecoveryPlan::default();
    // 3. Validation receipt & links roll back at edge quota
    let mut case = Case::new();
    let (v1, v2) = (
        source(&mut case, "http_body", b"first validation input")?,
        source(&mut case, "udp_payload", b"second validation input")?,
    );
    fill_edges_to_quota(&mut case, v1, MAX_EDGES - 1)?;
    let mut pol = policy();
    pol.resources.max_inputs_per_candidate = 2;
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue_nodes(&case, &[v1, v2], RecoveryTask::StructuralValidation)?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
    let before = ex.case.try_clone()?;
    assert!(
        ex.run_validation(
            cid,
            &[v1, v2],
            v1,
            b"first validation input".len(),
            ValidationDecision::Rejected {
                format: l2_workbench::artifact::ArtifactValidationFormat::Png,
                input_range: l2_workbench::artifact::FileRange {
                    offset: 0,
                    length: b"first validation input".len()
                },
                reason: "injected rejection".to_owned(),
            }
        )
        .is_err()
    );
    assert_eq!(*ex.case, before);
    assert_eq!(
        ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
        Some(&RecoveryCandidateState::Running(
            RecoveryStage::StructuralValidation
        ))
    );

    // 4. Full evidence graph stops cleanly with one capture-wide omission
    let mut case = Case::new();
    let inp = source(&mut case, "http_body", b"not a recognized file")?;
    fill_edges_to_quota(&mut case, inp, MAX_EDGES)?;
    let nb = case.nodes().len();
    let out = execute(&mut case, &plan, &policy())?;
    assert_eq!(
        (case.edge_count(), case.nodes().len(), out.complete),
        (MAX_EDGES, nb, false)
    );
    assert_eq!(
        out.omissions
            .iter()
            .filter(|o| matches!(
                o,
                RecoveryOmission::ResourceExhausted {
                    resource: RecoveryResource::EvidenceEdges,
                    ..
                }
            ))
            .count(),
        1
    );
    assert!(out.candidates.iter().all(|c| matches!(
        c.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::EvidenceEdges,
                limit: MAX_EDGES,
                used: MAX_EDGES,
                requested: 1
            },
            ..
        }
    )));
    Ok(())
}

#[test]
fn embedded_discovery_edge_quota_records_typed_omission_with_rollback() -> Result<(), Box<dyn Error>>
{
    let plan = RecoveryPlan::default();
    let mut containing = b"prefix".to_vec();
    containing.extend_from_slice(&tiny_png()?);
    let mut case = Case::new();
    let (o1, o2) = (
        source(&mut case, "http_body", &containing)?,
        source(&mut case, "udp_payload", &containing)?,
    );
    fill_edges_to_quota(&mut case, o1, MAX_EDGES - 2)?;
    let pol = policy();
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue(&case, o1, RecoveryTask::EmbeddedDiscovery)?)?;
    assert_eq!(
        coord.enqueue(&case, o2, RecoveryTask::EmbeddedDiscovery)?,
        l2_workbench::recovery::EnqueueOutcome::Merged(cid)
    );
    assert_eq!(coord.pop_next()?, Some(cid));
    let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
    let before = ex.case.try_clone()?;
    ex.run_embedded(cid, &[o1, o2])?;
    assert_eq!(*ex.case, before);
    assert!(
        ex.case
            .nodes()
            .iter()
            .all(|n| n.kind != "embedded_discovery_receipt" && n.kind != "embedded_artifact")
    );
    assert_eq!(
        ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::EmbeddedDiscovery,
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::EvidenceEdges,
                limit: MAX_EDGES,
                used: MAX_EDGES - 2,
                requested: 1
            },
        })
    );
    assert!(ex.omissions.iter().any(|o| matches!(o, RecoveryOmission::ResourceExhausted { task: RecoveryTask::EmbeddedDiscovery, input_node_ids, resource: RecoveryResource::EvidenceEdges, limit: MAX_EDGES, used, requested: 1 } if input_node_ids == &[o1, o2] && *used == MAX_EDGES - 2)));
    Ok(())
}

#[test]
fn framing_edge_and_node_quotas_record_typed_omissions_with_rollback() -> Result<(), Box<dyn Error>>
{
    let plan = RecoveryPlan::default();
    let pol = policy();
    for fill_nodes in [false, true] {
        let mut case = Case::new();
        let inp = mapped_tcp_run(&mut case, b"abcd", b"framing quota")?;
        let (res, lim, expected_used) = if fill_nodes {
            super::super::test_support::fill_case_nodes_to_quota(&mut case)?;
            (RecoveryResource::EvidenceNodes, MAX_NODES, MAX_NODES)
        } else {
            fill_edges_to_quota(&mut case, inp, MAX_EDGES - 3)?;
            (RecoveryResource::EvidenceEdges, MAX_EDGES, MAX_EDGES - 3)
        };
        // The preflight counts both frames and the receipt. Shared links charge their description once
        let expected_request = if fill_nodes { 3 } else { 1 };
        let rule = FramingKind::FixedSize { bytes: 2 };
        let mut coord = RecoveryCoordinator::new(pol.resources);
        let cid =
            queued(coord.enqueue(&case, inp, RecoveryTask::MaterializeFraming(rule.clone()))?)?;
        assert_eq!(coord.pop_next()?, Some(cid));
        let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
        let before = ex.case.try_clone()?;
        ex.run_framing(
            cid,
            inp,
            &[inp],
            &rule,
            FramingSelectionBasis::CallerSupplied {},
        )?;
        assert_eq!(*ex.case, before);
        assert_eq!(
            ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
            Some(&RecoveryCandidateState::Finished {
                stage: RecoveryStage::MaterializeFraming,
                result: RecoveryResult::ResourceExhausted {
                    resource: res,
                    limit: lim,
                    used: expected_used,
                    requested: expected_request
                },
            })
        );
        assert!(ex.omissions.iter().any(|o| matches!(o, RecoveryOmission::ResourceExhausted { task: RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }), input_node_ids, resource, limit, used, requested } if *requested == expected_request && input_node_ids == &[inp] && *resource == res && *limit == lim && *used == expected_used)));
    }
    Ok(())
}

#[test]
fn expansion_probe_node_quota_records_typed_omission_with_rollback() -> Result<(), Box<dyn Error>> {
    let plan = RecoveryPlan::default();
    let pol = policy();
    let mut case = Case::new();
    let inp = source(&mut case, "http_body", &png(&[])?)?;
    while case.nodes().len() < MAX_NODES - 1 {
        case.add_node("quota_filler", None, Vec::new(), json!({}))?;
    }
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue(&case, inp, RecoveryTask::RecursiveExpansion)?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let mut ex = running_executor(&mut case, &plan, &pol, coord)?;
    let before = ex.case.try_clone()?;
    ex.run_expansion(cid, &[inp], inp)?;
    assert_eq!(*ex.case, before);
    assert!(
        ex.case
            .nodes()
            .iter()
            .all(|n| n.kind != "png_structure" && n.kind != "artifact_expansion_receipt")
    );
    assert_eq!(
        ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::RecursiveExpansion,
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::EvidenceNodes,
                limit: MAX_NODES,
                used: MAX_NODES - 1,
                requested: 1
            },
        })
    );
    assert!(ex.omissions.iter().any(|o| matches!(o, RecoveryOmission::ResourceExhausted { task: RecoveryTask::RecursiveExpansion, input_node_ids, resource: RecoveryResource::EvidenceNodes, limit: MAX_NODES, used, requested: 1 } if input_node_ids == &[inp] && *used == MAX_NODES - 1)));
    Ok(())
}

#[test]
fn transform_quota_classifier_leaves_invariant_and_io_failures_unmapped() {
    let case = Case::new();
    assert_eq!(
        super::super::transform::transform_case_quota(
            &case,
            &RecoveryExecutionError::Operational {
                stage: RecoveryStage::Transform,
                source: Box::new(std::io::Error::other("io"))
            }
        ),
        None
    );
    assert_eq!(
        super::super::transform::transform_case_quota(
            &case,
            &RecoveryExecutionError::Coordinator(RecoveryError::InvariantFailure)
        ),
        None
    );
    assert_eq!(
        super::super::transform::transform_case_quota(
            &case,
            &RecoveryExecutionError::Evidence(EvidenceError::QuotaExceeded {
                field: "node source ranges",
                maximum: l2_workbench::evidence::MAX_NODE_RANGES
            })
        ),
        None
    );
    assert_eq!(
        super::super::transform::transform_case_quota(
            &case,
            &RecoveryExecutionError::Operational {
                stage: RecoveryStage::Transform,
                source: Box::new(EvidenceError::QuotaExceeded {
                    field: "nodes",
                    maximum: MAX_NODES
                })
            }
        ),
        Some((RecoveryResource::EvidenceNodes, MAX_NODES, 0))
    );
}

#[test]
fn caller_selected_transform_stays_fatal_at_edge_quota() -> Result<(), Box<dyn Error>> {
    let recipe = hex_recipe();
    let pol = policy();
    let mut case = Case::new();
    let inp = source(&mut case, "http_body", b"4142")?;
    let prop = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"proposal report",
        Vec::new(),
        json!({}),
    )?;
    fill_edges_to_quota(&mut case, inp, MAX_EDGES - 4)?;
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue(&case, inp, RecoveryTask::Transform(recipe.clone()))?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let caller_plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        ..RecoveryPlan::default()
    };
    let mut ex = running_executor(&mut case, &caller_plan, &pol, coord)?;
    let mut receipts = super::super::discovery::OrderedProposalReceipts::default();
    receipts.try_insert(prop)?;
    ex.transform_proposal_receipts.insert(cid, receipts);
    let before = ex.case.try_clone()?;
    assert!(ex.run_transform(cid, inp, &recipe).is_err());
    assert_eq!(*ex.case, before);
    assert_eq!(
        ex.coordinator.candidate(cid).map(RecoveryCandidate::state),
        Some(&RecoveryCandidateState::Running(RecoveryStage::Transform))
    );
    Ok(())
}

#[test]
fn speculative_transform_edge_quota_is_typed_and_later_candidate_completes()
-> Result<(), Box<dyn Error>> {
    let recipe = hex_recipe();
    let pol = policy();
    let empty_plan = RecoveryPlan::default();
    let mut case = Case::new();
    let (inp, later_inp) = (
        source(&mut case, "http_body", b"4142")?,
        source(&mut case, "http_body", b"41")?,
    );
    let prop = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"proposal report",
        Vec::new(),
        json!({}),
    )?;
    fill_edges_to_quota(&mut case, inp, MAX_EDGES - 4)?;
    let later_recipe = Recipe {
        steps: vec![Operation::HexDecode {}],
        constraints: vec![Constraint::Length { bytes: 2 }],
    };
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue(&case, inp, RecoveryTask::Transform(recipe.clone()))?)?;
    let lcid = queued(coord.enqueue(
        &case,
        later_inp,
        RecoveryTask::Transform(later_recipe.clone()),
    )?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let mut ex = running_executor(&mut case, &empty_plan, &pol, coord)?;
    let mut receipts = super::super::discovery::OrderedProposalReceipts::default();
    receipts.try_insert(prop)?;
    ex.transform_proposal_receipts.insert(cid, receipts);
    let before = ex.case.try_clone()?;
    ex.run_transform(cid, inp, &recipe)?;
    assert_eq!(*ex.case, before);
    assert_speculative_transform_quota(
        &ex,
        cid,
        &recipe,
        inp,
        RecoveryResource::EvidenceEdges,
        MAX_EDGES,
        MAX_EDGES - 4,
    );
    assert_eq!(ex.coordinator.pop_next()?, Some(lcid));
    ex.run_transform(lcid, later_inp, &later_recipe)?;
    assert!(matches!(
        ex.coordinator.candidate(lcid).map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            stage: RecoveryStage::Transform,
            result: RecoveryResult::Rejected { .. }
        })
    ));
    assert_eq!(ex.case.edge_count(), MAX_EDGES);
    Ok(())
}

#[test]
fn speculative_transform_node_quota_is_typed_with_atomic_rollback() -> Result<(), Box<dyn Error>> {
    let recipe = hex_recipe();
    let pol = policy();
    let empty_plan = RecoveryPlan::default();
    let mut case = Case::new();
    let inp = source(&mut case, "http_body", b"4142")?;
    while case.nodes().len() < MAX_NODES - 2 {
        case.add_node("quota_filler", None, Vec::new(), json!({}))?;
    }
    let prop = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"proposal report",
        Vec::new(),
        json!({}),
    )?;
    let mut coord = RecoveryCoordinator::new(pol.resources);
    let cid = queued(coord.enqueue(&case, inp, RecoveryTask::Transform(recipe.clone()))?)?;
    assert_eq!(coord.pop_next()?, Some(cid));
    let mut ex = running_executor(&mut case, &empty_plan, &pol, coord)?;
    let mut receipts = super::super::discovery::OrderedProposalReceipts::default();
    receipts.try_insert(prop)?;
    ex.transform_proposal_receipts.insert(cid, receipts);
    let before = ex.case.try_clone()?;
    ex.run_transform(cid, inp, &recipe)?;
    assert_eq!(*ex.case, before);
    assert_speculative_transform_quota(
        &ex,
        cid,
        &recipe,
        inp,
        RecoveryResource::EvidenceNodes,
        MAX_NODES,
        MAX_NODES - 1,
    );
    Ok(())
}

#[test]
fn late_shallow_context_is_separate() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let root_node = source(&mut case, "http_body", b"root")?;
    let shallow_node = source(&mut case, "udp_payload", b"same bytes")?;
    let mut coordinator = RecoveryCoordinator::new(policy().resources);
    let task = RecoveryTask::transform(Operation::Reverse {});
    let root = queued(coordinator.enqueue(&case, root_node, RecoveryTask::RecursiveExpansion)?)?;
    coordinator.pop_next()?;
    let root_result = finish_derived(&mut case, &mut coordinator, root, root_node)?;

    let middle = source(&mut case, "archive_member", b"middle")?;
    derived_from(&mut case, middle, root_result)?;
    let middle_work = queued(coordinator.enqueue_derived(root, &case, &[middle], task.clone())?)?;
    assert_eq!(coordinator.pop_next()?, Some(middle_work));
    let middle_result = finish_derived(&mut case, &mut coordinator, middle_work, middle)?;

    let deep_node = source(&mut case, "archive_member", b"same bytes")?;
    derived_from(&mut case, deep_node, middle_result)?;
    let deep_work =
        queued(coordinator.enqueue_derived(middle_work, &case, &[deep_node], task.clone())?)?;
    assert_eq!(coordinator.pop_next()?, Some(deep_work));
    finish_derived(&mut case, &mut coordinator, deep_work, deep_node)?;

    let shallow_work = queued(coordinator.enqueue(&case, shallow_node, task)?)?;
    assert_ne!(deep_work, shallow_work);
    assert_eq!(
        coordinator
            .candidate(deep_work)
            .map(RecoveryCandidate::depth),
        Some(2)
    );
    assert_eq!(
        coordinator
            .candidate(shallow_work)
            .map(RecoveryCandidate::depth),
        Some(0)
    );
    Ok(())
}

#[test]
fn large_cohort_diagnostics_keep_the_reason_before_node_ids() {
    let omission = RecoveryOmission::ResourceExhausted {
        task: RecoveryTask::RecordDiscovery,
        input_node_ids: (1..=10_000).collect(),
        resource: RecoveryResource::EvidenceEdges,
        limit: MAX_EDGES,
        used: MAX_EDGES,
        requested: 10_000,
    };
    let rendered = omission.to_string();
    let prefix = rendered.split('[').next().unwrap_or_default();
    assert!(prefix.contains("evidence edge limit"));
    assert!(prefix.contains("requested 10000"));
    assert!(prefix.contains("10000 input nodes"));
    assert!(rendered.ends_with("9999, 10000]"));
}

#[test]
fn inferred_transform_links_each_duplicate_origin_once() -> Result<(), Box<dyn Error>> {
    let recipe = hex_recipe();
    let policy = policy();
    let plan = RecoveryPlan::default();
    let mut case = Case::new();
    let first = source(&mut case, "http_body", b"4142")?;
    let other = source(&mut case, "udp_payload", b"4142")?;
    let proposal = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"report",
        Vec::new(),
        json!({}),
    )?;
    let mut coord = RecoveryCoordinator::new(policy.resources);
    let task = RecoveryTask::Transform(recipe.clone());
    let id = queued(coord.enqueue(&case, first, task.clone())?)?;
    coord.enqueue(&case, other, task)?;
    assert_eq!(coord.pop_next()?, Some(id));
    let mut ex = running_executor(&mut case, &plan, &policy, coord)?;
    let mut receipts = super::super::discovery::OrderedProposalReceipts::default();
    receipts.try_insert(proposal)?;
    ex.transform_proposal_receipts.insert(id, receipts);
    ex.run_transform(id, first, &recipe)?;
    let receipt = ex
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "decoding_receipt")
        .ok_or("missing receipt")?;
    for origin in [first, other] {
        assert!(
            ex.case
                .has_edge(receipt.id, origin, "derived_from", EvidenceStatus::Observed)?
        );
        assert!(!ex.case.has_edge(
            receipt.id,
            origin,
            "decoding_result",
            EvidenceStatus::Observed
        )?);
    }
    Ok(())
}

#[test]
#[cfg(target_pointer_width = "64")]
fn paged_case_keeps_scheduling_past_legacy_edge_quota() -> Result<(), Box<dyn Error>> {
    use super::super::evidence::saturated_case_evidence;
    let mut case = Case::new();
    let input = source(&mut case, "http_body", &tiny_png()?)?;
    fill_edges_to_quota(&mut case, input, MAX_EDGES)?;
    let task = RecoveryTask::EmbeddedDiscovery;
    assert!(saturated_case_evidence(&case, &task).is_some());
    case.enable_paged_relationships();
    assert!(saturated_case_evidence(&case, &task).is_none());
    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;
    assert!(case.edge_count() > MAX_EDGES);
    assert!(outcome.omissions.iter().all(|item| !matches!(
        item,
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::EvidenceEdges,
            ..
        }
    )));
    assert!(
        case.nodes()
            .iter()
            .any(|node| node.kind == "artifact_validation_receipt")
    );
    Ok(())
}
