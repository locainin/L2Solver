use super::*;

#[test]
fn late_proposal_association_updates_an_already_finished_transform_receipt()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let mut plan = automatic_recovery_plan();
    plan.recipes.push(base64_decode_recipe());

    let outcome = execute(&mut case, &plan, &policy())?;

    let transform = transform_for(
        &outcome.candidates,
        &base64_decode_recipe(),
        BASE64_HEX_INPUT,
    )?;
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived {
            evidence_node_id: transform_receipt,
        },
        ..
    } = transform.state()
    else {
        return Err("explicit Base64 transform did not finish before discovery".into());
    };
    let report_node = discovery_report_node_for_input(&case, &outcome.candidates, input_node)?;
    assert!(case.edges()?.iter().any(|edge| {
        edge.from == *transform_receipt
            && edge.to == report_node
            && edge.relation == "proposed_by"
            && edge.status == EvidenceStatus::Unresolved
    }));
    Ok(())
}

#[test]
fn proposal_candidate_budget_is_explicit_in_the_retained_report() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let mut bounded = policy();
    bounded.transform_exploration.proposal_budget.max_candidates = 0;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let report = discovery_report_for_input(&case, &outcome.candidates, input_node)?;
    assert_eq!(
        report.get("version").and_then(Value::as_u64),
        Some(u64::from(TRANSFORM_PROPOSAL_FORMAT_VERSION))
    );
    assert_eq!(
        report.pointer("/input/node_id").and_then(Value::as_u64),
        Some(input_node)
    );
    let input_blob_id = blob_id(BASE64_HEX_INPUT);
    assert_eq!(
        report.pointer("/input/blob_id").and_then(Value::as_str),
        Some(input_blob_id.as_str())
    );
    assert_eq!(
        report.pointer("/input/byte_length").and_then(Value::as_u64),
        Some(BASE64_HEX_INPUT.len() as u64)
    );
    assert_eq!(
        report
            .pointer("/scan/operation_count")
            .and_then(Value::as_u64),
        Some(7)
    );
    assert_eq!(
        report
            .pointer("/scan/work_bytes_charged")
            .and_then(Value::as_u64),
        Some(230)
    );
    assert_eq!(
        report
            .pointer("/proposal_budget/max_candidates")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        report
            .pointer("/proposal_budget/max_reports")
            .and_then(Value::as_u64),
        Some(7)
    );
    assert_eq!(
        report
            .pointer("/proposal_report/omissions/candidates")
            .and_then(Value::as_u64),
        Some(1)
    );
    let assessments = report
        .pointer("/proposal_report/assessments")
        .and_then(Value::as_array)
        .ok_or("discovery report assessments are missing")?;
    assert!(assessments.iter().any(|assessment| {
        assessment
            .pointer("/result/eligible/disposition")
            .and_then(Value::as_str)
            == Some("omitted_by_candidate_budget")
    }));
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::Transform(_)))
    );
    Ok(())
}

#[test]
fn report_budget_omissions_do_not_skip_candidate_scanning_or_scheduling()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let mut bounded = policy();
    bounded.transform_exploration.proposal_budget.max_reports = 0;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let report = discovery_report_for_input(&case, &outcome.candidates, input_node)?;
    assert_eq!(
        report
            .pointer("/proposal_report/omissions/reports")
            .and_then(Value::as_u64),
        Some(7)
    );
    assert_eq!(
        report
            .pointer("/proposal_report/assessments")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        report
            .pointer("/proposal_report/proposals")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert!(
        outcome
            .candidates
            .iter()
            .any(|candidate| candidate.task() == &RecoveryTask::Transform(base64_decode_recipe()))
    );
    Ok(())
}

#[test]
fn proposal_scheduling_and_report_bytes_are_deterministic() -> Result<(), Box<dyn Error>> {
    let first = run_signature()?;
    let second = run_signature()?;
    assert_eq!(first, second);
    Ok(())
}

#[test]
fn discovery_scan_stage_limit_is_a_partial_result_without_global_work_charge()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let mut bounded = policy();
    bounded.transform_exploration.max_scan_work_bytes_per_input = 1;
    // Keep the scan task as the only accepted candidate so global work charges
    // contain only the input read, not the rejected per-input assessment
    bounded.resources.max_candidates = 1;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let discovery = outcome
        .candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::TransformDiscovery
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids() == [input_node])
        })
        .ok_or("transform discovery candidate is missing")?;
    assert!(matches!(
        discovery.state(),
        RecoveryCandidateState::Finished {
            stage: RecoveryStage::TransformDiscovery,
            result: RecoveryResult::Omitted,
        }
    ));
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::StageWorkLimit {
            task: RecoveryTask::TransformDiscovery,
            limit: 1,
            work_bytes: 230,
            input_node_ids,
        } if input_node_ids == &[input_node]
    )));
    assert_eq!(
        outcome.resources.work_charged_bytes + outcome.resources.work_remaining_bytes,
        outcome.resources.max_work_bytes
    );
    assert_eq!(outcome.resources.work_charged_bytes, BASE64_HEX_INPUT.len());
    assert!(!outcome.complete);
    Ok(())
}

#[test]
fn transform_discovery_stage_work_limit_marks_search_non_exhaustive() {
    let omission = RecoveryOmission::StageWorkLimit {
        task: RecoveryTask::TransformDiscovery,
        input_node_ids: vec![1],
        limit: 1,
        work_bytes: 62,
    };

    assert!(!super::super::super::search_exhaustive_within_plan(&[
        omission
    ]));
}

#[test]
fn edge_quota_does_not_leave_an_unlinked_discovery_report() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    for _ in case.edge_count()..MAX_EDGES {
        case.add_edge(Edge {
            from: input_node,
            to: input_node,
            relation: "quota_fixture".to_owned(),
            status: EvidenceStatus::Unresolved,
            reason: "Fill the bounded edge table for an atomicity regression".to_owned(),
        })?;
    }
    let mut bounded = policy();
    bounded.resources.max_candidates = 1;
    let before = case.try_clone()?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let discovery = outcome
        .candidates
        .iter()
        .find(|candidate| candidate.task() == &RecoveryTask::TransformDiscovery)
        .ok_or("transform discovery candidate is missing")?;
    assert!(matches!(
        discovery.state(),
        RecoveryCandidateState::Finished {
            stage: RecoveryStage::TransformDiscovery,
            result: RecoveryResult::ResourceExhausted {
                resource: l2_workbench::recovery::RecoveryResource::EvidenceEdges,
                limit: MAX_EDGES,
                used: MAX_EDGES,
                requested: 1,
            },
        }
    ));
    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "recovery_transform_proposal_report")
    );
    assert_eq!(
        case, before,
        "failed report retention leaves the Case unchanged"
    );
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::Transform(_))),
        "transform recipes are not scheduled without a retained proposal report"
    );
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::TransformDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::EvidenceEdges,
            limit: MAX_EDGES,
            used: MAX_EDGES,
            requested: 1,
            ..
        }
    )));
    assert!(!outcome.complete);
    assert_eq!(
        outcome.resources.work_charged_bytes,
        expected_source_discovery_work(BASE64_HEX_INPUT)?
    );
    Ok(())
}

#[test]
fn node_quota_does_not_leave_an_unpublished_discovery_report() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    while case.nodes().len() < l2_workbench::evidence::MAX_NODES {
        case.add_node("quota_filler", None, Vec::new(), serde_json::json!({}))?;
    }
    let before = case.try_clone()?;
    let mut bounded = policy();
    bounded.resources.max_candidates = 1;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let discovery = outcome
        .candidates
        .iter()
        .find(|candidate| candidate.task() == &RecoveryTask::TransformDiscovery)
        .ok_or("transform discovery candidate is missing")?;
    assert!(matches!(
        discovery.state(),
        RecoveryCandidateState::Finished {
            stage: RecoveryStage::TransformDiscovery,
            result: RecoveryResult::ResourceExhausted {
                resource: l2_workbench::recovery::RecoveryResource::EvidenceNodes,
                limit: l2_workbench::evidence::MAX_NODES,
                used: l2_workbench::evidence::MAX_NODES,
                requested: 1,
            },
        }
    ));
    assert_eq!(
        case, before,
        "the failed report publication leaves no node behind"
    );
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::Transform(_))),
        "transform recipes are not scheduled without a retained proposal report"
    );
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::TransformDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::EvidenceNodes,
            limit: l2_workbench::evidence::MAX_NODES,
            used: l2_workbench::evidence::MAX_NODES,
            requested: 1,
            input_node_ids,
        } if input_node_ids == &[input_node]
    )));
    assert!(!outcome.complete);
    assert_eq!(
        outcome.resources.work_charged_bytes,
        expected_source_discovery_work(BASE64_HEX_INPUT)?
    );
    Ok(())
}

#[test]
fn late_proposal_link_batch_rolls_back_when_only_one_edge_slot_remains()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let execution_policy: RecoveryExecutionPolicy = policy();
    let mut coordinator = RecoveryCoordinator::new(execution_policy.resources);
    let candidate_id = super::super::queued(coordinator.enqueue(
        &case,
        input_node,
        RecoveryTask::Transform(base64_decode_recipe()),
    )?)?;
    assert_eq!(coordinator.pop_next()?, Some(candidate_id));
    let transform_receipt =
        super::super::finish_derived(&mut case, &mut coordinator, candidate_id, input_node)?;
    let first_report = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"first proposal report",
        Vec::new(),
        serde_json::json!({}),
    )?;
    let second_report = case.add_bytes_node(
        "recovery_transform_proposal_report",
        b"second proposal report",
        Vec::new(),
        serde_json::json!({}),
    )?;
    for _ in case.edge_count()..MAX_EDGES - 1 {
        case.add_edge(Edge {
            from: input_node,
            to: input_node,
            relation: "quota_fixture".to_owned(),
            status: EvidenceStatus::Unresolved,
            reason: "Leave one evidence edge slot for the atomicity regression".to_owned(),
        })?;
    }

    let mut proposal_receipts = super::super::super::discovery::OrderedProposalReceipts::default();
    proposal_receipts.try_insert(first_report)?;
    proposal_receipts.try_insert(second_report)?;
    let plan = RecoveryPlan::default();
    let mut executor =
        super::super::running_executor(&mut case, &plan, &execution_policy, coordinator)?;
    executor
        .transform_proposal_receipts
        .insert(candidate_id, proposal_receipts);
    let edges_before = executor.case.edges()?.to_vec();

    let link_result = executor.link_transform_proposals(candidate_id, transform_receipt);

    assert!(link_result.is_ok());
    assert_eq!(executor.case.edges()?, edges_before);
    let receipts = executor
        .transform_proposal_receipts
        .get(&candidate_id)
        .ok_or("transform proposal receipts are missing")?;
    assert_eq!(
        receipts.pending_for(transform_receipt),
        Some(&[first_report, second_report][..])
    );
    assert!(executor.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::Transform(_),
            resource: RecoveryResource::EvidenceEdges,
            limit: MAX_EDGES,
            used,
            requested: 2,
            ..
        } if *used == MAX_EDGES - 1
    )));
    assert!(matches!(
        executor
            .coordinator
            .candidate(candidate_id)
            .map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            result: RecoveryResult::Derived { .. },
            ..
        })
    ));
    Ok(())
}

#[test]
fn normal_work_allowance_covers_context_separate_scans_for_equal_bytes()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    source(&mut case, "udp_payload", BASE64_HEX_INPUT)?;
    let normal = normal_policy(&case)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &normal)?;

    assert!(
        outcome.omissions.is_empty(),
        "unexpected omissions: {:?}",
        outcome.omissions
    );
    assert!(outcome.resources.work_charged_bytes <= normal.resources.max_work_bytes);
    let hex = transform_for(&outcome.candidates, &hex_recipe(), b"dead")?;
    assert!(matches!(
        hex.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::Derived { .. },
            ..
        }
    ));
    assert!(case.blobs().iter().any(|blob| blob.bytes == [0xde, 0xad]));
    Ok(())
}
