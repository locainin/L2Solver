use super::*;

#[test]
fn proposal_receipt_membership_deduplicates_many_values_and_keeps_first_seen_order()
-> Result<(), Box<dyn Error>> {
    let mut receipts = super::super::super::discovery::OrderedUnique::default();

    for receipt in 0..4096_u64 {
        assert!(receipts.try_insert(receipt)?);
    }
    for receipt in (0..4096_u64).rev() {
        assert!(!receipts.try_insert(receipt)?);
    }

    let expected = (0..4096_u64).collect::<Vec<_>>();
    assert_eq!(receipts.as_slice(), expected.as_slice());
    Ok(())
}

#[test]
fn late_terminal_receipt_linking_only_exposes_associations_added_after_commit()
-> Result<(), Box<dyn Error>> {
    let transform_receipt = 77_u64;
    let mut receipts = super::super::super::discovery::OrderedProposalReceipts::default();

    let first_batch = (0..4096_u64).collect::<Vec<_>>();
    for receipt in &first_batch {
        assert!(receipts.try_insert(*receipt)?);
    }
    assert_eq!(
        receipts.pending_for(transform_receipt),
        Some(first_batch.as_slice())
    );

    receipts.mark_linked(transform_receipt);
    assert_eq!(receipts.pending_for(transform_receipt), Some(&[][..]));

    let late_batch = (4096..8192_u64).collect::<Vec<_>>();
    for receipt in &late_batch {
        assert!(receipts.try_insert(*receipt)?);
    }
    assert_eq!(
        receipts.pending_for(transform_receipt),
        Some(late_batch.as_slice())
    );

    receipts.mark_linked(transform_receipt);
    assert_eq!(receipts.pending_for(transform_receipt), Some(&[][..]));
    let all_receipts = (0..8192_u64).collect::<Vec<_>>();
    assert_eq!(
        receipts.pending_for(transform_receipt + 1),
        Some(all_receipts.as_slice())
    );
    Ok(())
}

#[test]
fn default_recovery_discovers_a_two_stage_chain_without_promoting_neutral_bytes()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;

    let hexadecimal = transform_for(&outcome.candidates, &hex_recipe(), b"dead")?;
    let base64_ids = outcome
        .candidates
        .iter()
        .enumerate()
        .filter_map(|(index, candidate)| {
            let RecoveryTask::Transform(recipe) = candidate.task() else {
                return None;
            };
            let is_base64 = recipe.steps.iter().any(|operation| {
                matches!(
                    operation,
                    l2_workbench::derivation::Operation::Base64Decode { .. }
                )
            });
            (is_base64
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.blob_id() == blob_id(BASE64_HEX_INPUT)))
            .then_some(index)
        })
        .collect::<Vec<_>>();
    assert_eq!(base64_ids.len(), 1);
    assert_eq!(
        hexadecimal
            .parent_ids()
            .iter()
            .map(|parent| parent.index())
            .collect::<Vec<_>>(),
        base64_ids
    );
    assert!(matches!(
        hexadecimal.state(),
        RecoveryCandidateState::Finished {
            stage: RecoveryStage::Transform,
            result: RecoveryResult::Derived { .. },
        }
    ));
    assert!(case.blobs().iter().any(|blob| blob.bytes == [0xde, 0xad]));
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::TransformDiscovery
            && candidate.inputs().first().is_some_and(|input| {
                input.origin_node_ids() == [input_node]
                    && input.blob_id() == blob_id(BASE64_HEX_INPUT)
            })
    }));
    assert_eq!(outcome.validated_artifact_count, 0);
    assert!(!case.nodes().iter().any(|node| node.kind == "artifact"));
    Ok(())
}

#[test]
fn region_transform_discovery_queues_the_complete_slice_and_decode_recipe()
-> Result<(), Box<dyn Error>> {
    let input = b"\x01\x02|ZGVhZA==|\xfe";
    let start = 3;
    let length = b"ZGVhZA==".len();
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", input)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;
    let report = discovery_report_for_input(&case, &outcome.candidates, input_node)?;
    let region_candidate = outcome
        .candidates
        .iter()
        .find(|candidate| {
            let RecoveryTask::Transform(recipe) = candidate.task() else {
                return false;
            };
            matches!(
                recipe.steps.as_slice(),
                [
                    l2_workbench::derivation::Operation::Slice {
                        start: recipe_start,
                        length: Some(recipe_length)
                    },
                    l2_workbench::derivation::Operation::Base64Decode { .. }
                ] if *recipe_start == start && *recipe_length == length
            ) && candidate
                .inputs()
                .first()
                .is_some_and(|source| source.blob_id() == blob_id(input))
        })
        .ok_or("bounded region transform candidate is missing")?;

    assert!(matches!(
        region_candidate.state(),
        RecoveryCandidateState::Finished {
            stage: RecoveryStage::Transform,
            result: RecoveryResult::Derived { .. },
        }
    ));
    assert!(case.blobs().iter().any(|blob| blob.bytes == b"dead"));
    assert_eq!(
        report
            .pointer("/scan/region_work_bytes")
            .and_then(Value::as_u64),
        Some(213)
    );
    assert!(
        report
            .pointer("/region_report/coverage/complete")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    );
    Ok(())
}

#[test]
fn region_discovery_retains_complete_negative_assessments_for_the_selected_range()
-> Result<(), Box<dyn Error>> {
    let input = b"\x01\x02|SGVsbG8=bad|\xfe";
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", input)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;
    let report = discovery_report_for_input(&case, &outcome.candidates, input_node)?;
    let expected_end = u64::try_from(3 + b"SGVsbG8=bad".len())?;
    let regions = report
        .pointer("/region_report/regions")
        .and_then(Value::as_array)
        .ok_or("region assessment list is missing")?;
    let invalid_region = regions
        .iter()
        .find(|region| {
            region.pointer("/range/start").and_then(Value::as_u64) == Some(3)
                && region.pointer("/range/end").and_then(Value::as_u64) == Some(expected_end)
        })
        .ok_or("invalid Base64 region was not retained")?;

    assert_eq!(
        invalid_region
            .pointer("/proposal_report/assessments")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(7)
    );
    assert!(
        invalid_region
            .pointer("/proposal_report/proposals")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    );
    assert_eq!(
        report
            .pointer("/region_report/coverage/complete")
            .and_then(Value::as_bool),
        Some(true)
    );
    Ok(())
}

#[test]
fn recover_case_runs_default_transform_discovery_without_a_plan() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", BASE64_HEX_INPUT)?;

    let summary = recover_case(&mut case)?;

    let input_blob_id = blob_id(BASE64_HEX_INPUT);
    assert!(case.nodes().iter().any(|node| {
        node.kind == "recovery_transform_proposal_report"
            && node.details.get("input_node_id").and_then(Value::as_u64) == Some(input_node)
            && node.details.get("input_blob_id").and_then(Value::as_str)
                == Some(input_blob_id.as_str())
    }));
    assert!(case.blobs().iter().any(|blob| blob.bytes == [0xde, 0xad]));
    assert_eq!(summary.validated_artifact_count, 0);
    assert!(!case.nodes().iter().any(|node| node.kind == "artifact"));
    Ok(())
}

#[test]
fn complete_negative_transform_search_is_unsupported_and_not_retained_as_evidence()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input = b"not a supported canonical syntax";
    let input_node = source(&mut case, "http_body", input)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;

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
            result: RecoveryResult::Unsupported,
        }
    ));
    assert_eq!(outcome.complete_negative_transform_searches, 1);
    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "recovery_transform_proposal_report")
    );
    assert_eq!(case.blobs().len(), 1);
    assert!(case.blobs().first().is_some_and(|blob| blob.bytes == input));
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::Transform(_)))
    );
    Ok(())
}

#[test]
fn recover_case_reports_complete_negative_transform_search_count() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "http_body", b"not a supported canonical syntax")?;

    let summary = recover_case(&mut case)?;

    assert_eq!(summary.complete_negative_transform_searches, 1);
    Ok(())
}

#[test]
fn compact_negative_search_keeps_report_detail_omissions_visible() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", b"not a supported canonical syntax")?;
    let mut bounded = policy();
    bounded.transform_exploration.proposal_budget.max_reports = 0;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    assert_eq!(outcome.complete_negative_transform_searches, 1);
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::TransformDiscoveryAnalysis {
            input_node_id,
            omitted_candidates: 0,
            omitted_reports: 7,
        } if *input_node_id == input_node
    )));
    assert!(super::super::super::search_exhaustive_within_plan(
        &outcome.omissions
    ));
    assert!(!super::super::super::report_details_complete(
        &outcome.omissions
    ));
    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "recovery_transform_proposal_report")
    );
    Ok(())
}

#[test]
fn equivalent_transform_keeps_proposal_receipts_for_each_origin() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let http = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let udp = source(&mut case, "udp_payload", BASE64_HEX_INPUT)?;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;

    let discovery_receipts = [http, udp]
        .into_iter()
        .map(|node_id| discovery_report_node_for_input(&case, &outcome.candidates, node_id))
        .collect::<Result<BTreeSet<_>, _>>()?;
    assert_eq!(discovery_receipts.len(), 2);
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
        return Err("merged transform did not retain a completed receipt".into());
    };
    let associated_receipts = case
        .edges()?
        .iter()
        .filter(|edge| {
            edge.from == *transform_receipt
                && edge.relation == "proposed_by"
                && edge.status == EvidenceStatus::Unresolved
        })
        .map(|edge| edge.to)
        .collect::<BTreeSet<_>>();
    assert_eq!(associated_receipts, discovery_receipts);
    let transform_origins = transform
        .inputs()
        .first()
        .ok_or("transform input is missing")?
        .origin_node_ids()
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    assert_eq!(transform_origins, BTreeSet::from([http, udp]));
    assert!(case.nodes().iter().all(|node| {
        node.kind != "decoding_output"
            || node
                .details
                .get("shared_transform_receipt")
                .and_then(Value::as_u64)
                != Some(*transform_receipt)
    }));
    Ok(())
}

#[test]
fn base64_aliases_do_not_consume_association_budget_or_trigger_omissions()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input = b"AA==";
    let input_node = source(&mut case, "http_body", input)?;
    let mut bounded = policy();
    bounded.resources.max_transform_proposal_associations = 1;

    let outcome = execute(&mut case, &automatic_recovery_plan(), &bounded)?;

    let report = discovery_report_for_input(&case, &outcome.candidates, input_node)?;
    let proposals = report
        .pointer("/proposal_report/proposals")
        .and_then(Value::as_array)
        .ok_or("transform proposal list is missing")?;
    assert_eq!(proposals.len(), 1);
    let first_recipe: l2_workbench::derivation::Recipe = serde_json::from_value(
        proposals
            .first()
            .and_then(|proposal| proposal.get("recipe"))
            .cloned()
            .ok_or("first transform proposal recipe is missing")?,
    )?;
    let assessments = report
        .pointer("/proposal_report/assessments")
        .and_then(Value::as_array)
        .ok_or("transform proposal assessments are missing")?;
    assert!(assessments.iter().any(|assessment| {
        assessment
            .pointer("/result/eligible/disposition/alias_of")
            .is_some()
    }));
    assert_eq!(
        report
            .pointer("/proposal_report/omissions/candidates")
            .and_then(Value::as_u64),
        Some(0)
    );
    let input_transforms = outcome
        .candidates
        .iter()
        .filter(|candidate| {
            matches!(candidate.task(), RecoveryTask::Transform(_))
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|source| source.blob_id() == blob_id(input))
        })
        .collect::<Vec<_>>();
    assert_eq!(input_transforms.len(), 1);
    let first_transform = input_transforms
        .first()
        .ok_or("retained transform proposal is missing")?;
    assert_eq!(
        first_transform.task(),
        &RecoveryTask::Transform(first_recipe)
    );
    assert_eq!(outcome.resources.max_transform_proposal_associations, 1);
    assert_eq!(outcome.resources.transform_proposal_associations_charged, 1);
    assert_eq!(
        outcome.resources.transform_proposal_associations_remaining,
        0
    );
    assert!(!outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::TransformProposalAssociations { .. }
    )));
    Ok(())
}

#[test]
fn late_transform_context_reuses_report_associations() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let first_input = source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let late_input = source(&mut case, "udp_payload", BASE64_HEX_INPUT)?;
    let plan = automatic_recovery_plan();
    let execution_policy: RecoveryExecutionPolicy = policy();
    let (coordinator, discovery_id) = queued_discovery(&case, first_input, &execution_policy)?;
    let mut executor =
        super::super::running_executor(&mut case, &plan, &execution_policy, coordinator)?;
    executor.register_transform_discovery_context(discovery_id, None, first_input)?;
    executor.run_transform_discovery(discovery_id, first_input, BASE64_HEX_INPUT.len())?;

    let charged_before_late_context = executor
        .coordinator
        .transform_proposal_associations_charged();
    let candidate_count_before_late_context = executor.coordinator.candidate_count();
    executor.register_transform_discovery_context(discovery_id, None, late_input)?;

    assert_eq!(
        executor
            .coordinator
            .transform_proposal_associations_charged(),
        charged_before_late_context
    );
    assert_eq!(
        executor.coordinator.candidate_count(),
        candidate_count_before_late_context
    );
    let base64_candidate_id = proposal_candidate_id(&executor, &base64_decode_recipe())?;
    assert_eq!(
        proposal_origins(&executor, base64_candidate_id)?,
        BTreeSet::from([first_input, late_input])
    );
    assert!(charged_before_late_context > 0);
    Ok(())
}
