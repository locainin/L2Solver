use super::*;

#[test]
fn only_semantic_sources_seed() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let semantic_sources = [
        ("imported_source", b"4141".as_slice()),
        ("http_body", b"4242".as_slice()),
        ("ftp_data_candidate", b"4343".as_slice()),
        ("tcp_byte_run", b"4444".as_slice()),
        ("udp_payload", b"4545".as_slice()),
        ("udp_trailing_bytes", b"4646".as_slice()),
    ];
    let mut semantic_nodes = Vec::new();
    for (kind, bytes) in semantic_sources {
        semantic_nodes.push((source(&mut case, kind, bytes)?, bytes));
    }
    let packet = case.add_bytes_node("packet", b"4747", Vec::new(), json!({}))?;
    let receipt = case.add_bytes_node(
        "artifact_validation_receipt",
        b"4848",
        Vec::new(),
        json!({}),
    )?;

    let outcome = execute(&mut case, &hex_plan(), &policy())?;

    for (node_id, bytes) in semantic_nodes {
        let transform = only_transform(&outcome.candidates, &hex_recipe(), &blob_id(bytes))?;
        assert!(
            transform
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&node_id))
        );
    }
    assert!(outcome.candidates.iter().all(|candidate| {
        candidate.task() != &RecoveryTask::Transform(hex_recipe())
            || candidate.inputs().first().is_none_or(|input| {
                !input.origin_node_ids().contains(&packet)
                    && !input.origin_node_ids().contains(&receipt)
            })
    }));
    Ok(())
}

#[test]
fn large_source_reaches_discovery() -> Result<(), Box<dyn Error>> {
    let bytes = vec![b'x'; 16 * 1024 * 1024 + 1];
    let mut case = Case::new();
    let input_node = source(&mut case, "imported_source", &bytes)?;
    let policy = normal_policy(&case)?;
    assert!(policy.resources.max_input_bytes_per_item >= bytes.len());
    assert_eq!(policy.resources.max_inputs_per_candidate, MAX_NODES);
    let default_plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let embedded_child_tasks =
        super::super::policy::task_templates_for_node(&default_plan, "embedded_artifact", true);
    let expanded_child_tasks =
        super::super::policy::task_templates_for_node(&default_plan, "archive_member", true);
    let parent_task_multiplicity = embedded_child_tasks
        .len()
        .max(expanded_child_tasks.len())
        .checked_add(super::super::policy::transform_proposal_capacity()?)
        .ok_or("parent task multiplicity is not representable")?;
    assert_eq!(
        policy.resources.max_parent_links,
        super::super::case_scan::MAX_ANALYSIS_LINKS * parent_task_multiplicity
    );
    assert_eq!(
        policy.resources.max_lineage_work,
        (3 * policy.resources.max_candidates + 2 * policy.resources.max_parent_links)
            * (policy.resources.max_depth + 1)
    );
    let resources = policy.resources;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::EmbeddedDiscovery
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&input_node))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Unsupported,
                    ..
                }
            )
    }));
    assert_eq!(
        outcome.resources.max_parent_links,
        resources.max_parent_links
    );
    assert_eq!(
        outcome.resources.max_lineage_work,
        resources.max_lineage_work
    );
    assert_eq!(
        outcome.resources.parent_links_retained + outcome.resources.parent_links_remaining,
        outcome.resources.max_parent_links
    );
    assert_eq!(
        outcome.resources.lineage_work_charged + outcome.resources.lineage_work_remaining,
        outcome.resources.max_lineage_work
    );
    Ok(())
}

#[test]
fn large_source_reaches_validation() -> Result<(), Box<dyn Error>> {
    let bytes = vec![b'x'; 64 * 1024 * 1024];
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", &bytes)?;
    let policy = normal_policy(&case)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&input_node))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Unsupported,
                    ..
                }
            )
    }));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    Ok(())
}

#[test]
fn large_zip_child_reaches_validation() -> Result<(), Box<dyn Error>> {
    let member = vec![b'x'; 16 * 1024 * 1024];
    let member_blob_id = blob_id(&member);
    let archive = stored_zip(b"member.bin", &member)?;
    let mut case = Case::new();
    source(&mut case, "imported_source", &archive)?;
    let policy = normal_policy(&case)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy)?;

    let child_validation = outcome.candidates.iter().find(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.blob_id() == member_blob_id)
    });
    assert!(matches!(
        child_validation.map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            result: RecoveryResult::Unsupported,
            ..
        })
    ));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    Ok(())
}

#[test]
fn normal_policy_covers_nested_archive_work() -> Result<(), Box<dyn Error>> {
    let leaf = png(&[])?;
    let inner = stored_zip(b"leaf.png", &leaf)?;
    let outer = stored_zip(b"nested.zip", &inner)?;
    let leaf_blob_id = blob_id(&leaf);
    let mut case = Case::new();
    source(&mut case, "imported_source", &outer)?;
    let policy = normal_policy(&case)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::RecursiveExpansion
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.blob_id() == blob_id(&inner))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { .. },
                    ..
                }
            )
    }));
    assert!(validated_input_bytes(&case, &outcome.candidates).contains(&leaf));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    assert!(case.blobs().iter().any(|blob| blob.id == leaf_blob_id));
    Ok(())
}

#[test]
fn validation_zip_work_is_shared() -> Result<(), Box<dyn Error>> {
    let first_content = b"first data";
    let second_content = b"other data";
    let first_archive = stored_zip(b"payload", first_content)?;
    let second_archive = stored_zip(b"payload", second_content)?;
    let mut case = Case::new();
    source(&mut case, "imported_source", &first_archive)?;
    source(&mut case, "imported_source", &second_archive)?;
    let root_task_passes = [
        RecoveryTask::EmbeddedDiscovery,
        RecoveryTask::StructuralValidation,
    ];
    let baseline_input_work = first_archive
        .len()
        .checked_mul(root_task_passes.len())
        .and_then(|bytes| bytes.checked_mul(2))
        .ok_or("ZIP fixture baseline work overflowed")?;
    let first_expansion = first_content.len();
    let available_for_second = second_content.len().saturating_sub(1);
    let max_work = baseline_input_work
        .checked_add(first_expansion)
        .and_then(|work| work.checked_add(available_for_second))
        .ok_or("ZIP fixture work limit overflowed")?;
    let mut limited = policy();
    limited.resources.max_work_bytes = max_work;
    limited.embedded_limits.max_validation_attempts = 0;
    limited.embedded_limits.max_zip_operation_expanded_bytes = 0;
    limited.expansion_limits.input_bytes = 0;
    limited.expansion_limits.zip_work_bytes = 0;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    assert_eq!(outcome.validated_artifact_count, 2);
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == "artifact_validation_receipt")
            .count(),
        2
    );
    assert_eq!(
        outcome
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.task() == &RecoveryTask::StructuralValidation
                    && matches!(
                        candidate.state(),
                        RecoveryCandidateState::Finished {
                            result: RecoveryResult::ObservedValidation { .. },
                            ..
                        }
                    )
            })
            .count(),
        2
    );
    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::StructuralValidation,
                resource: RecoveryResource::WorkBytes,
                used,
                requested,
                limit,
                ..
            } if used.saturating_add(*requested) > *limit
        )
    }));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    Ok(())
}

#[test]
fn validation_keeps_zip_artifact_when_shared_member_work_is_omitted() -> Result<(), Box<dyn Error>>
{
    let first_content = b"first";
    let second_content = b"second";
    let archive = stored_zip_entries(&[
        (b"first.bin", first_content),
        (b"second.bin", second_content),
    ])?;
    let mut case = Case::new();
    let input_node = source(&mut case, "imported_source", &archive)?;

    let root_task_passes = [
        RecoveryTask::TransformDiscovery,
        RecoveryTask::EmbeddedDiscovery,
        RecoveryTask::StructuralValidation,
    ];
    let input_work = archive
        .len()
        .checked_mul(root_task_passes.len())
        .ok_or("ZIP fixture baseline work overflowed")?;
    let max_work = input_work
        .checked_add(first_content.len())
        .and_then(|work| work.checked_add(second_content.len().saturating_sub(1)))
        .ok_or("ZIP fixture work limit overflowed")?;
    let mut limited = policy();
    limited.resources.max_work_bytes = max_work;
    limited.embedded_limits.max_validation_attempts = 0;
    limited.embedded_limits.max_zip_operation_expanded_bytes = 0;
    limited.expansion_limits.input_bytes = 0;
    limited.expansion_limits.zip_work_bytes = 0;
    limited.transform_exploration.max_scan_work_bytes_per_input = 0;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &limited)?;

    assert_retained_zip_validation(&case, &outcome)?;
    assert!(has_zip_member_work_limit(
        &outcome.omissions,
        input_node,
        input_work + first_content.len(),
        second_content.len(),
        max_work,
    ));
    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::StageWorkLimit {
                task: RecoveryTask::TransformDiscovery,
                ..
            }
        )
    }));
    assert!(discovery_input_coverage_complete(&outcome.omissions));
    assert!(!search_exhaustive_within_plan(&outcome.omissions));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    Ok(())
}

fn assert_retained_zip_validation(
    case: &Case,
    outcome: &super::super::RecoveryExecutionOutcome,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(outcome.validated_artifact_count, 1, "{outcome:?}");
    let validation_receipt = case
        .nodes()
        .iter()
        .find(|node| node.kind == "artifact_validation_receipt")
        .ok_or("the ZIP validation receipt is missing")?;
    assert_eq!(
        validation_receipt
            .details
            .get("status")
            .and_then(Value::as_str),
        Some("validated")
    );
    assert_eq!(
        validation_receipt
            .details
            .get("format")
            .and_then(Value::as_str),
        Some("zip")
    );
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::ObservedValidation { .. },
                    ..
                }
            )
    }));
    Ok(())
}

fn has_zip_member_work_limit(
    omissions: &[RecoveryOmission],
    input_node: u64,
    expected_used: usize,
    expected_request: usize,
    expected_limit: usize,
) -> bool {
    omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::StructuralValidation,
                input_node_ids,
                resource: RecoveryResource::WorkBytes,
                used,
                requested,
                limit,
                ..
            } if input_node_ids == &[input_node]
                && *used == expected_used
                && *requested == expected_request
                && *limit == expected_limit
                && used.saturating_add(*requested) > *limit
        )
    })
}
