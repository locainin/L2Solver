use super::*;

pub(super) fn policy() -> RecoveryExecutionPolicy {
    let derivation = DerivationLimits::default();
    RecoveryExecutionPolicy {
        prefer_native_framing: false,
        temporary_parent: std::env::temp_dir(),
        resources: RecoveryResourcePolicy {
            max_candidates: 256,
            max_frontier: 256,
            max_inputs_per_candidate: 1,
            max_origins_per_candidate: 8,
            max_input_bytes_per_item: 1024 * 1024,
            max_total_input_bytes_per_candidate: 1024 * 1024,
            max_depth: 6,
            max_output_bytes: 1024 * 1024,
            max_work_bytes: 32 * 1024 * 1024,
            max_candidate_task_identity_bytes: 16 * 1024 * 1024,
            max_transform_proposal_identity_bytes: 1024 * 1024,
            max_transform_proposal_associations: 1024,
            max_parent_links: 1024,
            max_lineage_work: 16 * 1024,
            max_context_aliases: 2048,
            max_pending_origin_links: 1024,
        },
        derivation_limits: derivation,
        decode_batch_limits: DecodeBatchLimits {
            items: 1,
            total_input_bytes: 1024 * 1024,
            total_work_bytes: derivation.max_work_bytes,
            total_output_bytes: derivation.max_output_bytes,
            total_report_bytes: 1024 * 1024,
        },
        record_limits: l2_workbench::protocol::RecordLimits {
            max_output_bytes: 1024 * 1024,
            ..l2_workbench::protocol::RecordLimits::default()
        },
        expansion_limits: ExpansionLimits {
            depth: 6,
            objects: 128,
            input_bytes: 1024 * 1024,
            archive_entries: 128,
            member_bytes: 1024 * 1024,
            zip_work_bytes: 16 * 1024 * 1024,
            retained_bytes: 1024 * 1024,
        },
        embedded_limits: l2_workbench::artifact::EmbeddedDiscoveryLimits {
            max_scan_bytes: 1024 * 1024,
            max_validation_attempts: 128,
            max_candidates: 128,
            png_limits: l2_workbench::artifact::PngLimits::default(),
            zip_limits: l2_workbench::artifact::zip::ZipArtifactLimits::default(),
            max_zip_operation_expanded_bytes: 16 * 1024 * 1024,
        },
        artifact_validation_policy: l2_workbench::artifact::ArtifactValidationPolicy::default(),
        record_schema_proposal_limits: l2_workbench::protocol::RecordSchemaProposalLimits::default(
        ),
        relational_transform_plan: l2_workbench::protocol::RelationalTransformPlan::default(),
        relational_incremental_plan: None,
        transform_exploration: TransformExplorationBudget {
            proposal_budget: TransformProposalBudget {
                max_candidates: 7,
                max_reports: 7,
            },
            max_scan_work_bytes_per_input: 7 * 1024 * 1024,
        },
        framing_discovery_plan: None,
        record_discovery_snapshot: None,
        record_phase_work_limit: 32 * 1024 * 1024,
    }
}

pub(super) fn queued(
    outcome: l2_workbench::recovery::EnqueueOutcome,
) -> Result<l2_workbench::recovery::RecoveryCandidateId, Box<dyn Error>> {
    match outcome {
        l2_workbench::recovery::EnqueueOutcome::Queued(id) => Ok(id),
        _ => Err("expected a new recovery candidate".into()),
    }
}

pub(super) fn assert_speculative_transform_quota(
    executor: &Executor<'_>,
    candidate_id: RecoveryCandidateId,
    recipe: &Recipe,
    input_node: u64,
    resource: RecoveryResource,
    limit: usize,
    used: usize,
) {
    let state = RecoveryCandidateState::Finished {
        stage: RecoveryStage::Transform,
        result: RecoveryResult::ResourceExhausted {
            resource,
            limit,
            used,
            requested: 1,
        },
    };
    assert_eq!(
        executor
            .coordinator
            .candidate(candidate_id)
            .map(RecoveryCandidate::state),
        Some(&state)
    );
    assert!(executor.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::Transform(task_recipe),
            input_node_ids,
            resource: omitted_resource,
            limit: omitted_limit,
            used: omitted_used,
            requested: 1,
        } if task_recipe == recipe
            && input_node_ids == &[input_node]
            && *omitted_resource == resource
            && *omitted_limit == limit
            && *omitted_used == used
    )));
}

pub(super) fn finish_derived(
    case: &mut Case,
    coordinator: &mut RecoveryCoordinator,
    candidate: l2_workbench::recovery::RecoveryCandidateId,
    input: u64,
) -> Result<u64, Box<dyn Error>> {
    let receipt = case.add_bytes_node(
        "recovery_test_receipt",
        b"operation receipt",
        Vec::new(),
        json!({}),
    )?;
    case.add_edge(Edge {
        from: receipt,
        to: input,
        relation: "derived_from".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "The receipt records one exact operation result".to_owned(),
    })?;
    coordinator.finish(
        case,
        candidate,
        RecoveryResult::Derived {
            evidence_node_id: receipt,
        },
    )?;
    Ok(receipt)
}

pub(super) fn running_executor<'a>(
    case: &'a mut Case,
    plan: &'a RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    coordinator: RecoveryCoordinator,
) -> Result<Executor<'a>, RecoveryExecutionError> {
    let case_index = CaseIndex::new(case)?;
    let mut executor = super::super::new_executor(case, plan, policy.clone(), false, None, None)?;
    executor.coordinator = coordinator;
    executor.case_index = case_index;
    Ok(executor)
}

pub(super) fn fill_edges_to_quota(
    case: &mut Case,
    node_id: u64,
    edge_count: usize,
) -> Result<(), Box<dyn Error>> {
    for _ in 0..edge_count {
        case.add_edge(Edge {
            from: node_id,
            to: node_id,
            relation: "existing_relation".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "Existing evidence fills the retained edge budget".to_owned(),
        })?;
    }
    Ok(())
}

pub(super) fn derived_from(
    case: &mut Case,
    child: u64,
    parent_result: u64,
) -> Result<(), Box<dyn Error>> {
    case.add_edge(Edge {
        from: child,
        to: parent_result,
        relation: "derived_from".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "The parent operation retained these exact child bytes".to_owned(),
    })?;
    Ok(())
}

pub(super) fn blob_id(bytes: &[u8]) -> String {
    format!("sha256:{}", l2_workbench::sha256(bytes))
}

pub(super) fn xor(bytes: &[u8], key: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    if key.is_empty() {
        return Err("XOR fixture key cannot be empty".into());
    }
    bytes
        .iter()
        .copied()
        .enumerate()
        .map(|(index, byte)| {
            key.get(index % key.len())
                .copied()
                .map(|key_byte| byte ^ key_byte)
                .ok_or_else(|| "XOR fixture key index is missing".into())
        })
        .collect()
}

pub(super) fn hex_encode(bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes.iter().copied() {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        encoded.push(char::from(
            DIGITS.get(high).copied().ok_or("high nibble is invalid")?,
        ));
        encoded.push(char::from(
            DIGITS.get(low).copied().ok_or("low nibble is invalid")?,
        ));
    }
    Ok(encoded)
}

pub(super) fn hex_bytes(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !value.len().is_multiple_of(2) {
        return Err("hex fixture has an odd length".into());
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(value.len() / 2)?;
    for &[high, low] in value.as_bytes().as_chunks::<2>().0 {
        let high = char::from(high)
            .to_digit(16)
            .ok_or("hex fixture has an invalid digit")?;
        let low = char::from(low)
            .to_digit(16)
            .ok_or("hex fixture has an invalid digit")?;
        bytes.push(u8::try_from((high << 4) | low)?);
    }
    Ok(bytes)
}

pub(super) fn png(chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let header = [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
    add_png_chunk(&mut bytes, *b"IHDR", &header)?;
    for (kind, payload) in chunks {
        add_png_chunk(&mut bytes, *kind, payload)?;
    }
    add_png_chunk(&mut bytes, *b"IEND", &[])?;
    Ok(bytes)
}

pub(in super::super) fn tiny_png() -> Result<Vec<u8>, Box<dyn Error>> {
    super::super::test_support::tiny_png()
}

pub(super) fn add_png_chunk(
    bytes: &mut Vec<u8>,
    kind: [u8; 4],
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    bytes.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&kind);
    bytes.extend_from_slice(payload);
    let mut checksum = crc32fast::Hasher::new();
    checksum.update(&kind);
    checksum.update(payload);
    bytes.extend_from_slice(&checksum.finalize().to_be_bytes());
    Ok(())
}
