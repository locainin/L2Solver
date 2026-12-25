use super::*;

#[test]
fn bounded_xor_search_is_not_counted_as_a_complete_negative() -> Result<(), Box<dyn Error>> {
    let mut state = 0x482f_57b3_u32;
    let bytes = (0..192)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes().first().copied().unwrap_or_default()
        })
        .collect::<Vec<_>>();
    let mut case = Case::new();
    let input_node = source(&mut case, "tcp_byte_run", &bytes)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    };
    let outcome = execute(&mut case, &plan, &policy())?;
    assert!(outcome.omissions.iter().any(|omission| matches!(omission,
        RecoveryOmission::XorSearchLimit { input_node_id, search_truncated: true, .. } if *input_node_id == input_node
    )));
    assert_eq!(outcome.complete_negative_transform_searches, 0);
    Ok(())
}

fn transform_status_omission_cases() -> [(RecoveryOmission, Option<bool>, bool, Option<bool>); 6] {
    [
        (
            RecoveryOmission::TransformDiscoveryAnalysis {
                input_node_id: 7,
                omitted_candidates: 1,
                omitted_reports: 0,
            },
            Some(true),
            false,
            Some(true),
        ),
        (
            RecoveryOmission::TransformProposalAssociations {
                report_node_id: 12,
                input_node_id: 7,
                used: 1,
                limit: 1,
                requested: 1,
                omitted_count: 1,
            },
            None,
            false,
            Some(true),
        ),
        (
            RecoveryOmission::TransformDiscoveryAnalysis {
                input_node_id: 8,
                omitted_candidates: 0,
                omitted_reports: 2,
            },
            None,
            true,
            Some(false),
        ),
        (
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::TransformDiscovery,
                input_node_ids: vec![8],
                resource: RecoveryResource::OutputBytes,
                limit: 1,
                used: 1,
                requested: 1,
            },
            None,
            true,
            Some(false),
        ),
        (
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::TransformDiscovery,
                input_node_ids: vec![9],
                resource: RecoveryResource::WorkBytes,
                limit: 1,
                used: 0,
                requested: 2,
            },
            None,
            false,
            Some(true),
        ),
        (
            RecoveryOmission::FramingDiscoveryInputs {
                source_id: Some("source".to_owned()),
                omitted_runs: 1,
                reason_counts: BTreeMap::default(),
            },
            Some(false),
            true,
            None,
        ),
    ]
}

#[test]
fn recovery_status_separates_transform_search_and_report_omissions() {
    for (omission, exp_input_cov, exp_exhaustive, exp_report_details) in
        transform_status_omission_cases()
    {
        let slice = std::slice::from_ref(&omission);
        assert_eq!(search_exhaustive_within_plan(slice), exp_exhaustive);
        if let Some(exp) = exp_input_cov {
            assert_eq!(discovery_input_coverage_complete(slice), exp);
        }
        if let Some(exp) = exp_report_details {
            assert_eq!(report_details_complete(slice), exp);
        }
    }
}

#[test]
fn record_case_scan_exhaustion_does_not_skip_unrelated_transform_work() -> Result<(), Box<dyn Error>>
{
    let mut case = Case::new();
    source(&mut case, "imported_source", b"4142")?;
    let mut execution_policy = normal_policy(&case)?;
    execution_policy.record_phase_work_limit = 0;
    let plan = RecoveryPlan {
        recipes: vec![hex_recipe()],
        discover_records: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let transform = only_transform(&outcome.candidates, &hex_recipe(), &blob_id(b"4142"))?;
    assert!(matches!(
        transform.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::Derived { .. },
            ..
        }
    ));
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::RecordDiscovery,
            resource: RecoveryResource::WorkBytes,
            limit: 0,
            ..
        }
    )));
    Ok(())
}

#[test]
fn shared_origin_context() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let http = source(&mut case, "http_body", b"4142")?;
    let udp = source(&mut case, "udp_payload", b"4142")?;
    let outcome = execute(&mut case, &hex_plan(), &policy())?;

    let transform = only_transform(&outcome.candidates, &hex_recipe(), &blob_id(b"4142"))?;
    let input = transform.inputs().first().ok_or("input is missing")?;
    assert_eq!(
        input
            .origin_node_ids()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([http, udp])
    );
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    } = transform.state()
    else {
        return Err("shared transform did not finish with terminal evidence".into());
    };
    let direct_terminal_origins = case
        .edges()
        .iter()
        .filter(|edge| {
            edge.from == *evidence_node_id
                && edge.relation == "derived_from"
                && edge.status == EvidenceStatus::Observed
        })
        .map(|edge| edge.to)
        .collect::<BTreeSet<_>>();
    assert_eq!(direct_terminal_origins, BTreeSet::from([http, udp]));
    Ok(())
}

#[test]
fn recovery_transaction_deduplicates_edges_and_rolls_back() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let from = case.add_node("first", None, Vec::new(), json!({}))?;
    let to = case.add_node("second", None, Vec::new(), json!({}))?;
    let edge = Edge {
        from,
        to,
        relation: "supports".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "first reason".to_owned(),
    };
    let mut alt = edge.clone();
    alt.reason = "second reason".to_owned();
    case.add_edge(edge.clone())?;
    let (plan, pol) = (RecoveryPlan::default(), policy());
    let mut ex = super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    assert!(
        ex.case_transaction(|c| {
            super::super::evidence::add_transaction_edge(c, edge.clone())?;
            super::super::evidence::add_transaction_edge(c, alt.clone())?;
            super::super::evidence::add_transaction_edge(c, alt.clone())?;
            assert_eq!(c.edges().len(), 2);
            Err::<(), _>(RecoveryExecutionError::Evidence(EvidenceError::InvalidJson))
        })
        .is_err()
    );
    assert_eq!(ex.case.edges().len(), 1);
    assert!(
        !ex.case
            .contains_exact_edge(from, to, &alt.relation, alt.status, &alt.reason)
    );
    ex.case_transaction(|c| {
        super::super::evidence::add_transaction_edge(c, edge.clone())?;
        super::super::evidence::add_transaction_edge(c, alt.clone())?;
        super::super::evidence::add_transaction_edge(c, alt.clone())
    })?;
    assert_eq!(ex.case.edges().len(), 2);
    Ok(())
}

#[test]
fn contextual_decoding_view_reuses_repairs_and_rolls_back_on_quota() -> Result<(), Box<dyn Error>> {
    let (plan, pol) = (RecoveryPlan::default(), policy());

    // Repeated view reuses node; different inputs/receipts allocate distinct views
    let mut case = Case::new();
    let i1 = case.add_bytes_node("source", b"input", Vec::new(), json!({}))?;
    let out = case.add_bytes_node("decoding_output", b"output", Vec::new(), json!({}))?;
    let r1 = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    let i2 = case.add_bytes_node("source", b"other input", Vec::new(), json!({}))?;
    let r2 = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    let mut ex = super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    let v1 = ex.contextual_decoding_view(out, r1, i1)?;
    let (n1, e1) = (ex.case.nodes().len(), ex.case.edges().len());
    assert_eq!(ex.contextual_decoding_view(out, r1, i1)?, v1);
    assert_eq!((ex.case.nodes().len(), ex.case.edges().len()), (n1, e1));
    let vi = ex.contextual_decoding_view(out, r1, i2)?;
    let vr = ex.contextual_decoding_view(out, r2, i1)?;
    assert!(vi != v1 && vr != v1 && vi != vr);
    assert_eq!(
        (ex.case.nodes().len(), ex.case.edges().len()),
        (n1 + 2, e1 + 6)
    );

    // Preindexed view is reused and links repaired
    let mut case = Case::new();
    let inp = case.add_bytes_node("source", b"input", Vec::new(), json!({}))?;
    let out = case.add_bytes_node("decoding_output", b"output", Vec::new(), json!({}))?;
    let rc = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    let existing = case.add_bytes_node(
        "decoding_output",
        b"output",
        Vec::new(),
        json!({
            "external_acceptance":"not_tested","shared_transform_receipt":rc,"source_input_node":inp
        }),
    )?;
    let mut ex = super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    let nb = ex.case.nodes().len();
    assert_eq!(ex.contextual_decoding_view(out, rc, inp)?, existing);
    assert_eq!(ex.contextual_decoding_view(out, rc, inp)?, existing);
    assert_eq!((ex.case.nodes().len(), ex.case.edges().len()), (nb, 3));

    // Failed view commit does not cache rolled-back node
    let mut case = Case::new();
    let inp = case.add_bytes_node("source", b"input", Vec::new(), json!({}))?;
    let out = case.add_bytes_node("decoding_output", b"output", Vec::new(), json!({}))?;
    let rc = case.add_node("transform_receipt", None, Vec::new(), json!({}))?;
    fill_edges_to_quota(&mut case, inp, MAX_EDGES - 2)?;
    let mut ex = super::super::test_support::build_executor(&mut case, &plan, &pol)?;
    let before = ex.case.try_clone()?;
    let key = super::super::contextual_view_key(&blob_id(b"output"), rc, inp)?;
    assert!(ex.contextual_decoding_view(out, rc, inp).is_err());
    assert_eq!(*ex.case, before);
    assert!(!ex.case_index.contextual_decoding_views.contains_key(&key));
    Ok(())
}

#[test]
fn repeated_embedded_paths_merge() -> Result<(), Box<dyn Error>> {
    let object = png(&[])?;
    let mut source_bytes = b"prefix".to_vec();
    source_bytes.extend_from_slice(&object);
    source_bytes.extend_from_slice(b"between");
    source_bytes.extend_from_slice(&object);
    let mut case = Case::new();
    source(&mut case, "http_body", &source_bytes)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;

    let object_validations = outcome
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.task() == &RecoveryTask::StructuralValidation
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.blob_id() == blob_id(&object))
        })
        .collect::<Vec<_>>();
    let validation_depths = object_validations
        .iter()
        .map(|candidate| candidate.depth())
        .collect::<BTreeSet<_>>();
    let validation_origins = object_validations
        .iter()
        .flat_map(|candidate| {
            candidate
                .inputs()
                .first()
                .into_iter()
                .flat_map(|input| input.origin_node_ids().iter().copied())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(object_validations.len(), validation_depths.len());
    assert!(validation_origins.len() >= 2);
    assert!(outcome.candidates.iter().all(is_terminal));
    Ok(())
}

#[test]
fn direct_png_reaches_fixed_point_without_self_expansion_omission() -> Result<(), Box<dyn Error>> {
    let object = tiny_png()?;
    let mut case = Case::new();
    let source_node = source(&mut case, "http_body", &object)?;
    let equivalent_source_node = source(&mut case, "udp_payload", &object)?;
    let mut containing_stream = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".to_vec();
    containing_stream.extend_from_slice(&object);
    let stream_node = source(&mut case, "tcp_byte_run", &containing_stream)?;

    let production_policy = normal_policy(&case)?;
    let outcome = execute(&mut case, &RecoveryPlan::default(), &production_policy)?;

    assert!(
        outcome.complete,
        "a whole-input PNG must not exhaust recursion depth by rediscovering itself: {:?}",
        outcome.omissions
    );
    assert_eq!(outcome.validated_artifact_count, 1);
    assert_png_structure_origins(&case, &object, stream_node)?;
    assert_direct_png_validation(
        &case,
        &outcome.candidates,
        source_node,
        equivalent_source_node,
    )
}

fn assert_png_structure_origins(
    case: &Case,
    object: &[u8],
    stream_node: u64,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == "png_structure")
            .count(),
        2,
        "the direct PNG and its distinct nested stream occurrence each retain one structure"
    );
    let nested_artifact = case.nodes().iter().find(|node| {
        node.kind == "embedded_artifact"
            && node.blob.as_deref() == Some(&blob_id(object))
            && node
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                == Some(stream_node)
    });
    let nested_artifact_id = nested_artifact
        .map(|node| node.id)
        .ok_or("the distinct nested PNG occurrence was not retained")?;
    assert!(case.edges().iter().any(|edge| {
        edge.from == stream_node
            && edge.to == nested_artifact_id
            && edge.relation == "contains_embedded_candidate"
            && edge.status == EvidenceStatus::Observed
    }));
    Ok(())
}

fn assert_direct_png_validation(
    case: &Case,
    candidates: &[RecoveryCandidate],
    source_node: u64,
    equivalent_source_node: u64,
) -> Result<(), Box<dyn Error>> {
    let source_validation = candidates.iter().find(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && candidate.depth() == 0
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&source_node))
    });
    assert!(matches!(
        source_validation.map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            result: RecoveryResult::ObservedValidation { .. },
            ..
        })
    ));
    let validation_origins = source_validation
        .and_then(|candidate| candidate.inputs().first())
        .map(|input| {
            input
                .origin_node_ids()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        })
        .ok_or("direct PNG validation input is missing")?;
    assert_eq!(
        validation_origins,
        BTreeSet::from([source_node, equivalent_source_node])
    );
    let validation_receipt = case.nodes().iter().find(|node| {
        node.kind == "artifact_validation_receipt"
            && node
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                == Some(source_node)
    });
    let validation_receipt_id = validation_receipt
        .map(|node| node.id)
        .ok_or("direct PNG validation receipt is missing")?;
    let validation_source_origins = case
        .edges()
        .iter()
        .filter(|edge| {
            edge.from == validation_receipt_id
                && edge.relation == "validated_by"
                && edge.status == EvidenceStatus::Observed
        })
        .map(|edge| edge.to)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        validation_source_origins,
        BTreeSet::from([equivalent_source_node])
    );
    assert!(case.edges().iter().any(|edge| {
        edge.from == source_node
            && edge.to == validation_receipt_id
            && edge.relation == "validated_range"
            && edge.status == EvidenceStatus::Observed
    }));
    assert!(!case.edges().iter().any(|edge| {
        edge.from == validation_receipt_id
            && edge.to == source_node
            && edge.relation == "validated_by"
    }));
    Ok(())
}
