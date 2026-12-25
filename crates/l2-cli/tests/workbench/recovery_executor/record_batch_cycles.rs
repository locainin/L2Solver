use super::*;

#[test]
fn framed_identity_transform_cycle_reaches_a_fixed_point() -> Result<(), Box<dyn Error>> {
    let mut source_bytes = framed_record_bytes()
        .get(..8)
        .ok_or("framed record message is missing")?
        .to_vec();
    source_bytes.push(b'z');
    let mut case = Case::new();
    mapped_tcp_run(&mut case, &source_bytes, b"single framed identity input")?;
    let schema = framed_record_schema()?;
    let plan = RecoveryPlan {
        recipes: vec![Recipe {
            steps: vec![Operation::RotateBits { count: 0 }],
            constraints: vec![l2_workbench::derivation::Constraint::Length { bytes: 8 }],
        }],
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };

    let outcome = execute(&mut case, &plan, &policy())?;

    assert_eq!(outcome.cycle_skips, 1);
    assert!(
        outcome.candidate_count < 64,
        "identity transform should settle within a small candidate bound, got {}",
        outcome.candidate_count
    );
    assert_identity_cycle_record_batches(&case, &outcome.candidates, &schema)?;
    Ok(())
}

fn assert_identity_cycle_record_batches(
    case: &Case,
    candidates: &[RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
) -> Result<(), Box<dyn Error>> {
    let depth_two_batches = candidates
        .iter()
        .filter(|candidate| {
            candidate.depth() == 2
                && candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
        })
        .collect::<Vec<_>>();
    let successful_batches = depth_two_batches
        .iter()
        .filter(|candidate| {
            matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { .. },
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(successful_batches.len(), 1);
    let successful_batch = successful_batches
        .first()
        .copied()
        .ok_or("successful frame batch is missing")?;
    assert_record_batch_input_kind(case, successful_batch, "decoding_output")?;

    let nested_record_retries = depth_two_batches
        .iter()
        .filter(|candidate| {
            matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Rejected { .. },
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(nested_record_retries.len(), 1);
    let nested_record_retry = nested_record_retries
        .first()
        .copied()
        .ok_or("nested record retry is missing")?;
    assert_record_batch_input_kind(case, nested_record_retry, "record_candidate")
}

fn assert_record_batch_input_kind(
    case: &Case,
    candidate: &RecoveryCandidate,
    expected_kind: &str,
) -> Result<(), Box<dyn Error>> {
    let input_node = candidate
        .inputs()
        .first()
        .and_then(|input| input.origin_node_ids().first())
        .copied()
        .ok_or("record batch input provenance is missing")?;
    assert_eq!(candidate.inputs().len(), 1);
    let input = case
        .nodes()
        .iter()
        .find(|node| node.id == input_node)
        .ok_or("record batch input node is missing")?;
    assert_eq!(input.kind, expected_kind);
    Ok(())
}

pub(super) fn shared_frame_transform_count(
    case: &Case,
    candidates: &[RecoveryCandidate],
    recipes: &[Recipe],
) -> usize {
    candidates
        .iter()
        .filter(|candidate| {
            matches!(
                candidate.task(),
                RecoveryTask::Transform(recipe) if recipes.contains(recipe)
            ) && candidate.depth() == 1
                && candidate.inputs().first().is_some_and(|input| {
                    input
                        .origin_node_ids()
                        .iter()
                        .filter(|origin| {
                            case.nodes().iter().any(|node| {
                                node.id == **origin && node.kind == "custom_protocol_frame"
                            })
                        })
                        .count()
                        == 2
                })
        })
        .count()
}

pub(super) fn equivalent_record_batch_count(
    case: &Case,
    candidates: &[RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
) -> usize {
    candidates
        .iter()
        .filter(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == 2
                && candidate.inputs().iter().all(|input| {
                    input.origin_node_ids().iter().all(|origin| {
                        case.nodes().iter().any(|node| {
                            node.id == *origin
                                && node.kind == "decoding_output"
                                && node.details.get("source_input_node").is_some()
                        })
                    })
                })
        })
        .count()
}

pub(super) fn contextual_frame_view_count(case: &Case) -> usize {
    case.nodes()
        .iter()
        .filter(|node| {
            node.kind == "decoding_output"
                && node
                    .details
                    .get("source_input_node")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|source| {
                        case.nodes()
                            .iter()
                            .any(|node| node.id == source && node.kind == "custom_protocol_frame")
                    })
        })
        .count()
}

#[test]
fn record_batch_input_and_origin_limits_keep_singletons() -> Result<(), Box<dyn Error>> {
    let bytes = framed_record_bytes();
    let schema = framed_record_schema()?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema.clone()],
        ..RecoveryPlan::default()
    };
    for origin_limit in [false, true] {
        let mut case = Case::new();
        mapped_tcp_run(&mut case, &bytes, b"framed record slots")?;
        let mut pol = policy();
        if origin_limit {
            pol.resources.max_inputs_per_candidate = 2;
            pol.resources.max_origins_per_candidate = 1;
        } else {
            pol.resources.max_inputs_per_candidate = 1;
        }
        let outcome = execute(&mut case, &plan, &pol)?;
        if origin_limit {
            assert!(outcome.omissions.iter().any(|o| matches!(
                o,
                RecoveryOmission::ResourceExhausted { task: RecoveryTask::AssembleRecords(s), input_node_ids, resource: RecoveryResource::OriginCount, limit: 1, requested: 2, .. }
                    if s == &schema && input_node_ids.len() == 2
            )));
            assert!(!outcome.candidates.iter().any(|c| {
                c.task() == &RecoveryTask::AssembleRecords(schema.clone())
                    && c.inputs().len() == 2
                    && matches!(
                        c.state(),
                        RecoveryCandidateState::Finished {
                            result: RecoveryResult::Derived { .. },
                            ..
                        }
                    )
            }));
        } else {
            assert!(outcome.omissions.iter().any(|o| matches!(
                o, RecoveryOmission::ResourceExhausted { task: RecoveryTask::AssembleRecords(s), resource: RecoveryResource::InputCount, .. } if s == &schema
            )));
        }
        let singletons = outcome
            .candidates
            .iter()
            .filter(|c| {
                c.task() == &RecoveryTask::AssembleRecords(schema.clone())
                    && c.inputs().len() == 1
                    && c.inputs()
                        .first()
                        .and_then(|i| i.origin_node_ids().first())
                        .is_some_and(|id| {
                            case.node(*id)
                                .is_some_and(|n| n.kind == "custom_protocol_frame")
                        })
                    && matches!(
                        c.state(),
                        RecoveryCandidateState::Finished {
                            result: RecoveryResult::Derived { .. },
                            ..
                        }
                    )
            })
            .count();
        assert_eq!(singletons, 2);
    }
    Ok(())
}

#[test]
fn record_batch_total_input_limit_keeps_singletons() -> Result<(), Box<dyn Error>> {
    const FRAME_BYTES: usize = 26;
    const TOTAL_INPUT_LIMIT: usize = FRAME_BYTES * 2;

    // Hex encoding expands each framed sibling to the full per-candidate limit
    let mut bytes = vec![0; TOTAL_INPUT_LIMIT];
    for (offset, value) in [(2, 2), (FRAME_BYTES, 0x10), (FRAME_BYTES + 2, 2)] {
        *bytes
            .get_mut(offset)
            .ok_or("framed record fixture offset is missing")? = value;
    }
    let mut case = Case::new();
    mapped_tcp_run(&mut case, &bytes, b"framed record total input bytes")?;
    let schema = total_input_bytes_record_schema()?;
    let recipe = Recipe {
        steps: vec![Operation::HexEncode {
            case: HexCase::Lower,
        }],
        constraints: Vec::new(),
    };
    let plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        framings: vec![FramingKind::FixedSize { bytes: FRAME_BYTES }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;
    execution_policy
        .resources
        .max_total_input_bytes_per_candidate = TOTAL_INPUT_LIMIT;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let batched_input_ids =
        total_input_limit_batch_inputs(&outcome.omissions, &schema, TOTAL_INPUT_LIMIT)?;

    let frame_ids = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "custom_protocol_frame")
        .map(|node| node.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(frame_ids.len(), 2);

    let singleton_records = successful_total_input_record_candidates(
        &case,
        &outcome.candidates,
        &schema,
        &recipe,
        &frame_ids,
    );
    assert_eq!(singleton_records.len(), 2);
    assert_eq!(
        singleton_records
            .iter()
            .map(|(frame_id, _, _, _)| *frame_id)
            .collect::<BTreeSet<_>>(),
        frame_ids
    );
    assert_eq!(
        singleton_records
            .iter()
            .map(|(_, output_node_id, _, _)| *output_node_id)
            .collect::<BTreeSet<_>>(),
        batched_input_ids
    );

    assert_total_input_record_provenance(&case, &singleton_records, TOTAL_INPUT_LIMIT)?;
    Ok(())
}
