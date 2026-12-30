use super::*;

#[test]
fn framing_sessions_keep_record_batches_separate() -> Result<(), Box<dyn Error>> {
    let bytes = b"0100017801010179";
    let mut case = Case::new();
    mapped_tcp_run(&mut case, bytes, b"first capture session")?;
    mapped_tcp_run(&mut case, bytes, b"second capture session")?;
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":1,"width":1,"byte_order":"big_endian"},
        "length":{"offset":2,"width":1,"byte_order":"big_endian"},
        "data_offset":3,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":1
    }))?;
    let plan = RecoveryPlan {
        recipes: vec![hex_recipe()],
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let batches = outcome
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == 2
                && candidate.inputs().iter().all(|input| {
                    input.origin_node_ids().iter().all(|origin| {
                        case.nodes()
                            .iter()
                            .find(|node| node.id == *origin)
                            .is_some_and(|node| {
                                node.kind == "decoding_output"
                                    && node.details.get("source_input_node").is_some()
                            })
                    })
                })
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
        })
        .collect::<Vec<_>>();
    assert_distinct_framing_sessions(&case, &batches)?;
    Ok(())
}

fn assert_distinct_framing_sessions(
    case: &Case,
    batches: &[&RecoveryCandidate],
) -> Result<(), Box<dyn Error>> {
    assert_eq!(batches.len(), 2);
    let first_batch = batches.first().ok_or("first record batch is missing")?;
    let second_batch = batches.get(1).ok_or("second record batch is missing")?;
    let first_batch_inputs = first_batch
        .inputs()
        .iter()
        .map(|input| {
            input
                .origin_node_ids()
                .first()
                .copied()
                .ok_or("first batch input origin is missing")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let second_batch_inputs = second_batch
        .inputs()
        .iter()
        .map(|input| {
            input
                .origin_node_ids()
                .first()
                .copied()
                .ok_or("second batch input origin is missing")
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_ne!(first_batch_inputs, second_batch_inputs);
    assert!(batches.iter().all(|batch| {
        batch
            .inputs()
            .iter()
            .all(|input| input.origin_node_ids().len() == 1)
    }));
    let edges = case.edges()?;
    let session_receipts = batches
        .iter()
        .map(|batch| {
            batch
                .inputs()
                .iter()
                .map(|input| {
                    input
                        .origin_node_ids()
                        .first()
                        .and_then(|view_id| framing_receipt_for_view(case, &edges, *view_id))
                })
                .collect::<Option<Vec<_>>>()
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("a transformed view lost its framing parent")?;
    let first_session = session_receipts.first().ok_or("first session is missing")?;
    let second_session = session_receipts.get(1).ok_or("second session is missing")?;
    let first_receipt = first_session
        .first()
        .ok_or("first framing receipt is missing")?;
    let second_receipt = second_session
        .first()
        .ok_or("second framing receipt is missing")?;
    assert!(first_session.iter().all(|receipt| receipt == first_receipt));
    assert!(
        second_session
            .iter()
            .all(|receipt| receipt == second_receipt)
    );
    assert_ne!(first_receipt, second_receipt);
    Ok(())
}

#[test]
fn shared_transform_keeps_unframed_record_path() -> Result<(), Box<dyn Error>> {
    let record = [1_u8, 0, 0, b'x'];
    let intermediate = hex_encode(&record)?;
    let doubly_encoded = hex_encode(intermediate.as_bytes())?;
    let mut case = Case::new();
    source(&mut case, "imported_source", doubly_encoded.as_bytes())?;
    mapped_tcp_run(
        &mut case,
        intermediate.as_bytes(),
        b"capture with same bytes as derived source",
    )?;
    let recipe = hex_recipe();
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":1,"width":1},
        "sequence":{"offset":1,"width":1,"byte_order":"big_endian"},
        "length":{"offset":0,"width":1,"byte_order":"big_endian"},
        "data_offset":3,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":0
    }))?;
    let plan = RecoveryPlan {
        recipes: vec![recipe],
        framings: vec![FramingKind::FixedSize {
            bytes: intermediate.len(),
        }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    assert_shared_transform_paths(&case, &outcome.candidates, &schema);
    Ok(())
}

fn assert_shared_transform_paths(
    case: &Case,
    candidates: &[RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
) {
    let contextual_views = case
        .nodes()
        .iter()
        .filter(|node| {
            node.kind == "decoding_output" && node.details.get("shared_transform_receipt").is_some()
        })
        .collect::<Vec<_>>();
    assert_eq!(contextual_views.len(), 2);
    assert!(contextual_views.iter().all(|view| {
        view.details
            .get("source_input_node")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|source_id| case.nodes().iter().any(|node| node.id == source_id))
    }));
    let mut batched_paths = candidates
        .iter()
        .filter(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == 1
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
                && candidate.inputs().first().is_some_and(|input| {
                    input
                        .origin_node_ids()
                        .iter()
                        .any(|origin| contextual_views.iter().any(|view| view.id == *origin))
                })
        })
        .filter_map(|candidate| {
            candidate
                .inputs()
                .first()
                .and_then(|input| input.origin_node_ids().first())
                .copied()
        })
        .collect::<Vec<_>>();
    batched_paths.sort_unstable();
    assert_eq!(
        batched_paths,
        contextual_views
            .iter()
            .map(|view| view.id)
            .collect::<Vec<_>>()
    );
}

#[test]
fn output_budget_stays_terminal() -> Result<(), Box<dyn Error>> {
    let inner = png(&[])?;
    let outer = png(&[(*b"tEXt", inner.as_slice())])?;
    let mut case = Case::new();
    let input = source(&mut case, "http_body", &outer)?;
    let mut limited = policy();
    limited.resources.max_input_bytes_per_item = outer.len();
    limited.resources.max_total_input_bytes_per_candidate = outer.len();
    limited.resources.max_output_bytes = inner
        .len()
        .checked_sub(1)
        .ok_or("nested PNG fixture is empty")?;
    limited.decode_batch_limits.total_output_bytes = outer.len();
    limited.record_limits.max_output_bytes =
        limited.record_limits.max_output_bytes.min(outer.len());
    limited.expansion_limits.retained_bytes = outer.len();
    limited.expansion_limits.objects = 1;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::EmbeddedDiscovery
            && candidate
                .inputs()
                .first()
                .is_some_and(|position| position.origin_node_ids().contains(&input))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::ResourceExhausted {
                        resource: RecoveryResource::OutputBytes,
                        ..
                    },
                    ..
                }
            )
    }));
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "embedded_artifact")
    );
    Ok(())
}

#[test]
fn framing_budget_precedes_commit() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let source_id = case.add_source(
        "synthetic.pcap",
        "capture",
        4,
        &l2_workbench::sha256(b"framing input"),
        None,
    )?;
    let mapping = ByteMapping {
        offset: 0,
        range: SourceRange {
            source: source_id,
            packet: Some(1),
            offset: 0,
            length: 4,
        },
    };
    let input_node = case.add_mapped_bytes_node("tcp_byte_run", b"abcd", &[mapping], json!({}))?;
    let mut limited = policy();
    limited.resources.max_output_bytes = 1;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 2 }],
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &limited)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 2 })
            && candidate
                .inputs()
                .first()
                .is_some_and(|position| position.origin_node_ids().contains(&input_node))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::ResourceExhausted {
                        resource: RecoveryResource::OutputBytes,
                        ..
                    },
                    ..
                }
            )
    }));
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|node| {
                node.kind == "custom_protocol_frame" || node.kind == "custom_protocol_framing_tail"
            })
            .count(),
        0
    );
    Ok(())
}

#[test]
fn expanded_work_uses_shared_budget() -> Result<(), Box<dyn Error>> {
    let compressed = hex_bytes(
        "1f8b08000000000002ffedc1010d000000c2a06cef5fca1e0e28000000e0dd004034a6fe00100000",
    )?;
    let mut case = Case::new();
    source(&mut case, "imported_source", &compressed)?;
    let recipe = Recipe {
        steps: vec![Operation::GzipDecompress {}],
        constraints: Vec::new(),
    };
    let plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        ..RecoveryPlan::default()
    };
    let mut limited = policy();
    limited.resources.max_work_bytes = compressed.len().saturating_add(10);

    let outcome = execute(&mut case, &plan, &limited)?;

    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::Transform(selected),
                resource: RecoveryResource::WorkBytes,
                ..
            } if selected == &recipe
        )
    }));
    assert!(!outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::Transform(recipe.clone())
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { .. },
                    ..
                }
            )
    }));
    Ok(())
}

#[test]
fn embedded_parser_work_is_shared() -> Result<(), Box<dyn Error>> {
    let object = png(&[])?;
    let mut input = object.clone();
    input.extend_from_slice(&object);
    input.extend_from_slice(&object);
    let mut case = Case::new();
    source(&mut case, "http_body", &input)?;
    let mut limited = policy();
    limited.resources.max_work_bytes = input.len().saturating_mul(2);

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::EmbeddedDiscovery {
                omissions,
                ..
            } if omissions.unvalidated_candidate_count == 2
        )
    }));
    assert_eq!(
        case.nodes()
            .iter()
            .filter(|node| node.kind == "embedded_artifact")
            .count(),
        1
    );
    assert_eq!(outcome.validated_artifact_count, 0);
    Ok(())
}

#[test]
fn embedded_receipt_details_stay_bounded() -> Result<(), Box<dyn Error>> {
    let mut input = Vec::new();
    for _ in 0..64 {
        input.extend_from_slice(&l2_workbench::artifact::PNG_SIGNATURE);
        input.extend_from_slice(b"invalid marker");
    }
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", &input)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::EmbeddedDiscovery
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Rejected { .. },
                    ..
                }
            )
    }));
    let receipt = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "embedded_discovery_receipt"
                && node
                    .details
                    .get("input_node")
                    .and_then(serde_json::Value::as_u64)
                    == Some(input_node)
        })
        .ok_or("embedded receipt is missing")?;
    assert!(serde_json::to_vec(&receipt.details)?.len() <= MAX_NODE_DETAILS_BYTES);
    assert!(receipt.details.get("candidates").is_none());
    let receipt_blob = receipt.blob.as_deref().ok_or("receipt blob is missing")?;
    let receipt_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("receipt bytes are missing")?;
    let receipt_hash = l2_workbench::sha256(receipt_bytes);
    assert_eq!(
        receipt
            .details
            .get("report_sha256")
            .and_then(serde_json::Value::as_str),
        Some(receipt_hash.as_str())
    );
    let full_report: serde_json::Value = serde_json::from_slice(receipt_bytes)?;
    assert_eq!(
        full_report
            .get("candidates")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(64)
    );
    Ok(())
}

#[test]
fn candidate_budget_omission() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", b"candidate")?;
    let mut limited = policy();
    limited.resources.max_candidates = 1;

    let outcome = execute(&mut case, &hex_plan(), &limited)?;

    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                resource: RecoveryResource::CandidateCount,
                ..
            }
        )
    }));
    assert!(!outcome.complete);
    Ok(())
}
