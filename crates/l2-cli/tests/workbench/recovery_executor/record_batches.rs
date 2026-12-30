use super::*;

#[test]
fn record_report_work_is_bounded() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", &vec![1; 4096])?;
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":0,"width":1,"byte_order":"big_endian"},
        "length":{"offset":0,"width":1,"byte_order":"big_endian"},
        "data_offset":1,
        "length_meaning":"whole_record",
        "sequence_base":1,
        "terminal_sequence":null
    }))?;
    let plan = RecoveryPlan {
        record_schemas: vec![schema.clone()],
        ..RecoveryPlan::default()
    };
    let mut limited = policy();
    limited.resources.max_work_bytes = 64 * 1024;
    limited.record_limits.max_report_bytes = 4 * 1024 * 1024;

    let outcome = execute(&mut case, &plan, &limited)?;

    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "record_parse_receipt")
    );
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::ResourceExhausted {
                        resource: RecoveryResource::WorkBytes,
                        ..
                    },
                    ..
                }
            )
    }));
    assert!(outcome.resources.work_charged_bytes <= outcome.resources.max_work_bytes);
    Ok(())
}

#[test]
fn record_output_budget_precedes_commit() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", &[1, 1, 4, 7])?;
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":1,"width":1,"byte_order":"big_endian"},
        "length":{"offset":2,"width":1,"byte_order":"big_endian"},
        "data_offset":3,
        "length_meaning":"whole_record",
        "sequence_base":1,
        "terminal_sequence":null
    }))?;
    let plan = RecoveryPlan {
        record_schemas: vec![schema.clone()],
        ..RecoveryPlan::default()
    };
    let mut limited = policy();
    limited.resources.max_output_bytes = 128;

    let outcome = execute(&mut case, &plan, &limited)?;

    assert!(!case.nodes().iter().any(|node| {
        matches!(
            node.kind.as_str(),
            "record_parse_receipt" | "record_candidate" | "record_object"
        )
    }));
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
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
    Ok(())
}

#[test]
fn explicit_record_keeps_transforms() -> Result<(), Box<dyn Error>> {
    let mut bytes = vec![0x44, 0, 8];
    bytes.extend_from_slice(b"64656164");
    let mut case = Case::new();
    source(&mut case, "imported_source", &bytes)?;
    let schema = candidate_record_schema()?;
    let plan = RecoveryPlan {
        record_schemas: vec![schema],
        discover_transforms: true,
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy())?;

    let candidate = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "record_candidate"
                && node.details.get("record_count").and_then(Value::as_u64) == Some(1)
        })
        .ok_or("single-record candidate is missing")?;
    assert!(outcome.candidates.iter().any(|recovery| {
        recovery.task() == &RecoveryTask::TransformDiscovery
            && recovery
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&candidate.id))
    }));
    assert!(!outcome.candidates.iter().any(|recovery| {
        recovery.task() == &RecoveryTask::RecursiveExpansion
            && recovery
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&candidate.id))
    }));
    assert!(outcome.candidates.iter().any(|recovery| {
        recovery.task() == &RecoveryTask::StructuralValidation
            && recovery
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&candidate.id))
    }));
    assert!(case.blobs().iter().any(|blob| blob.bytes == [0xde, 0xad]));
    Ok(())
}

#[test]
fn unsupported_bytes_skip_expansion() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", b"unstructured bytes")?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;

    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| candidate.task() == &RecoveryTask::RecursiveExpansion)
    );
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Unsupported,
                    ..
                }
            )
    }));
    Ok(())
}

#[test]
fn records_group_framed_messages() -> Result<(), Box<dyn Error>> {
    let bytes = framed_record_bytes();
    let mut case = Case::new();
    mapped_tcp_run(&mut case, &bytes, b"framed record inputs")?;
    let schema = framed_record_schema()?;
    let plan = RecoveryPlan {
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema],
        ..RecoveryPlan::default()
    };

    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;
    execute(&mut case, &plan, &execution_policy)?;

    let object = case
        .nodes()
        .iter()
        .find(|node| node.kind == "record_object")
        .ok_or("records split across sibling frames were not assembled")?;
    let object_blob = object
        .blob
        .as_deref()
        .ok_or("record object bytes are missing")?;
    let object_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == object_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("record object blob is missing")?;
    assert_eq!(object_bytes, b"xy");
    Ok(())
}

#[test]
fn framed_transform_lineage_batches_second_stage_outputs() -> Result<(), Box<dyn Error>> {
    let bytes = base64_hex_framed_record_bytes()?;
    let mut case = Case::new();
    mapped_tcp_run(&mut case, &bytes, b"multi-stage framed record inputs")?;
    let schema = framed_record_schema()?;
    let base64_recipe = Recipe {
        steps: vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    };
    let hex_recipe = Recipe {
        steps: vec![Operation::HexDecode {}],
        constraints: Vec::new(),
    };
    let plan = RecoveryPlan {
        recipes: vec![base64_recipe, hex_recipe],
        framings: vec![FramingKind::FixedSize { bytes: 24 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };

    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;
    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let batch = successful_record_batch(&outcome.candidates, &schema, 2)?;
    let input_nodes = record_batch_input_nodes(batch)?;
    let expected_parts = framed_record_bytes()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|pair| pair.to_vec())
        .collect::<Vec<_>>();
    let expected_hex_inputs = expected_parts
        .iter()
        .map(Vec::as_slice)
        .map(hexadecimal_bytes)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        batch
            .inputs()
            .iter()
            .map(l2_workbench::recovery::RecoveryInput::blob_id)
            .collect::<Vec<_>>(),
        expected_parts
            .iter()
            .map(Vec::as_slice)
            .map(blob_id)
            .collect::<Vec<_>>()
    );
    assert_eq!(input_nodes.len(), 2);
    for (output_node, expected_hex) in input_nodes.iter().copied().zip(&expected_hex_inputs) {
        assert_second_stage_transform_lineage(
            &case,
            &outcome.candidates,
            output_node,
            expected_hex,
        )?;
    }
    assert_record_receipt_positions(&case, batch, &input_nodes)?;
    let object = case
        .nodes()
        .iter()
        .find(|node| node.kind == "record_object")
        .ok_or("assembled record object is missing")?;
    let object_bytes = case
        .blobs()
        .iter()
        .find(|blob| object.blob.as_deref() == Some(blob.id.as_str()))
        .map(|blob| blob.bytes.as_slice())
        .ok_or("assembled record bytes are missing")?;
    assert_eq!(object_bytes, b"xy");
    Ok(())
}

#[test]
fn equivalent_recipes_share_frame_batch() -> Result<(), Box<dyn Error>> {
    let record_bytes = framed_record_bytes();
    let first_frame = record_bytes
        .get(..8)
        .ok_or("first framed record is missing")?
        .to_vec();
    let mut bytes = first_frame.clone();
    bytes.extend_from_slice(&first_frame);
    let mut case = Case::new();
    mapped_tcp_run(&mut case, &bytes, b"equivalent recipe batch")?;
    let first_recipe = Recipe {
        steps: vec![Operation::RotateBits { count: 0 }],
        constraints: Vec::new(),
    };
    let equivalent_recipe = Recipe {
        steps: vec![Operation::RotateBits { count: 8 }],
        constraints: Vec::new(),
    };
    let schema = framed_record_schema()?;
    let plan = RecoveryPlan {
        recipes: vec![first_recipe.clone(), equivalent_recipe.clone()],
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let transform_count = shared_frame_transform_count(
        &case,
        &outcome.candidates,
        &[first_recipe, equivalent_recipe],
    );
    assert_eq!(transform_count, 1);
    let batch_count = equivalent_record_batch_count(&case, &outcome.candidates, &schema);
    assert_eq!(batch_count, 1);
    let contextual_views = contextual_frame_view_count(&case);
    assert_eq!(contextual_views, 2);
    Ok(())
}

fn successful_record_batch<'a>(
    candidates: &'a [RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
    input_count: usize,
) -> Result<&'a RecoveryCandidate, Box<dyn Error>> {
    candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == input_count
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
        })
        .ok_or_else(|| "ordered record batch is missing".into())
}

fn record_batch_input_nodes(batch: &RecoveryCandidate) -> Result<Vec<u64>, Box<dyn Error>> {
    batch
        .inputs()
        .iter()
        .map(|input| {
            input
                .origin_node_ids()
                .first()
                .copied()
                .ok_or_else(|| "record input provenance is missing".into())
        })
        .collect()
}

fn assert_second_stage_transform_lineage(
    case: &Case,
    candidates: &[RecoveryCandidate],
    output_node: u64,
    expected_hex_input: &[u8],
) -> Result<(), Box<dyn Error>> {
    let second_receipt = decoding_receipt_for_output(case, output_node)?;
    assert_receipt_item_index(case, second_receipt, 0)?;
    let second_stage = transform_candidate_for_receipt(candidates, &hex_recipe(), second_receipt)?;
    assert_eq!(second_stage.depth(), 2);
    let expected_hex_blob = blob_id(expected_hex_input);
    assert_eq!(
        second_stage
            .inputs()
            .first()
            .map(l2_workbench::recovery::RecoveryInput::blob_id),
        Some(expected_hex_blob.as_str())
    );
    let first_output = second_stage
        .inputs()
        .first()
        .and_then(|input| input.origin_node_ids().first())
        .copied()
        .ok_or("first-stage output provenance is missing")?;
    let first_receipt = decoding_receipt_for_output(case, first_output)?;
    let first_stage =
        transform_candidate_for_receipt(candidates, &base64_decode_recipe(), first_receipt)?;
    assert_eq!(first_stage.depth(), 1);
    let first_stage_position = candidates
        .iter()
        .position(|candidate| candidate == first_stage)
        .ok_or("first-stage candidate position is missing")?;
    assert!(
        second_stage
            .parent_ids()
            .iter()
            .any(|parent| parent.index() == first_stage_position)
    );
    let first_output_node = case
        .nodes()
        .iter()
        .find(|node| node.id == first_output)
        .ok_or("first-stage output node is missing")?;
    assert_eq!(
        first_output_node.blob.as_deref(),
        Some(expected_hex_blob.as_str())
    );
    Ok(())
}

fn transform_candidate_for_receipt<'a>(
    candidates: &'a [RecoveryCandidate],
    recipe: &Recipe,
    receipt_node: u64,
) -> Result<&'a RecoveryCandidate, Box<dyn Error>> {
    candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::Transform(recipe.clone())
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { evidence_node_id },
                        ..
                    } if *evidence_node_id == receipt_node
                )
        })
        .ok_or_else(|| "transform candidate receipt is missing".into())
}

pub(super) fn decoding_receipt_for_output(
    case: &Case,
    output_node: u64,
) -> Result<u64, Box<dyn Error>> {
    case.edges()?
        .iter()
        .find(|edge| edge.relation == "produced" && edge.to == output_node)
        .and_then(|edge| {
            case.nodes()
                .iter()
                .find(|node| node.id == edge.from && node.kind == "decoding_receipt")
        })
        .map(|receipt| receipt.id)
        .ok_or_else(|| "decoding receipt for output is missing".into())
}

fn assert_receipt_item_index(
    case: &Case,
    receipt_node: u64,
    expected_index: u64,
) -> Result<(), Box<dyn Error>> {
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.id == receipt_node)
        .ok_or("decoding receipt is missing")?;
    assert_eq!(
        receipt
            .details
            .get("item_index")
            .and_then(serde_json::Value::as_u64),
        Some(expected_index)
    );
    Ok(())
}

fn assert_record_receipt_positions(
    case: &Case,
    batch: &RecoveryCandidate,
    input_nodes: &[u64],
) -> Result<(), Box<dyn Error>> {
    let receipt = record_batch_receipt(batch)?;
    let report = record_receipt_report(case, receipt)?;
    let report_inputs = report
        .get("inputs")
        .and_then(serde_json::Value::as_array)
        .ok_or("record receipt inputs are missing")?;
    assert_eq!(report_inputs.len(), input_nodes.len());
    for (index, output_node) in input_nodes.iter().copied().enumerate() {
        let expected_index = u64::try_from(index)?;
        assert_eq!(
            report_inputs
                .get(index)
                .and_then(|input| input.get("input_node"))
                .and_then(serde_json::Value::as_u64),
            Some(output_node)
        );
        assert_eq!(
            report
                .pointer(&format!("/assembly/groups/0/parts/{index}/input_index"))
                .and_then(serde_json::Value::as_u64),
            Some(expected_index)
        );
        assert_eq!(
            report
                .get("assembly_input_indexes")
                .and_then(serde_json::Value::as_array)
                .and_then(|indexes| indexes.get(index))
                .and_then(serde_json::Value::as_u64),
            Some(expected_index)
        );
    }
    Ok(())
}
