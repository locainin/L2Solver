use super::*;

pub(super) fn total_input_bytes_record_schema()
-> Result<l2_workbench::protocol::RecordSchema, Box<dyn Error>> {
    Ok(serde_json::from_value(json!({
        "records_offset":2,
        "count":{"kind":"exact","records":1},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":1,"width":1,"byte_order":"big_endian"},
        "length":{"offset":3,"width":1,"byte_order":"big_endian"},
        "data_offset":4,
        "length_meaning":"whole_record",
        "sequence_base":48,
        "terminal_sequence":48
    }))?)
}

pub(super) fn total_input_limit_batch_inputs(
    omissions: &[RecoveryOmission],
    schema: &l2_workbench::protocol::RecordSchema,
    limit: usize,
) -> Result<BTreeSet<u64>, Box<dyn Error>> {
    omissions
        .iter()
        .find_map(|omission| {
            let RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::AssembleRecords(selected),
                input_node_ids,
                resource: RecoveryResource::TotalInputBytes,
                limit: selected_limit,
                used,
                requested,
            } = omission
            else {
                return None;
            };
            (selected == schema
                && input_node_ids.len() == 2
                && *selected_limit == limit
                && *used == limit
                && *requested == limit)
                .then(|| input_node_ids.iter().copied().collect())
        })
        .ok_or_else(|| "batched total input limit omission is missing".into())
}

pub(super) fn successful_total_input_record_candidates(
    case: &Case,
    candidates: &[RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
    recipe: &Recipe,
    frame_ids: &BTreeSet<u64>,
) -> Vec<(u64, u64, u64, u64)> {
    candidates
        .iter()
        .filter_map(|candidate| {
            if candidate.task() != &RecoveryTask::AssembleRecords(schema.clone())
                || candidate.inputs().len() != 1
            {
                return None;
            }
            let [output_node_id] = candidate.inputs().first()?.origin_node_ids() else {
                return None;
            };
            if !case
                .nodes()
                .iter()
                .any(|node| node.id == *output_node_id && node.kind == "decoding_output")
            {
                return None;
            }
            let transform_receipt = decoding_receipt_for_output(case, *output_node_id).ok()?;
            let transform = candidates.iter().find(|candidate| {
                candidate.task() == &RecoveryTask::Transform(recipe.clone())
                    && matches!(
                        candidate.state(),
                        RecoveryCandidateState::Finished {
                            result: RecoveryResult::Derived { evidence_node_id },
                            ..
                        } if *evidence_node_id == transform_receipt
                    )
            })?;
            let [source_frame_id] = transform.inputs().first()?.origin_node_ids() else {
                return None;
            };
            if !frame_ids.contains(source_frame_id) {
                return None;
            }
            let RecoveryCandidateState::Finished {
                result: RecoveryResult::Derived { evidence_node_id },
                ..
            } = candidate.state()
            else {
                return None;
            };
            Some((
                *source_frame_id,
                *output_node_id,
                transform_receipt,
                *evidence_node_id,
            ))
        })
        .collect()
}

pub(super) fn assert_total_input_record_provenance(
    case: &Case,
    records: &[(u64, u64, u64, u64)],
    output_bytes: usize,
) -> Result<(), Box<dyn Error>> {
    for (frame_id, output_node_id, transform_receipt_id, receipt_id) in records {
        let output_node = case
            .nodes()
            .iter()
            .find(|node| node.id == *output_node_id)
            .ok_or("singleton record input is missing")?;
        let output_blob_id = output_node
            .blob
            .as_deref()
            .ok_or("singleton record input bytes are missing")?;
        assert_eq!(
            case.blobs()
                .iter()
                .find(|blob| blob.id == output_blob_id)
                .map(|blob| blob.bytes.len()),
            Some(output_bytes),
        );
        let transform_origins = case
            .edges()?
            .iter()
            .filter(|edge| {
                edge.from == *transform_receipt_id
                    && edge.relation == "decoding_result"
                    && edge.status == EvidenceStatus::Observed
            })
            .map(|edge| edge.to)
            .collect::<BTreeSet<_>>();
        assert_eq!(transform_origins, BTreeSet::from([*frame_id]));
        let receipt_origins = case
            .edges()?
            .iter()
            .filter(|edge| {
                edge.from == *receipt_id
                    && edge.relation == "record_assembly"
                    && edge.status == EvidenceStatus::Observed
            })
            .map(|edge| edge.to)
            .collect::<BTreeSet<_>>();
        assert_eq!(receipt_origins, BTreeSet::from([*output_node_id]));
    }
    Ok(())
}

#[test]
fn record_batch_per_item_limit_keeps_valid_sibling() -> Result<(), Box<dyn Error>> {
    let bytes = [2, b'x', 5, b'a', b'b', b'c', b'd'];
    let mut case = Case::new();
    mapped_tcp_run(
        &mut case,
        &bytes,
        b"framed inputs with different encoded sizes",
    )?;
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":4,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":0,"width":1,"byte_order":"big_endian"},
        "length":{"offset":0,"width":1,"byte_order":"big_endian"},
        "data_offset":1,
        "length_meaning":"whole_record",
        "sequence_base":0,
        "terminal_sequence":null
    }))?;
    let recipe = Recipe {
        steps: vec![Operation::Base64Encode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    };
    let plan = RecoveryPlan {
        recipes: vec![recipe],
        framings: vec![FramingKind::LengthPrefix {
            offset: 0,
            width: 1,
            byte_order: l2_workbench::protocol::ByteOrder::BigEndian,
            meaning: l2_workbench::protocol::LengthMeaning::WholeMessage,
        }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;
    execution_policy.resources.max_input_bytes_per_item = bytes.len();

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
            && candidate.depth() == 2
            && candidate.inputs().len() == 1
            && candidate.inputs().first().is_some_and(|input| {
                case.blobs()
                    .iter()
                    .find(|blob| blob.id == input.blob_id())
                    .is_some_and(|blob| blob.bytes.len() == 4)
            })
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { .. },
                    ..
                }
            )
    }));
    assert!(has_singleton_item_limit_omission(
        &case,
        &outcome.omissions,
        &schema,
        bytes.len(),
        8,
    ));
    assert!(!outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
            && candidate.depth() == 2
            && candidate.inputs().len() > 1
    }));
    Ok(())
}

fn has_singleton_item_limit_omission(
    case: &Case,
    omissions: &[RecoveryOmission],
    schema: &l2_workbench::protocol::RecordSchema,
    limit: usize,
    requested: usize,
) -> bool {
    omissions.iter().any(|omission| {
        let RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::AssembleRecords(selected),
            input_node_ids,
            resource: RecoveryResource::InputBytesPerItem,
            limit: selected_limit,
            requested: selected_request,
            ..
        } = omission
        else {
            return false;
        };
        selected == schema
            && input_node_ids.len() == 1
            && *selected_limit == limit
            && *selected_request == requested
            && input_node_ids.first().is_some_and(|input_node_id| {
                case.nodes()
                    .iter()
                    .find(|node| node.id == *input_node_id)
                    .and_then(|node| node.blob.as_deref())
                    .and_then(|blob_id| case.blobs().iter().find(|blob| blob.id == blob_id))
                    .is_some_and(|blob| {
                        blob.bytes.len() == *selected_request && blob.bytes.len() > *selected_limit
                    })
            })
    })
}

#[test]
fn framed_transform_batch_respects_candidate_budget() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    mapped_tcp_run(&mut case, b"AA==AA==", b"capture with framed base64")?;
    let recipe = Recipe {
        steps: vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    };
    let schema: l2_workbench::protocol::RecordSchema = serde_json::from_value(json!({
        "records_offset":0,
        "count":{"kind":"until_end"},
        "identifier":{"offset":0,"width":1},
        "sequence":{"offset":0,"width":1,"byte_order":"big_endian"},
        "length":{"offset":0,"width":1,"byte_order":"big_endian"},
        "data_offset":1,
        "length_meaning":"payload_bytes",
        "sequence_base":0,
        "terminal_sequence":0
    }))?;
    let plan = RecoveryPlan {
        recipes: vec![recipe],
        framings: vec![FramingKind::FixedSize { bytes: 4 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_candidates = 16;
    execution_policy.resources.max_frontier = 16;
    execution_policy.resources.max_inputs_per_candidate = 2;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let batch = outcome.candidates.iter().find(|candidate| {
        candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
            && candidate.inputs().len() == 2
            && candidate.inputs().iter().all(|input| {
                input.origin_node_ids().first().is_some_and(|origin| {
                    case.nodes()
                        .iter()
                        .find(|node| node.id == *origin)
                        .is_some_and(|node| node.kind == "decoding_output")
                })
            })
    });
    assert!(matches!(
        batch.map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            result: RecoveryResult::Derived { .. },
            ..
        })
    ));
    assert!(outcome.candidate_count <= 16);
    Ok(())
}

#[test]
fn framed_transform_keeps_successful_sibling() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    mapped_tcp_run(
        &mut case,
        b"!!!!!!!!AQABeA==",
        b"capture with mixed transform siblings",
    )?;
    let recipe = Recipe {
        steps: vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    };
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
        recipes: vec![recipe.clone()],
        framings: vec![FramingKind::FixedSize { bytes: 8 }],
        record_schemas: vec![schema.clone()],
        discover_transforms: false,
        discover_framing: false,
        discover_records: false,
    };
    let mut execution_policy = policy();
    execution_policy.resources.max_inputs_per_candidate = 2;

    let outcome = execute(&mut case, &plan, &execution_policy)?;

    let good_frame_blob = blob_id(b"AQABeA==");
    let good_frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.blob.as_deref() == Some(good_frame_blob.as_str())
        })
        .ok_or("valid base64 frame is missing")?;
    let (evidence_node_id, decoded) =
        successful_frame_transform(&case, &outcome.candidates, &recipe, good_frame.id)?;
    let bad_frame_blob = blob_id(b"!!!!!!!!");
    let bad_frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.blob.as_deref() == Some(bad_frame_blob.as_str())
        })
        .ok_or("invalid base64 frame is missing")?;
    assert_bad_frame_excluded(&outcome.omissions, &recipe, bad_frame.id);
    assert_transformed_record_batch(&outcome.candidates, &schema, decoded)?;
    assert_record_object_bytes(&case, b"x")?;
    assert_transform_has_no_sibling_frame_link(&case, evidence_node_id, good_frame.id)?;
    Ok(())
}
