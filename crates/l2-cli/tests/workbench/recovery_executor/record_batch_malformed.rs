use super::*;

pub(super) fn successful_frame_transform(
    case: &Case,
    candidates: &[RecoveryCandidate],
    recipe: &Recipe,
    frame_id: u64,
) -> Result<(u64, u64), Box<dyn Error>> {
    let transform = candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::Transform(recipe.clone())
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids().contains(&frame_id))
        })
        .ok_or("valid frame transform is missing")?;
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    } = transform.state()
    else {
        return Err("valid frame transform did not succeed".into());
    };
    let decoded = case
        .edges()
        .expect("read fixture relationships")
        .iter()
        .find(|edge| edge.from == *evidence_node_id && edge.relation == "produced")
        .map(|edge| edge.to)
        .ok_or("valid frame transform output is missing")?;
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == decoded
                    && edge.to == *evidence_node_id
                    && edge.relation == "derived_from"
            })
    );
    Ok((*evidence_node_id, decoded))
}

pub(super) fn assert_bad_frame_excluded(
    omissions: &[RecoveryOmission],
    recipe: &Recipe,
    frame_id: u64,
) {
    assert!(omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::SiblingTransformExcluded {
                input_node_id,
                task: RecoveryTask::Transform(selected),
                result: RecoveryResult::Rejected { .. },
                ..
            } if selected == recipe && *input_node_id == frame_id
        )
    }));
}

pub(super) fn assert_transformed_record_batch(
    candidates: &[RecoveryCandidate],
    schema: &l2_workbench::protocol::RecordSchema,
    decoded: u64,
) -> Result<(), Box<dyn Error>> {
    let batch = candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == 1
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids() == [decoded])
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
        })
        .ok_or("the valid decoded sibling did not reach record assembly")?;
    assert_eq!(
        batch
            .inputs()
            .first()
            .ok_or("record batch input is missing")?
            .origin_node_ids(),
        &[decoded]
    );
    Ok(())
}

pub(super) fn assert_record_object_bytes(
    case: &Case,
    expected: &[u8],
) -> Result<(), Box<dyn Error>> {
    let object = case
        .nodes()
        .iter()
        .find(|node| node.kind == "record_object")
        .ok_or("successful sibling record was not assembled")?;
    let object_blob = object
        .blob
        .as_deref()
        .ok_or("record object blob is missing")?;
    let object_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == object_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("record object bytes are missing")?;
    assert_eq!(object_bytes, expected);
    Ok(())
}

pub(super) fn assert_transform_has_no_sibling_frame_link(
    case: &Case,
    receipt_id: u64,
    frame_id: u64,
) {
    assert!(
        !case
            .edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == receipt_id
                    && case.nodes().iter().any(|node| {
                        node.id == edge.to
                            && node.kind == "custom_protocol_frame"
                            && node.id != frame_id
                    })
            })
    );
}

#[test]
fn record_batch_excludes_malformed_sibling() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    mapped_tcp_run(
        &mut case,
        b"4142434401000178",
        b"capture with malformed record sibling",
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

    let bad_output = malformed_frame_output(&case, &outcome.candidates, &recipe)?;
    assert_malformed_record_batch(
        &case,
        &outcome.candidates,
        &outcome.omissions,
        &schema,
        bad_output,
    )?;
    Ok(())
}

fn malformed_frame_output(
    case: &Case,
    candidates: &[RecoveryCandidate],
    recipe: &Recipe,
) -> Result<u64, Box<dyn Error>> {
    let bad_frame_blob = blob_id(b"41424344");
    let bad_frame = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "custom_protocol_frame"
                && node.blob.as_deref() == Some(bad_frame_blob.as_str())
        })
        .ok_or("malformed record frame is missing")?;
    let bad_transform = candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::Transform(recipe.clone())
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids().contains(&bad_frame.id))
        })
        .ok_or("malformed record frame transform is missing")?;
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    } = bad_transform.state()
    else {
        return Err("malformed record frame did not transform successfully".into());
    };
    case.edges()
        .expect("read fixture relationships")
        .iter()
        .find(|edge| edge.from == *evidence_node_id && edge.relation == "produced")
        .map(|edge| edge.to)
        .ok_or_else(|| "malformed record frame output is missing".into())
}

fn assert_malformed_record_batch(
    case: &Case,
    candidates: &[RecoveryCandidate],
    omissions: &[RecoveryOmission],
    schema: &l2_workbench::protocol::RecordSchema,
    bad_output: u64,
) -> Result<(), Box<dyn Error>> {
    let batch = candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                && candidate.inputs().len() == 2
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids() == [bad_output])
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Derived { .. },
                        ..
                    }
                )
        })
        .ok_or("valid record sibling was not assembled")?;
    assert!(omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::RecordInputRejected {
                input_index: 0,
                input_node_id,
                error: l2_workbench::protocol::RecordError::TruncatedRecord { .. }
            } if *input_node_id == bad_output
        )
    }));
    let evidence_node_id = record_batch_receipt(batch)?;
    let receipt_report = record_receipt_report(case, evidence_node_id)?;
    assert_eq!(
        receipt_report
            .get("assembly_complete")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_partial_record_candidate(case, batch, evidence_node_id, bad_output)?;
    assert_receipt_input_map(case, evidence_node_id, 0, 1)?;
    Ok(())
}

pub(super) fn record_batch_receipt(batch: &RecoveryCandidate) -> Result<u64, Box<dyn Error>> {
    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    } = batch.state()
    else {
        return Err("record batch did not retain a derivation receipt".into());
    };
    Ok(*evidence_node_id)
}

pub(super) fn record_receipt_report(
    case: &Case,
    receipt_node_id: u64,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.id == receipt_node_id)
        .ok_or("record receipt node is missing")?;
    let receipt_blob = receipt
        .blob
        .as_deref()
        .ok_or("record receipt blob is missing")?;
    let receipt_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("record receipt bytes are missing")?;
    Ok(serde_json::from_slice(receipt_bytes)?)
}

fn assert_partial_record_candidate(
    case: &Case,
    batch: &RecoveryCandidate,
    receipt_node_id: u64,
    bad_output: u64,
) -> Result<(), Box<dyn Error>> {
    let record_candidate = case
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "record_candidate"
                && node
                    .details
                    .get("receipt_node")
                    .and_then(serde_json::Value::as_u64)
                    == Some(receipt_node_id)
        })
        .ok_or("valid sibling candidate bytes were not retained")?;
    assert_eq!(
        record_candidate
            .details
            .get("group_complete")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let good_output = batch
        .inputs()
        .get(1)
        .and_then(|input| input.origin_node_ids().first())
        .copied()
        .ok_or("valid sibling input node is missing")?;
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == good_output
                    && edge.to == record_candidate.id
                    && edge.relation == "candidate_from"
            })
    );
    assert!(
        !case
            .edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == bad_output
                    && edge.to == record_candidate.id
                    && edge.relation == "candidate_from"
            })
    );
    let candidate_blob = record_candidate
        .blob
        .as_deref()
        .ok_or("record candidate blob is missing")?;
    let candidate_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == candidate_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("record candidate bytes are missing")?;
    assert_eq!(candidate_bytes, b"x");
    Ok(())
}

#[test]
fn partial_receipt_maps_original_input_slots() -> Result<(), Box<dyn Error>> {
    for (source_bytes, rejected_index, assembly_input_index) in [
        (b"4142434401000178".as_slice(), 0_usize, 1_usize),
        (b"0100017841424344".as_slice(), 1_usize, 0_usize),
    ] {
        let mut case = Case::new();
        mapped_tcp_run(&mut case, source_bytes, b"ordered record receipt mapping")?;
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
            framings: vec![FramingKind::FixedSize { bytes: 8 }],
            record_schemas: vec![schema.clone()],
            discover_transforms: false,
            discover_framing: false,
            discover_records: false,
        };
        let mut execution_policy = policy();
        execution_policy.resources.max_inputs_per_candidate = 2;
        let outcome = execute(&mut case, &plan, &execution_policy)?;
        let batch = outcome
            .candidates
            .iter()
            .find(|candidate| {
                candidate.task() == &RecoveryTask::AssembleRecords(schema.clone())
                    && candidate.inputs().len() == 2
                    && matches!(
                        candidate.state(),
                        RecoveryCandidateState::Finished {
                            result: RecoveryResult::Derived { .. },
                            ..
                        }
                    )
            })
            .ok_or("partial record batch is missing")?;
        let RecoveryCandidateState::Finished {
            result: RecoveryResult::Derived { evidence_node_id },
            ..
        } = batch.state()
        else {
            return Err("partial record batch has no derivation receipt".into());
        };
        assert_receipt_input_map(
            &case,
            *evidence_node_id,
            rejected_index,
            assembly_input_index,
        )?;
    }
    Ok(())
}

fn assert_receipt_input_map(
    case: &Case,
    receipt_node_id: u64,
    rejected_index: usize,
    assembly_input_index: usize,
) -> Result<(), Box<dyn Error>> {
    let report = record_receipt_report(case, receipt_node_id)?;
    let part_index = report
        .pointer("/assembly/groups/0/parts/0/input_index")
        .and_then(serde_json::Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
        .ok_or("assembly part source index is missing")?;
    let mapped_index = report
        .get("assembly_input_indexes")
        .and_then(serde_json::Value::as_array)
        .and_then(|indexes| indexes.get(part_index))
        .and_then(serde_json::Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
        .ok_or("assembly input map is missing")?;
    assert_eq!(mapped_index, assembly_input_index);
    let mapped_node = report
        .get("inputs")
        .and_then(serde_json::Value::as_array)
        .and_then(|inputs| inputs.get(mapped_index))
        .and_then(|input| input.get("input_node"))
        .and_then(serde_json::Value::as_u64)
        .ok_or("assembly input node is missing")?;
    let rejected = report
        .get("inputs")
        .and_then(serde_json::Value::as_array)
        .and_then(|inputs| inputs.get(rejected_index))
        .ok_or("rejected input receipt is missing")?;
    let rejected_node = rejected
        .get("input_node")
        .and_then(serde_json::Value::as_u64)
        .ok_or("rejected input node is missing")?;
    assert!(rejected.get("parse_error").is_some());
    assert_receipt_input_edges(case, receipt_node_id, mapped_node, rejected_node);
    Ok(())
}

fn assert_receipt_input_edges(
    case: &Case,
    receipt_node_id: u64,
    mapped_node: u64,
    rejected_node: u64,
) {
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == mapped_node
                    && edge.to == receipt_node_id
                    && edge.relation == "parsed_by"
                    && edge.status == EvidenceStatus::Observed
            })
    );
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == rejected_node
                    && edge.to == receipt_node_id
                    && edge.relation == "record_parse_rejected"
                    && edge.status == EvidenceStatus::ConstraintFailed
            })
    );
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == mapped_node
                    && edge.relation == "candidate_from"
                    && case.nodes().iter().any(|node| {
                        node.id == edge.to
                            && node.kind == "record_candidate"
                            && node
                                .details
                                .get("receipt_node")
                                .and_then(serde_json::Value::as_u64)
                                == Some(receipt_node_id)
                    })
            })
    );
    assert!(
        !case
            .edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == rejected_node
                    && edge.relation == "candidate_from"
                    && case.nodes().iter().any(|node| {
                        node.id == edge.to
                            && node.kind == "record_candidate"
                            && node
                                .details
                                .get("receipt_node")
                                .and_then(serde_json::Value::as_u64)
                                == Some(receipt_node_id)
                    })
            })
    );
}
