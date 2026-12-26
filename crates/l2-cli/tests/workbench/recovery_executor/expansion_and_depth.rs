use super::*;

#[test]
fn expansion_keeps_absolute_depth() -> Result<(), Box<dyn Error>> {
    let leaf = png(&[])?;
    let inner = stored_zip(b"leaf.png", &leaf)?;
    let middle = stored_zip(b"inner.zip", &inner)?;
    let outer = stored_zip(b"middle.zip", &middle)?;
    let mut case = Case::new();
    source(&mut case, "imported_source", &outer)?;
    let mut limited = policy();
    limited.resources.max_depth = 2;
    limited.expansion_limits.depth = 2;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    let inner_blob_id = blob_id(&inner);
    let inner_node = case
        .nodes()
        .iter()
        .find(|node| node.kind == "archive_member" && node.blob.as_deref() == Some(&inner_blob_id))
        .ok_or("middle ZIP did not retain the inner archive")?;
    let inner_validation = outcome.candidates.iter().find(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&inner_node.id))
    });
    assert_eq!(inner_validation.map(RecoveryCandidate::depth), Some(2));
    let inner_expansion = outcome.candidates.iter().find(|candidate| {
        candidate.task() == &RecoveryTask::RecursiveExpansion
            && candidate.depth() == 2
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&inner_node.id))
    });
    assert!(matches!(
        inner_expansion.map(RecoveryCandidate::state),
        Some(RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::RecursionDepth,
                ..
            },
            ..
        })
    ));
    assert!(!case.nodes().iter().any(|node| {
        node.kind == "archive_member"
            && node
                .details
                .get("archive_node")
                .and_then(serde_json::Value::as_u64)
                == Some(inner_node.id)
    }));
    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                resource: RecoveryResource::RecursionDepth,
                ..
            }
        )
    }));
    Ok(())
}

#[test]
fn rejected_candidate_continues() -> Result<(), Box<dyn Error>> {
    let mut corrupt = png(&[])?;
    let last = corrupt.last_mut().ok_or("PNG fixture is empty")?;
    *last ^= 1;
    let valid = png(&[])?;
    let mut input = corrupt.clone();
    input.extend_from_slice(&valid);
    let mut case = Case::new();
    let input_node = source(&mut case, "http_body", &input)?;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::StructuralValidation
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&input_node))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Rejected { .. },
                    ..
                }
            )
    }));
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::EmbeddedDiscovery
            && candidate
                .inputs()
                .first()
                .is_some_and(|input| input.origin_node_ids().contains(&input_node))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { .. },
                    ..
                }
            )
    }));
    assert!(validated_input_bytes(&case, &outcome.candidates).contains(&valid));
    let receipt = case.nodes().iter().find(|node| {
        node.kind == "embedded_discovery_receipt"
            && node
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                == Some(input_node)
    });
    let receipt_blob = receipt
        .and_then(|node| node.blob.as_deref())
        .ok_or("embedded discovery receipt report blob is missing")?;
    let receipt_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_blob)
        .map(|blob| blob.bytes.as_slice())
        .ok_or("embedded discovery receipt report bytes are missing")?;
    let full_report: serde_json::Value = serde_json::from_slice(receipt_bytes)?;
    let candidates = full_report
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("embedded discovery receipt is missing candidate results")?;
    assert_eq!(
        candidates
            .first()
            .and_then(|candidate| candidate.get("validation"))
            .and_then(|validation| validation.get("status"))
            .and_then(serde_json::Value::as_str),
        Some("rejected")
    );
    assert_eq!(
        candidates
            .get(1)
            .and_then(|candidate| candidate.get("validation"))
            .and_then(|validation| validation.get("status"))
            .and_then(serde_json::Value::as_str),
        Some("validated")
    );
    Ok(())
}

#[test]
fn explicit_transform_chain() -> Result<(), Box<dyn Error>> {
    let object = png(&[])?;
    let key = [0x5a, 0x17, 0xc3];
    let encrypted = xor(&object, &key)?;
    let encoded = hex_encode(&encrypted)?;
    let mut case = Case::new();
    source(&mut case, "imported_source", encoded.as_bytes())?;
    let plan = RecoveryPlan {
        recipes: vec![Recipe {
            steps: vec![
                Operation::HexDecode {},
                Operation::XorRepeat {
                    key: key.to_vec(),
                    offset: 0,
                },
            ],
            constraints: Vec::new(),
        }],
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy())?;

    assert!(validated_input_bytes(&case, &outcome.candidates).contains(&object));
    assert!(outcome.complete);
    Ok(())
}

#[test]
fn transform_output_limit_is_resource_exhaustion() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input_node = source(&mut case, "imported_source", b"a")?;
    let recipe = Recipe {
        steps: vec![Operation::Base64Encode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    };
    let plan = RecoveryPlan {
        recipes: vec![recipe.clone()],
        ..RecoveryPlan::default()
    };
    let mut limited = policy();
    limited.resources.max_output_bytes = 1;

    let outcome = execute(&mut case, &plan, &limited)?;

    let transform = outcome
        .candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::Transform(recipe.clone())
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids().contains(&input_node))
        })
        .ok_or("transform candidate is missing")?;
    assert!(matches!(
        transform.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: RecoveryResource::OutputBytes,
                limit: 1,
                ..
            },
            ..
        }
    ));
    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::Transform(selected),
                resource: RecoveryResource::OutputBytes,
                limit: 1,
                ..
            } if selected == &recipe
        )
    }));
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "decoding_output")
    );
    Ok(())
}

#[test]
fn reordered_seed_equivalence() -> Result<(), Box<dyn Error>> {
    let first = png(&[])?;
    let second = b"unstructured bytes".to_vec();
    let forward = recover_in_order(&[("http_body", &first), ("udp_payload", &second)])?;
    let reverse = recover_in_order(&[("udp_payload", &second), ("http_body", &first)])?;

    assert_eq!(forward.0, reverse.0);
    assert_eq!(forward.1, reverse.1);
    Ok(())
}

#[test]
fn fixed_point_drains() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", b"4142")?;

    let outcome = execute(&mut case, &hex_plan(), &policy())?;

    let transform_candidates = outcome
        .candidates
        .iter()
        .filter(|candidate| candidate.task() == &RecoveryTask::Transform(hex_recipe()))
        .count();
    assert_eq!(transform_candidates, 3);
    assert!(outcome.candidates.iter().all(is_terminal));
    Ok(())
}

#[test]
fn inverse_tasks_stop_cycle() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "imported_source", b"AB")?;
    let plan = RecoveryPlan {
        recipes: vec![
            Recipe {
                steps: vec![Operation::HexEncode {
                    case: HexCase::Lower,
                }],
                constraints: Vec::new(),
            },
            Recipe {
                steps: vec![Operation::HexDecode {}],
                constraints: Vec::new(),
            },
        ],
        ..RecoveryPlan::default()
    };

    let outcome = execute(&mut case, &plan, &policy())?;

    assert!(outcome.cycle_skips > 0);
    assert!(outcome.candidates.iter().all(is_terminal));
    Ok(())
}

#[test]
fn shallow_expansion_retries() -> Result<(), Box<dyn Error>> {
    let inner = png(&[])?;
    let mut outer = png(&[])?;
    outer.extend_from_slice(&inner);
    let outer_encoded = hex_encode(&outer)?;
    let inner_encoded = hex_encode(&inner)?;
    let mut case = Case::new();
    source(&mut case, "imported_source", outer_encoded.as_bytes())?;
    source(&mut case, "udp_payload", inner_encoded.as_bytes())?;

    let outcome = execute(&mut case, &hex_plan(), &policy())?;

    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::RecursiveExpansion
            && candidate.depth() == 1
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
    Ok(())
}

#[test]
fn embedded_scan_omission_stays_partial() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input = source(&mut case, "http_body", b"unstructured bytes")?;
    let mut limited = policy();
    limited.embedded_limits.max_scan_bytes = 1;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    assert!(outcome.omissions.iter().any(|omission| {
        matches!(
            omission,
            RecoveryOmission::EmbeddedDiscovery {
                input_node_id,
                omissions
            } if *input_node_id == input && omissions.unscanned_range.is_some()
        )
    }));
    assert!(outcome.candidates.iter().any(|candidate| {
        candidate.task() == &RecoveryTask::EmbeddedDiscovery
            && candidate
                .inputs()
                .first()
                .is_some_and(|entry| entry.origin_node_ids().contains(&input))
            && matches!(
                candidate.state(),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Omitted,
                    ..
                }
            )
    }));
    Ok(())
}

#[test]
fn oversized_zip_directory_is_an_omission_not_a_validated_embedded_object()
-> Result<(), Box<dyn Error>> {
    let mut bytes = b"PK\x03\x04PK\x05\x06".to_vec();
    bytes.extend_from_slice(&[0_u8; 4]);
    bytes.extend_from_slice(&4097_u16.to_le_bytes());
    bytes.extend_from_slice(&4097_u16.to_le_bytes());
    bytes.extend_from_slice(&[0_u8; 10]);
    let mut case = Case::new();
    let input = source(&mut case, "http_body", &bytes)?;
    let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;
    assert!(outcome.omissions.iter().any(|omission| matches!(omission,
        RecoveryOmission::EmbeddedDiscovery { input_node_id, omissions }
            if *input_node_id == input && omissions.zip_entry_count_limited > 0)));
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "embedded_artifact")
    );
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.kind == "embedded_discovery_receipt")
        .ok_or("missing embedded discovery receipt")?;
    assert_eq!(
        receipt
            .details
            .get("omitted_candidate_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        receipt
            .details
            .get("rejected_candidate_count")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert_eq!(
        receipt
            .details
            .pointer("/omissions/zip_entry_count_limited")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    let blob = receipt
        .blob
        .as_ref()
        .and_then(|id| case.blobs().iter().find(|blob| &blob.id == id))
        .ok_or("missing embedded discovery report")?;
    let report: serde_json::Value = serde_json::from_slice(&blob.bytes)?;
    assert_eq!(
        report
            .pointer("/candidates/0/validation/reason")
            .and_then(serde_json::Value::as_str),
        Some("zip_entry_count_limit")
    );
    assert_eq!(
        report
            .pointer("/candidates/0/validation/status")
            .and_then(serde_json::Value::as_str),
        Some("omitted")
    );
    Ok(())
}

#[test]
fn false_embedded_signatures_do_not_create_artifacts() -> Result<(), Box<dyn Error>> {
    let false_signatures = [
        b"\x89PNG\r\n\x1a\nnot a PNG chunk".as_slice(),
        b"PK\x03\x04not a ZIP archive".as_slice(),
    ];
    for bytes in false_signatures {
        let mut case = Case::new();
        let input_node = source(&mut case, "http_body", bytes)?;

        let outcome = execute(&mut case, &RecoveryPlan::default(), &policy())?;

        assert!(outcome.candidates.iter().any(|candidate| {
            candidate.task() == &RecoveryTask::EmbeddedDiscovery
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids().contains(&input_node))
                && matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Rejected { .. },
                        ..
                    }
                )
        }));
        assert!(
            case.nodes()
                .iter()
                .all(|node| node.kind != "embedded_artifact")
        );
        assert_eq!(outcome.validated_artifact_count, 0);
    }
    Ok(())
}

#[test]
fn large_child_work_omitted() -> Result<(), Box<dyn Error>> {
    let child = vec![b'x'; 4096];
    let outer = png(&[(*b"IDAT", child.as_slice())])?;
    let mut case = Case::new();
    source(&mut case, "http_body", &outer)?;
    let mut limited = policy();
    limited.resources.max_work_bytes = outer.len().saturating_mul(3).saturating_add(8);
    limited.embedded_limits.max_scan_bytes = 8;
    limited.embedded_limits.max_validation_attempts = 0;

    let outcome = execute(&mut case, &RecoveryPlan::default(), &limited)?;

    assert!(
        outcome
            .omissions
            .iter()
            .any(|omission| { matches!(omission, RecoveryOmission::ArtifactExpansion { .. }) })
    );
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "png_chunk_payload")
    );
    assert_eq!(outcome.validated_artifact_count, 1);
    Ok(())
}
