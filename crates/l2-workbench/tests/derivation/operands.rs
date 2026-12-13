use super::support::{TestResult, ZERO_AES_GCM_CT_TAG, constrained, recipe};
use l2_workbench::{
    derivation::{
        AesGcmTagLayout, Constraint, ConstraintStatus, CounterByteOrder, CounterWidth,
        DerivationError, DerivationLimits, OperandLocation, OperandRef, Operation,
        SeedCounterOrder, run, run_with_case, run_with_selected_input,
    },
    evidence::Case,
};
use serde_json::json;
use std::error::Error;

const fn node_range(node_id: u64, offset: u64, length: u64) -> OperandRef {
    OperandRef::NodeRange {
        node_id,
        offset,
        length,
    }
}

const fn sha256_counter_xor(seed: OperandRef) -> Operation {
    Operation::Sha256CounterXor {
        seed,
        initial_counter: 0,
        counter_width: CounterWidth::OneByte,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    }
}

fn node_blob(case: &Case, id: u64) -> Result<&str, Box<dyn Error>> {
    case.nodes()
        .iter()
        .find(|node| node.id == id)
        .and_then(|node| node.blob.as_deref())
        .ok_or_else(|| "node has no retained blob".into())
}

fn aes_gcm_case() -> Result<(Case, u64, u64, u64), Box<dyn Error>> {
    let mut case = Case::new();
    let key = case.add_bytes_node("key", &[0; 16], Vec::new(), json!({}))?;
    let nonce = case.add_bytes_node("nonce", &[0; 12], Vec::new(), json!({}))?;
    let aad = case.add_bytes_node("aad", b"unused AAD", Vec::new(), json!({}))?;
    Ok((case, key, nonce, aad))
}

#[test]
fn without_case_operands_recipe_locations() {
    let op_recipe = recipe(vec![sha256_counter_xor(node_range(42, 0, 4))]);
    assert_eq!(
        run(b"input", &op_recipe),
        Err(DerivationError::EvidenceCaseRequired {
            location: OperandLocation::Step { step_index: 0 },
        })
    );

    let constraint_recipe = constrained(
        Vec::new(),
        vec![Constraint::AesGcm {
            key: node_range(42, 0, 16),
            nonce: vec![0; 12].into(),
            associated_data: Vec::new().into(),
        }],
    );
    assert_eq!(
        run(b"input", &constraint_recipe),
        Err(DerivationError::EvidenceCaseRequired {
            location: OperandLocation::Constraint {
                constraint_index: 0,
            },
        })
    );
}

#[test]
fn selected_input_execution_and_bounds() -> TestResult {
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate", b"head:body", Vec::new(), json!({}))?;
    let metadata = case.add_node("metadata_only", None, Vec::new(), json!({}))?;
    let short = case.add_bytes_node("candidate", b"abc", Vec::new(), json!({}))?;
    let rec = recipe(vec![sha256_counter_xor(OperandRef::SelectedInputRange {
        offset: 0,
        length: 4,
    })]);
    let required = Err(DerivationError::SelectedInputRequired {
        location: OperandLocation::Step { step_index: 0 },
    });
    assert_eq!(run(b"head:body", &rec), required);
    assert_eq!(
        run_with_case(b"head:body", &rec, &case, DerivationLimits::default()),
        required
    );

    let report = run_with_selected_input(input, &rec, &case, DerivationLimits::default())?;
    let prov = report
        .steps
        .first()
        .and_then(|step| step.operand_provenance.first())
        .ok_or("selected input provenance is missing")?;
    assert_eq!(
        (
            prov.provider_node,
            prov.provider_blob.as_str(),
            prov.offset,
            prov.length
        ),
        (input, node_blob(&case, input)?, 0, 4)
    );
    assert_eq!(prov.sha256, l2_workbench::sha256(b"head"));
    let report_json = serde_json::to_value(&report)?;
    assert_eq!(
        report_json.pointer("/steps/0/operation/seed/source"),
        Some(&json!("selected_input_range"))
    );
    assert_eq!(
        report_json.pointer("/steps/0/operand_provenance/0/provider_node"),
        Some(&json!(input))
    );

    let oob_rec = recipe(vec![sha256_counter_xor(OperandRef::SelectedInputRange {
        offset: 2,
        length: 2,
    })]);
    assert!(matches!(
        run_with_selected_input(metadata, &oob_rec, &case, DerivationLimits::default()),
        Err(DerivationError::SelectedInputBlobMissing { node_id }) if node_id == metadata
    ));
    assert_eq!(
        run_with_selected_input(short, &oob_rec, &case, DerivationLimits::default()),
        Err(DerivationError::OperandRangeOutOfBounds {
            location: OperandLocation::Step { step_index: 0 },
            offset: 2,
            length: 2,
            blob_length: 3,
        })
    );
    Ok(())
}

#[test]
fn case_operation_original_reference_provenance() -> TestResult {
    let mut case = Case::new();
    let provider = case.add_bytes_node("seed_source", b"xxseedyy", Vec::new(), json!({}))?;
    let rec = recipe(vec![sha256_counter_xor(node_range(provider, 2, 4))]);
    let report = run_with_case(b"candidate bytes", &rec, &case, DerivationLimits::default())?;
    let literal = run(
        b"candidate bytes",
        &recipe(vec![sha256_counter_xor(b"seed".to_vec().into())]),
    )?;
    assert_eq!(report.output, literal.output);

    let step = report.steps.first().ok_or("operation report is missing")?;
    assert_eq!(Some(&step.operation), rec.steps.first());
    let prov = step
        .operand_provenance
        .first()
        .ok_or("operation provenance is missing")?;
    assert_eq!(
        (
            prov.provider_node,
            prov.provider_blob.as_str(),
            prov.offset,
            prov.length
        ),
        (provider, node_blob(&case, provider)?, 2, 4)
    );
    assert_eq!(prov.sha256, l2_workbench::sha256(b"seed"));

    let report_json = serde_json::to_value(&report)?;
    assert_eq!(
        report_json.pointer("/steps/0/operation/seed/source"),
        Some(&json!("node_range"))
    );
    assert_eq!(
        report_json.pointer("/steps/0/operation/seed/node_id"),
        Some(&json!(provider))
    );
    Ok(())
}

#[test]
fn case_aes_gcm_operation_and_constraint_operands() -> TestResult {
    let (case, key, nonce, aad) = aes_gcm_case()?;
    let op_rec = recipe(vec![Operation::AesGcmDecrypt {
        key: node_range(key, 0, 16),
        nonce: node_range(nonce, 0, 12),
        associated_data: node_range(aad, 0, 0),
        tag_layout: AesGcmTagLayout::Appended,
    }]);
    let op_report = run_with_case(
        &ZERO_AES_GCM_CT_TAG,
        &op_rec,
        &case,
        DerivationLimits::default(),
    )?;
    assert_eq!(op_report.output, [0; 16]);
    let step = op_report.steps.first().ok_or("operation report missing")?;
    assert_eq!(Some(&step.operation), op_rec.steps.first());
    assert_eq!(step.operand_provenance.len(), 3);

    let c_rec = constrained(
        Vec::new(),
        vec![Constraint::AesGcm {
            key: node_range(key, 0, 16),
            nonce: node_range(nonce, 0, 12),
            associated_data: node_range(aad, 0, 0),
        }],
    );
    let c_report = run_with_case(
        &ZERO_AES_GCM_CT_TAG,
        &c_rec,
        &case,
        DerivationLimits::default(),
    )?;
    let constraint = c_report
        .constraints
        .first()
        .ok_or("constraint report missing")?;
    assert_eq!(constraint.status, ConstraintStatus::Satisfied);
    assert_eq!(Some(&constraint.constraint), c_rec.constraints.first());
    assert_eq!(constraint.operand_provenance.len(), 3);
    let c_json = serde_json::to_value(&c_report)?;
    assert_eq!(
        c_json.pointer("/constraints/0/constraint/key/source"),
        Some(&json!("node_range"))
    );
    assert_eq!(
        c_json.pointer("/constraints/0/constraint/key/node_id"),
        Some(&json!(key))
    );
    assert_eq!(
        c_json.pointer("/constraints/0/operand_provenance/0/provider_node"),
        Some(&json!(key))
    );
    Ok(())
}

#[test]
fn case_missing_out_bounds_and_declared_budget_ranges() -> TestResult {
    let mut case = Case::new();
    let provider = case.add_bytes_node("provider", b"bytes", Vec::new(), json!({}))?;
    let loc = OperandLocation::Step { step_index: 0 };
    for (node_id, offset, length, expected) in [
        (
            u64::MAX,
            0,
            1,
            DerivationError::OperandNodeMissing {
                location: loc,
                node_id: u64::MAX,
            },
        ),
        (
            provider,
            u64::MAX,
            1,
            DerivationError::OperandRangeOverflow {
                location: loc,
                offset: u64::MAX,
                length: 1,
            },
        ),
        (
            provider,
            4,
            2,
            DerivationError::OperandRangeOutOfBounds {
                location: loc,
                offset: 4,
                length: 2,
                blob_length: 5,
            },
        ),
    ] {
        let rec = recipe(vec![sha256_counter_xor(node_range(
            node_id, offset, length,
        ))]);
        assert_eq!(
            run_with_case(b"input", &rec, &case, DerivationLimits::default()),
            Err(expected)
        );
    }

    let rec = recipe(vec![sha256_counter_xor(node_range(u64::MAX, 0, 2))]);
    let limits = DerivationLimits {
        max_recipe_parameter_bytes: 1,
        ..DerivationLimits::default()
    };
    assert_eq!(
        run_with_case(b"input", &rec, &Case::new(), limits),
        Err(DerivationError::RecipeParametersTooLarge { limit: 1 })
    );
    Ok(())
}
