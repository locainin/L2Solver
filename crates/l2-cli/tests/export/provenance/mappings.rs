use super::super::{CaseArtifactIndex, selected_artifact_source_ranges};
use super::support::{add_source, selected_origin, source_range};
use l2_workbench::evidence::{ByteMapping, Case, Edge, EvidenceStatus};
use serde_json::json;
use std::error::Error;

#[test]
fn full_identity_range_keeps_all_direct_source_ranges() -> Result<(), Box<dyn Error>> {
    let bytes = b"complete object";
    let first = source_range(7, 100, u64::try_from(bytes.len())?);
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        bytes,
        &[ByteMapping {
            offset: 0,
            range: first.clone(),
        }],
        json!({}),
    )?;
    let selected = selected_origin(&mut case, input, bytes, 0, bytes.len())?;
    let index = CaseArtifactIndex::new(&case, None)?;

    assert_eq!(
        selected_artifact_source_ranges(
            (selected.id, selected.validation_evidence_node()),
            &index,
            None
        )?
        .ranges,
        [first]
    );
    Ok(())
}

#[test]
fn single_identity_source_range_clips_a_validated_subobject() -> Result<(), Box<dyn Error>> {
    let input_bytes = b"prefixOBJtail";
    let object = b"OBJ";
    let range = source_range(8, 500, u64::try_from(input_bytes.len())?);
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        input_bytes,
        &[ByteMapping { offset: 0, range }],
        json!({}),
    )?;
    let selected = selected_origin(&mut case, input, object, 6, object.len())?;
    let index = CaseArtifactIndex::new(&case, None)?;

    assert_eq!(
        selected_artifact_source_ranges(
            (selected.id, selected.validation_evidence_node()),
            &index,
            None
        )?
        .ranges,
        [source_range(8, 506, 3)]
    );
    Ok(())
}

#[test]
fn checked_mapping_receipt_clips_across_source_ranges() -> Result<(), Box<dyn Error>> {
    let input_bytes = b"ABCD";
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        input_bytes,
        &[
            ByteMapping {
                offset: 0,
                range: source_range(9, 300, 2),
            },
            ByteMapping {
                offset: 2,
                range: source_range(10, 400, 2),
            },
        ],
        json!({}),
    )?;
    let selected = selected_origin(&mut case, input, b"BCD", 1, 3)?;
    let index = CaseArtifactIndex::new(&case, None)?;

    assert_eq!(
        selected_artifact_source_ranges(
            (selected.id, selected.validation_evidence_node()),
            &index,
            None
        )?
        .ranges,
        [source_range(9, 301, 1), source_range(10, 400, 2)]
    );
    Ok(())
}

#[test]
fn mapping_receipt_with_a_gap_has_no_exact_object_range() -> Result<(), Box<dyn Error>> {
    let input_bytes = b"ABCD";
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        input_bytes,
        &[
            ByteMapping {
                offset: 0,
                range: source_range(11, 500, 1),
            },
            ByteMapping {
                offset: 2,
                range: source_range(12, 600, 2),
            },
        ],
        json!({}),
    )?;
    let selected = selected_origin(&mut case, input, input_bytes, 0, input_bytes.len())?;
    let index = CaseArtifactIndex::new(&case, None)?;
    let budget = l2_workbench::job::MemoryBudget::new(1024 * 1024);
    let source_ranges = selected_artifact_source_ranges(
        (selected.id, selected.validation_evidence_node()),
        &index,
        Some(&budget),
    )?;
    assert_eq!(source_ranges.ranges.len(), 0);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn transformed_artifact_bytes_do_not_inherit_input_ranges() -> Result<(), Box<dyn Error>> {
    let input_bytes = b"ABCD";
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        input_bytes,
        &[ByteMapping {
            offset: 0,
            range: source_range(13, 700, 4),
        }],
        json!({}),
    )?;
    let selected = selected_origin(&mut case, input, b"WXYZ", 0, input_bytes.len())?;
    let index = CaseArtifactIndex::new(&case, None)?;

    assert_eq!(
        selected_artifact_source_ranges(
            (selected.id, selected.validation_evidence_node()),
            &index,
            None
        )?
        .ranges
        .len(),
        0
    );
    Ok(())
}

#[test]
fn only_observed_mapped_by_receipts_provide_subrange_provenance() -> Result<(), Box<dyn Error>> {
    for (relation, status, representation) in [
        (None, None, "json_blob"),
        (
            Some("derived_from"),
            Some(EvidenceStatus::Observed),
            "json_blob",
        ),
        (
            Some("mapped_by"),
            Some(EvidenceStatus::Unresolved),
            "json_blob",
        ),
        (Some("mapped_by"), Some(EvidenceStatus::Observed), "other"),
    ] {
        assert_forged_receipt_is_ignored(relation, status, representation)?;
    }
    Ok(())
}

#[test]
fn mapping_receipt_requires_the_exact_observed_edge_for_the_same_nodes()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let input = case.add_bytes_node("input", b"content", Vec::new(), json!({}))?;
    let receipt = case.add_bytes_node(
        "byte_mapping_receipt",
        b"[]",
        Vec::new(),
        json!({"output_node": input, "representation": "json_blob"}),
    )?;
    for (relation, status) in [
        ("mapped_by", EvidenceStatus::Hypothesis),
        ("derived_from", EvidenceStatus::Observed),
    ] {
        case.add_edge(Edge {
            from: input,
            to: receipt,
            relation: relation.to_owned(),
            status,
            reason: "Unrelated evidence does not validate a mapping receipt".to_owned(),
        })?;
    }
    let index = CaseArtifactIndex::new(&case, None)?;
    assert!(index.mapping_receipt(input).is_none());
    drop(index);

    case.add_edge(Edge {
        from: input,
        to: receipt,
        relation: "mapped_by".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "The output has a byte mapping receipt".to_owned(),
    })?;
    let index = CaseArtifactIndex::new(&case, None)?;
    assert_eq!(
        index.mapping_receipt(input).map(|node| node.id),
        Some(receipt)
    );
    Ok(())
}

#[test]
fn duplicate_observed_mapping_receipts_are_rejected_deterministically() -> Result<(), Box<dyn Error>>
{
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_mapped_bytes_node(
        "mapped_input",
        b"ABCD",
        &[
            ByteMapping {
                offset: 0,
                range: source_range(16, 900, 2),
            },
            ByteMapping {
                offset: 2,
                range: source_range(17, 1_000, 2),
            },
        ],
        json!({}),
    )?;
    let receipt = case
        .nodes()
        .iter()
        .find(|node| node.kind == "byte_mapping_receipt")
        .ok_or("canonical byte mapping receipt is missing")?;
    let receipt_blob_id = receipt
        .blob
        .as_deref()
        .ok_or("canonical byte mapping receipt has no blob")?;
    let receipt_bytes = case
        .blobs()
        .iter()
        .find(|blob| blob.id == receipt_blob_id)
        .ok_or("canonical byte mapping receipt bytes are missing")?
        .bytes
        .clone();
    let receipt_details = receipt.details.clone();
    let duplicate = case.add_bytes_node(
        "byte_mapping_receipt",
        &receipt_bytes,
        Vec::new(),
        receipt_details,
    )?;
    case.add_edge(Edge {
        from: input,
        to: duplicate,
        relation: "mapped_by".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "duplicate test receipt".to_owned(),
    })?;

    let error = CaseArtifactIndex::new(&case, None)
        .err()
        .ok_or("duplicate mapped receipts must be rejected")?;
    assert_eq!(
        error.to_string(),
        "multiple byte mapping receipts reference one output node"
    );
    Ok(())
}

fn assert_forged_receipt_is_ignored(
    relation: Option<&str>,
    status: Option<EvidenceStatus>,
    representation: &str,
) -> Result<(), Box<dyn Error>> {
    let input_bytes = b"abcdefgh";
    let first_range = source_range(14, 500, 4);
    let second_range = source_range(15, 800, 4);
    let mut case = Case::new();
    add_source(&mut case)?;
    let input = case.add_bytes_node(
        "unmapped_input",
        input_bytes,
        vec![first_range.clone(), second_range.clone()],
        json!({}),
    )?;
    let forged_mappings = [
        ByteMapping {
            offset: 0,
            range: first_range,
        },
        ByteMapping {
            offset: 4,
            range: second_range,
        },
    ];
    let receipt = case.add_bytes_node(
        "byte_mapping_receipt",
        &serde_json::to_vec(&forged_mappings)?,
        Vec::new(),
        json!({"output_node": input, "representation": representation}),
    )?;
    if let (Some(relation), Some(status)) = (relation, status) {
        case.add_edge(Edge {
            from: input,
            to: receipt,
            relation: relation.to_owned(),
            status,
            reason: "forged test receipt link".to_owned(),
        })?;
    }
    let selected = selected_origin(&mut case, input, b"cde", 2, 3)?;
    let index = CaseArtifactIndex::new(&case, None)?;

    assert_eq!(
        selected_artifact_source_ranges(
            (selected.id, selected.validation_evidence_node()),
            &index,
            None
        )?
        .ranges
        .len(),
        0
    );
    Ok(())
}
