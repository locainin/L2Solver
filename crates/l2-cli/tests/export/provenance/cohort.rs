use super::super::provenance::ArtifactPublication;
use super::super::{
    ArtifactCollection, ArtifactLimits, COHORT_ARTIFACT_LOOKUP_BUILDS, CohortArtifactContextIndex,
    artifact_provenance, collect_cohort_artifacts,
};
use super::support::{
    add_source, cohort_analysis, cohort_context_for_node, flow, source_range, supporting_flow_id,
};
use crate::workbench::full_source::CohortAnalysis;
use l2_workbench::evidence::Case;
use serde_json::{Value, json};
use std::error::Error;

#[test]
fn cohort_artifact_lookup_is_built_once_for_multiple_artifacts() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut case = Case::new();
    add_source(&mut case)?;
    for (packet, bytes) in [(7, b"first".as_slice()), (8, b"second".as_slice())] {
        case.add_bytes_node(
            "ftp_data_candidate",
            bytes,
            vec![source_range(packet, 0, u64::try_from(bytes.len())?)],
            json!({}),
        )?;
    }
    let cohort = cohort_analysis(case, vec![flow(10), flow(20)], vec![(7, 10), (8, 20)]);
    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;

    COHORT_ARTIFACT_LOOKUP_BUILDS.with(|builds| builds.set(0));
    collect_cohort_artifacts(
        &mut artifacts,
        crate::export::evidence::EvidenceInput::Resident(&cohort.result.case),
        None,
        &cohort,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
        None,
    )?;

    let builds = COHORT_ARTIFACT_LOOKUP_BUILDS.with(std::cell::Cell::get);
    assert_eq!(
        builds, 1,
        "one cohort index should serve every artifact context"
    );
    assert_eq!(artifacts.coverage().references_selected, 2);
    Ok(())
}

#[test]
fn cohort_artifact_context_falls_back_when_packet_witnesses_are_incomplete()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let incomplete_witness_node_id = case.add_bytes_node(
        "artifact",
        b"artifact",
        vec![source_range(7, 0, 8), source_range(99, 0, 8)],
        json!({}),
    )?;
    let no_witness_node_id =
        case.add_bytes_node("artifact", b"no packet witnesses", Vec::new(), json!({}))?;
    let cohort = cohort_analysis(case, vec![flow(10), flow(20)], vec![(7, 10)]);
    let incomplete_witness_node = cohort
        .result
        .case
        .node(incomplete_witness_node_id)
        .ok_or("artifact with an incomplete packet witness is missing")?;
    let no_witness_node = cohort
        .result
        .case
        .node(no_witness_node_id)
        .ok_or("artifact with no packet witnesses is missing")?;
    let context_index = CohortArtifactContextIndex::new(&cohort, None)?;

    let context = context_index.for_node(
        incomplete_witness_node,
        &cohort.result.case,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
    )?;

    assert!(context.flow.is_none());
    assert_eq!(context.supporting_flows.len(), 2);
    assert_eq!(supporting_flow_id(&context.supporting_flows, 0), Some(10));
    assert_eq!(supporting_flow_id(&context.supporting_flows, 1), Some(20));
    assert!(context.cohort_scope.is_some());

    let context = context_index.for_node(
        no_witness_node,
        &cohort.result.case,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
    )?;

    assert!(context.flow.is_none());
    assert_eq!(context.supporting_flows.len(), 2);
    assert_eq!(supporting_flow_id(&context.supporting_flows, 0), Some(10));
    assert_eq!(supporting_flow_id(&context.supporting_flows, 1), Some(20));
    assert!(context.cohort_scope.is_some());
    Ok(())
}

#[test]
fn cohort_artifact_context_uses_single_flow_context_for_one_supported_flow()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_id = case.add_bytes_node(
        "artifact",
        b"artifact",
        vec![source_range(7, 0, 8)],
        json!({}),
    )?;
    let cohort = cohort_analysis(case, vec![flow(10), flow(20)], vec![(7, 10)]);
    let node = cohort
        .result
        .case
        .node(node_id)
        .ok_or("artifact node is missing")?;
    let context = CohortArtifactContextIndex::new(&cohort, None)?.for_node(
        node,
        &cohort.result.case,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
    )?;

    assert_eq!(
        context
            .flow
            .as_ref()
            .and_then(|flow| flow.get("id").and_then(Value::as_i64)),
        Some(10)
    );
    assert_eq!(context.supporting_flows.len(), 1);
    assert_eq!(supporting_flow_id(&context.supporting_flows, 0), Some(10));
    assert!(context.cohort_scope.is_none());
    Ok(())
}

#[test]
fn cohort_context_follows_plural_frame_node_references() -> Result<(), Box<dyn Error>> {
    let (cohort, output_node) = plural_frame_reference_cohort()?;
    let candidate_node = cohort
        .result
        .case
        .node(output_node)
        .cloned()
        .ok_or("relational output node is missing")?;
    let context_index = CohortArtifactContextIndex::new(&cohort, None)?;
    let context = context_index.for_node(
        &candidate_node,
        &cohort.result.case,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
    )?;

    assert!(context.flow.is_none());
    assert_eq!(
        context
            .supporting_flows
            .iter()
            .filter_map(|flow| flow.get("id").and_then(Value::as_i64))
            .collect::<Vec<_>>(),
        [10, 20]
    );
    assert!(context.cohort_scope.is_some());

    let provenance = artifact_provenance(
        "recovered_artifact",
        &context,
        Some(&candidate_node),
        None,
        None,
        std::iter::empty(),
        ArtifactPublication {
            case: &cohort.result.case,
            memory: None,
        },
    )?;
    let canonical_inputs = provenance
        .canonical_origin
        .pointer("/node/details/input_frame_node_ids")
        .and_then(Value::as_array)
        .ok_or("canonical plural input references are missing")?;
    let [first_input, second_input] = canonical_inputs.as_slice() else {
        return Err("canonical origin must contain exactly two frame references".into());
    };
    assert_eq!(
        first_input.get("kind"),
        Some(&json!("relational_decoded_frame"))
    );
    assert_eq!(first_input.pointer("/ranges/0/packet"), Some(&json!(7)));
    assert_eq!(second_input.pointer("/ranges/0/packet"), Some(&json!(8)));
    Ok(())
}

fn plural_frame_reference_cohort() -> Result<(CohortAnalysis, u64), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let first_input = case.add_bytes_node(
        "relational_decoded_frame",
        b"first frame",
        vec![source_range(7, 0, 11)],
        json!({}),
    )?;
    let second_input = case.add_bytes_node(
        "relational_decoded_frame",
        b"second frame",
        vec![source_range(8, 0, 12)],
        json!({}),
    )?;
    let output = case.add_bytes_node(
        "relational_transform_output",
        b"relational output",
        Vec::new(),
        json!({"input_frame_node_ids": [first_input, second_input]}),
    )?;
    let cohort = cohort_analysis(
        case,
        vec![flow(10), flow(20), flow(30)],
        vec![(7, 10), (8, 20), (9, 30)],
    );
    Ok((cohort, output))
}

#[test]
fn cohort_context_skips_null_optional_multi_input_references() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let receipt = case.add_bytes_node(
        "record_parse_receipt",
        b"{}",
        Vec::new(),
        json!({"input_node": null, "input_count": 2}),
    )?;
    let candidate = case.add_bytes_node(
        "record_candidate",
        b"record candidate",
        Vec::new(),
        json!({"input_node": null, "input_count": 2, "receipt_node": receipt}),
    )?;

    let context = cohort_context_for_node(case, candidate, vec![(7, 10), (8, 20), (9, 30)])?;

    assert!(context.flow.is_none());
    assert_eq!(
        context
            .supporting_flows
            .iter()
            .filter_map(|flow| flow.get("id").and_then(Value::as_i64))
            .collect::<Vec<_>>(),
        [10, 20, 30]
    );
    assert!(context.cohort_scope.is_some());
    Ok(())
}

#[test]
fn cohort_context_rejects_malformed_non_null_node_references() -> Result<(), Box<dyn Error>> {
    assert_node_reference_error(
        "record_candidate",
        json!({"input_node": "not-an-id"}),
        "input_node",
        "string",
    )
}

#[test]
fn cohort_context_rejects_node_references_missing_from_the_case() -> Result<(), Box<dyn Error>> {
    assert_node_reference_error(
        "record_candidate",
        json!({"input_node": u64::MAX}),
        "input_node",
        "number",
    )
}

#[test]
fn cohort_context_rejects_malformed_plural_node_references() -> Result<(), Box<dyn Error>> {
    assert_node_reference_error(
        "relational_transform_output",
        json!({"input_frame_node_ids": ["not-an-id"]}),
        "input_frame_node_ids",
        "string",
    )
}

#[test]
fn cohort_context_rejects_non_array_plural_node_references() -> Result<(), Box<dyn Error>> {
    assert_node_reference_error(
        "relational_transform_output",
        json!({"input_frame_node_ids": "not-an-array"}),
        "input_frame_node_ids",
        "string",
    )
}

#[test]
fn cohort_context_rejects_plural_node_references_missing_from_the_case()
-> Result<(), Box<dyn Error>> {
    assert_node_reference_error(
        "relational_transform_output",
        json!({"input_frame_node_ids": [u64::MAX]}),
        "input_frame_node_ids",
        "number",
    )
}

fn assert_node_reference_error(
    node_kind: &str,
    details: Value,
    expected_key: &str,
    expected_type: &str,
) -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let output = case.add_bytes_node(node_kind, b"reference test", Vec::new(), details)?;

    let Err(error) = cohort_context_for_node(case, output, Vec::new()) else {
        return Err("invalid node reference was accepted".into());
    };

    assert!(error.to_string().contains(expected_key));
    assert!(error.to_string().contains(expected_type));
    Ok(())
}
