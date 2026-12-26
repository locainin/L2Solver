use super::super::provenance::ArtifactSelection;
use super::super::{
    ArtifactCollection, ArtifactLimits, ArtifactSourceContext, artifact_packet_summary,
    collect_case_artifacts_with_context,
};
use super::support::{add_source, export_provenance, source_provenance, source_range};
use l2_workbench::evidence::Case;
use serde_json::{Value, json};
use std::error::Error;

#[test]
fn summary_prefers_exact_selected_packet_ranges() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_id =
        case.add_bytes_node("artifact", b"OBJ", vec![source_range(99, 0, 3)], json!({}))?;
    let provenance = export_provenance(
        case.node(node_id).cloned(),
        Some(json!({
            "source_ranges": [
                source_range(9, 301, 1),
                source_range(10, 400, 2)
            ]
        })),
    );

    assert_eq!(
        artifact_packet_summary(&provenance),
        ("Packets for exact selected bytes", String::from("9-10"))
    );
    Ok(())
}

#[test]
fn summary_falls_back_to_direct_node_packet_ranges() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_id =
        case.add_bytes_node("artifact", b"OBJ", vec![source_range(21, 0, 3)], json!({}))?;
    let provenance = export_provenance(case.node(node_id).cloned(), None);

    assert_eq!(
        artifact_packet_summary(&provenance),
        ("Packets", String::from("21"))
    );
    Ok(())
}

#[test]
fn retained_case_keeps_direct_ranges_with_its_node() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let range = source_range(22, 80, 3);
    let node_id = case.add_bytes_node("artifact", b"OBJ", vec![range.clone()], json!({}))?;
    let provenance = source_provenance(&case, node_id, Some("retained-case"), None)?;

    assert_eq!(
        provenance.node.as_ref().map(|node| node.ranges.as_slice()),
        Some([range].as_slice())
    );
    assert_eq!(provenance.source_ranges.len(), 0);
    assert!(
        provenance
            .canonical_origin
            .get("local_case_identity")
            .is_none_or(Value::is_null)
    );
    Ok(())
}

#[test]
fn omitted_case_prefers_verified_selection_ranges_over_node_ranges() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_range = source_range(23, 100, 3);
    let selected_range = source_range(24, 200, 3);
    let node_id = case.add_bytes_node("artifact", b"OBJ", vec![node_range], json!({}))?;
    let provenance = source_provenance(
        &case,
        node_id,
        None,
        Some(ArtifactSelection {
            details: json!({}),
            source_ranges: vec![selected_range.clone()],
        }),
    )?;

    assert_eq!(
        provenance.source_ranges.as_slice(),
        std::slice::from_ref(&selected_range)
    );
    assert_eq!(
        provenance.canonical_origin.get("source_ranges"),
        Some(&json!([selected_range]))
    );
    assert!(provenance.case_id.is_none());
    assert!(provenance.selected_node_id.is_none());
    assert!(provenance.node.is_none());
    assert!(provenance.selection.is_none());
    Ok(())
}

#[test]
fn omitted_case_without_ranges_does_not_publish_case_local_identity() -> Result<(), Box<dyn Error>>
{
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_id = case.add_bytes_node("artifact", b"OBJ", Vec::new(), json!({}))?;
    let provenance = source_provenance(&case, node_id, None, None)?;

    assert!(provenance.case_id.is_none());
    assert!(provenance.selected_node_id.is_none());
    assert!(provenance.node.is_none());
    assert_eq!(provenance.source_ranges.len(), 0);
    assert!(
        provenance
            .canonical_origin
            .get("local_case_identity")
            .is_none_or(Value::is_null)
    );
    assert!(
        provenance
            .canonical_origin
            .get("local_case_scope")
            .is_none_or(Value::is_null)
    );
    Ok(())
}

#[test]
fn selected_artifact_without_verified_ranges_does_not_infer_node_ranges()
-> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    add_source(&mut case)?;
    let node_range = source_range(25, 300, 3);
    let node_id = case.add_bytes_node("artifact", b"OBJ", vec![node_range], json!({}))?;
    let provenance = source_provenance(
        &case,
        node_id,
        None,
        Some(ArtifactSelection {
            details: json!({"transform": "nonlinear"}),
            source_ranges: Vec::new(),
        }),
    )?;

    assert_eq!(provenance.source_ranges.len(), 0);
    assert!(
        provenance
            .canonical_origin
            .get("source_ranges")
            .is_none_or(Value::is_null)
    );
    Ok(())
}

#[test]
fn signature_candidates_follow_the_input_and_case_retention() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let first = case.add_bytes_node(
        "http_body",
        b"first body",
        Vec::new(),
        json!({"status": "complete", "framing_complete": true}),
    )?;
    let second = case.add_bytes_node(
        "http_body",
        b"second body",
        Vec::new(),
        json!({"status": "complete", "framing_complete": true}),
    )?;
    let first_signature = case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node": first, "observation": "first"}),
    )?;
    let second_signature = case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node": second, "observation": "second"}),
    )?;

    for retained in [false, true] {
        let temporary = tempfile::tempdir()?;
        let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
        collect_case_artifacts_with_context(&mut artifacts, &case, None, |_, _| {
            Ok(ArtifactSourceContext {
                flow: None,
                supporting_flows: Vec::new(),
                cohort_scope: None,
                case_id: retained.then(|| "retained-case".to_owned()),
                case_scope: json!({"kind": "flow"}),
            })
        })?;
        let mut origins = 0;
        artifacts.visit_artifact_origins(|_, _, origin| {
            origins += 1;
            if retained {
                let expected = match origin.selected_node_id {
                    Some(id) if id == first => first_signature,
                    Some(id) if id == second => second_signature,
                    _ => return Err("unexpected source node".into()),
                };
                let ids: Vec<_> = origin
                    .signature_candidates
                    .iter()
                    .map(|node| node.id)
                    .collect();
                assert_eq!(ids, [expected]);
            } else {
                assert_eq!(origin.signature_candidates.len(), 0);
            }
            Ok(())
        })?;
        assert_eq!(origins, 2);
    }
    Ok(())
}
