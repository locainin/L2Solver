use super::super::evidence::SIDECAR_FILE_NAME;
use super::super::{
    ArtifactCollection, ArtifactLimits, ArtifactSourceContext, artifact_collection::AddOutcome,
    collect_case_artifacts_with_context,
};
use super::support::{
    artifact_origins, artifact_provenance, case_with_receipt, first_artifact_origin, read_sidecar,
    sidecar_with_budget,
};
use l2_workbench::evidence::{Case, SourceRange};
use serde_json::{Value, json};
use std::{error::Error, fs};

#[test]
fn shared_artifact_keeps_resolvable_origins_from_distinct_cases() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar =
        sidecar_with_budget(temporary.path(), ArtifactLimits::default().evidence_bytes)?;
    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    let mut expected = Vec::new();

    for flow_id in [4, 9] {
        let case = case_with_receipt(b"shared object bytes")?;
        let record = sidecar.record_case(&case, &json!({"kind": "flow", "flow_id": flow_id}))?;
        assert!(record.retained);
        expected.push((record.case_id.clone(), 1_u64));
        assert!(matches!(
            artifacts.add_bytes(
                b"shared object bytes",
                "shared.bin",
                &artifact_provenance(Some(record.case_id.as_str()), Some(1), Some(2), None),
                None,
            )?,
            AddOutcome::Stored | AddOutcome::Duplicate
        ));
    }

    let mut artifacts_json = Vec::new();
    artifacts.write_manifest_artifacts(&mut artifacts_json)?;
    let manifest: Value =
        serde_json::from_slice(&format!("[{}]", String::from_utf8(artifacts_json)?).into_bytes())?;
    let origins = artifact_origins(&manifest)?;
    assert_eq!(origins.len(), 2);

    let records = read_sidecar(&temporary.path().join(SIDECAR_FILE_NAME))?;
    for (case_id, node_id) in expected {
        let origin = origins
            .iter()
            .find(|origin| origin.get("case_id").and_then(Value::as_str) == Some(case_id.as_str()))
            .ok_or("artifact origin does not reference its Case")?;
        assert_eq!(
            origin.get("selected_node_id").and_then(Value::as_u64),
            Some(node_id)
        );
        assert_eq!(
            origin.get("validation_node_id").and_then(Value::as_u64),
            Some(2)
        );
        assert!(records.iter().any(|record| {
            record.get("case_id").and_then(Value::as_str) == Some(case_id.as_str())
                && record
                    .get("nodes")
                    .and_then(Value::as_array)
                    .is_some_and(|nodes| {
                        nodes
                            .iter()
                            .any(|node| node.get("id").and_then(Value::as_u64) == Some(node_id))
                            && nodes
                                .iter()
                                .any(|node| node.get("id") == origin.get("validation_node_id"))
                    })
        }));
    }
    assert_eq!(artifacts.coverage().unique_artifacts_retained, 1);
    assert_eq!(artifacts.coverage().duplicate_byte_references_grouped, 1);
    Ok(())
}

#[test]
fn identical_exportable_nodes_keep_case_qualified_provenance_once_each()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut case = Case::new();
    let details = json!({"status": "complete", "framing_complete": true});
    let first_node = case.add_bytes_node("http_body", b"same body", Vec::new(), details.clone())?;
    let second_node = case.add_bytes_node("http_body", b"same body", Vec::new(), details)?;
    assert_ne!(first_node, second_node);

    let scope = json!({"kind": "flow", "flow_id": 12});
    let mut sidecar =
        sidecar_with_budget(temporary.path(), ArtifactLimits::default().evidence_bytes)?;
    let record = sidecar.record_case(&case, &scope)?;
    assert!(record.retained);
    let case_id = record.case_id;

    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    for _ in 0..2 {
        collect_case_artifacts_with_context(&mut artifacts, &case, None, |_, _| {
            Ok(ArtifactSourceContext {
                flow: None,
                supporting_flows: Vec::new(),
                cohort_scope: None,
                case_id: Some(case_id.clone()),
                case_scope: scope.clone(),
            })
        })?;
    }

    let mut encoded = Vec::new();
    artifacts.write_manifest_artifacts(&mut encoded)?;
    let manifest: Value =
        serde_json::from_slice(&format!("[{}]", String::from_utf8(encoded)?).into_bytes())?;
    let entries = manifest.as_array().ok_or("artifact manifest is missing")?;
    assert_eq!(entries.len(), 1);
    let origins = artifact_origins(&manifest)?;
    assert_eq!(origins.len(), 2);
    for node_id in [first_node, second_node] {
        assert!(origins.iter().any(|origin| {
            origin.get("case_id").and_then(Value::as_str) == Some(case_id.as_str())
                && origin.get("selected_node_id").and_then(Value::as_u64) == Some(node_id)
        }));
    }

    let records = read_sidecar(&temporary.path().join(SIDECAR_FILE_NAME))?;
    assert!(records.iter().any(|record| {
        record.get("case_id").and_then(Value::as_str) == Some(case_id.as_str())
            && record
                .get("nodes")
                .and_then(Value::as_array)
                .is_some_and(|nodes| {
                    nodes
                        .iter()
                        .any(|node| node.get("id").and_then(Value::as_u64) == Some(first_node))
                        && nodes
                            .iter()
                            .any(|node| node.get("id").and_then(Value::as_u64) == Some(second_node))
                })
    }));
    assert_eq!(artifacts.coverage().unique_artifacts_retained, 1);
    assert_eq!(artifacts.coverage().references_retained, 2);
    assert_eq!(artifacts.coverage().duplicate_byte_references_grouped, 1);
    assert_eq!(artifacts.coverage().same_origin_references_suppressed, 2);
    let artifact_names = artifacts.file_names()?;
    assert_eq!(artifact_names.len(), 1);
    let artifact_name = artifact_names
        .iter()
        .next()
        .ok_or("retained artifact file is missing")?;
    let stored_bytes = fs::read(temporary.path().join(artifact_name))?;
    assert_eq!(stored_bytes.as_slice(), b"same body");
    Ok(())
}

#[test]
fn omitted_case_evidence_does_not_leave_export_node_references() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut case = Case::new();
    let source = case.add_source("capture.pcap", "capture", 1024, &"a".repeat(64), None)?;
    let body = b"body omitted from evidence";
    let source_range = SourceRange {
        source,
        packet: Some(8),
        offset: 20,
        length: u64::try_from(body.len())?,
    };
    case.add_bytes_node(
        "http_body",
        body,
        vec![source_range.clone()],
        json!({"status": "complete", "framing_complete": true}),
    )?;
    let scope = json!({"kind": "flow", "flow_id": 13});
    let mut sidecar = sidecar_with_budget(temporary.path(), 1)?;
    let record = sidecar.record_case(&case, &scope)?;
    assert!(!record.retained);

    let mut artifacts = ArtifactCollection::new(temporary.path(), ArtifactLimits::default())?;
    collect_case_artifacts_with_context(&mut artifacts, &case, None, |_, _| {
        Ok(ArtifactSourceContext {
            flow: None,
            supporting_flows: Vec::new(),
            cohort_scope: None,
            case_id: None,
            case_scope: scope.clone(),
        })
    })?;

    let mut found_origin = false;
    artifacts.visit_artifact_origins(|_, _, origin| {
        found_origin = true;
        assert!(origin.case_id.is_none());
        assert!(origin.selected_node_id.is_none());
        assert!(origin.validation_node_id.is_none());
        assert!(origin.extension_node_id.is_none());
        assert!(origin.node.is_none());
        assert!(origin.selection.is_none());
        assert_eq!(origin.signature_candidates.len(), 0);
        assert_eq!(
            origin.source_ranges.as_slice(),
            std::slice::from_ref(&source_range)
        );
        Ok(())
    })?;
    assert!(found_origin);

    let mut encoded = Vec::new();
    artifacts.write_manifest_artifacts(&mut encoded)?;
    let manifest: Value =
        serde_json::from_slice(&format!("[{}]", String::from_utf8(encoded)?).into_bytes())?;
    let origin = first_artifact_origin(&manifest)?;
    assert!(origin.get("case_id").is_none_or(Value::is_null));
    assert!(origin.get("selected_node_id").is_none_or(Value::is_null));
    assert_eq!(origin.get("source_ranges"), Some(&json!([source_range])));
    Ok(())
}
