use std::{error::Error, io};

use super::super::ArtifactGraph;
use l2_workbench::evidence::{Blob, Case, Edge, EvidenceStatus, Node};
use serde_json::json;

// Use real nodes and retained bytes while isolating failure to relationship reads
struct UnreadableEdges(Case);

impl ArtifactGraph for UnreadableEdges {
    fn nodes(&self) -> &[Node] {
        self.0.nodes()
    }

    fn node(&self, id: u64) -> Option<&Node> {
        self.0.node(id)
    }

    fn blob(&self, id: &str) -> Option<&Blob> {
        self.0.blob(id)
    }

    fn has_edge(&self, _: u64, _: u64, _: &str, _: EvidenceStatus) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unreadable edge page",
        ))
    }
}

#[test]
fn selection_propagates_edge_read_failures() -> Result<(), Box<dyn Error>> {
    for kind in [
        "der_structure",
        "png_structure",
        "archive_structure",
        "file_signature_match",
    ] {
        let mut case = Case::new();
        let input = case.add_bytes_node("record_object", b"retained", Vec::new(), json!({}))?;
        case.add_node(
            kind,
            None,
            Vec::new(),
            json!({
                "input_node": input, "ambiguous": false, "range": {"offset": 0}
            }),
        )?;
        let error = super::super::select_artifacts(&UnreadableEdges(case), None)
            .err()
            .ok_or("unreadable edge was treated as missing")?;
        let read = error.downcast::<io::Error>()?;
        assert_eq!(read.kind(), io::ErrorKind::InvalidData, "{kind}");
        assert_eq!(read.to_string(), "unreadable edge page", "{kind}");
    }
    Ok(())
}

#[test]
fn selection_requires_the_matching_observed_parse_edge() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let der = [0x30, 0x03, 0x04, 0x01, b'A'];
    let input = case.add_bytes_node("candidate_object", &der, Vec::new(), json!({}))?;
    let blob = case
        .node(input)
        .and_then(|node| node.blob.clone())
        .ok_or("DER blob is missing")?;
    let structure = case.add_node(
        "der_structure",
        Some(&blob),
        Vec::new(),
        json!({
            "input_node": input,
            "depth": 1,
            "value_count": 2,
            "boundary_range": {"offset": 0, "length": der.len()}
        }),
    )?;
    for (relation, status) in [
        ("parsed_as", EvidenceStatus::Hypothesis),
        ("contains_member", EvidenceStatus::Observed),
    ] {
        case.add_edge(Edge {
            from: input,
            to: structure,
            relation: relation.to_owned(),
            status,
            reason: "Unrelated evidence must not validate an artifact".to_owned(),
        })?;
    }
    assert!(super::super::select_artifacts(&case, None)?.is_empty());

    case.add_edge(Edge {
        from: input,
        to: structure,
        relation: "parsed_as".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "DER structure was parsed".to_owned(),
    })?;
    let selected = super::super::select_artifacts(&case, None)?;
    let artifact = selected.first().ok_or("validated artifact missing")?;
    assert_eq!(artifact.bytes(), der);
    assert_eq!(
        artifact
            .provenance()
            .first()
            .and_then(super::super::provenance::ArtifactProvenance::validated_as),
        Some("der_structure")
    );
    Ok(())
}
