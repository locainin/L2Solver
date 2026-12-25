use super::super::provenance::{
    AdmittedArtifactProvenance, ArtifactPublication, ArtifactSelection,
};
use super::super::{ArtifactSourceContext, CohortArtifactContextIndex, artifact_provenance};
use crate::workbench::{
    artifact_export::{ArtifactProvenance, ReconstructionStatus, StructuralValidation},
    full_source::CohortAnalysis,
};
use l2_workbench::{
    evidence::{Case, SourceRange},
    investigation::BuildResult,
    store::Flow,
};
use serde_json::{Value, json};
use std::error::Error;

pub(super) fn export_provenance(
    node: Option<l2_workbench::evidence::Node>,
    selection: Option<Value>,
) -> super::super::ArtifactProvenance {
    super::super::ArtifactProvenance {
        category: String::from("recovered_artifact"),
        case_id: Some(String::from("case")),
        selected_node_id: node.as_ref().map(|node| node.id),
        validation_node_id: None,
        extension_node_id: None,
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        node,
        description: None,
        selection,
        signature_candidates: Vec::new(),
        source_ranges: Vec::new(),
        canonical_origin: json!({"fixture":"packet summary"}),
    }
}

pub(super) fn source_provenance(
    case: &Case,
    node_id: u64,
    case_id: Option<&str>,
    selection: Option<ArtifactSelection>,
) -> Result<AdmittedArtifactProvenance, Box<dyn Error>> {
    let node = case.node(node_id).ok_or("artifact node is missing")?;
    let context = ArtifactSourceContext {
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: case_id.map(str::to_owned),
        case_scope: json!({"kind": "flow"}),
    };

    artifact_provenance(
        "recovered_artifact",
        &context,
        Some(node),
        None,
        selection,
        std::iter::empty(),
        ArtifactPublication { case, memory: None },
    )
}

pub(super) fn cohort_analysis(
    case: Case,
    member_flows: Vec<Flow>,
    packet_flow_ids: Vec<(u32, i64)>,
) -> CohortAnalysis {
    CohortAnalysis {
        member_flows,
        packet_flow_ids,
        result: BuildResult {
            case,
            complete: true,
        },
        split: false,
    }
}

pub(super) fn cohort_context_for_node(
    case: Case,
    node_id: u64,
    packet_flow_ids: Vec<(u32, i64)>,
) -> Result<ArtifactSourceContext, Box<dyn Error>> {
    let cohort = cohort_analysis(case, vec![flow(10), flow(20), flow(30)], packet_flow_ids);
    let node = cohort
        .result
        .case
        .node(node_id)
        .ok_or("artifact node is missing")?;
    let context_index = CohortArtifactContextIndex::new(&cohort, None)?;
    context_index.for_node(
        node,
        &cohort.result.case,
        Some("cohort-case"),
        &json!({"kind": "cohort"}),
    )
}

pub(in crate::export) fn flow(id: i64) -> Flow {
    Flow {
        id,
        source_id: format!("source-{id}"),
        scope: Value::Null,
        protocol: 6,
        endpoint_a: std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
        port_a: 10_000,
        endpoint_b: std::net::Ipv4Addr::new(198, 51, 100, 2).into(),
        port_b: 80,
        first_packet: 1,
        last_packet: 10,
        packets: 2,
        frame_bytes: 128,
        payload_bytes: 64,
    }
}

pub(super) fn supporting_flow_id(supporting_flows: &[Value], index: usize) -> Option<i64> {
    supporting_flows
        .get(index)
        .and_then(|flow| flow.get("id"))
        .and_then(Value::as_i64)
}

pub(super) fn selected_origin(
    case: &mut Case,
    input_node: u64,
    artifact_bytes: &[u8],
    offset: usize,
    length: usize,
) -> Result<ArtifactProvenance, Box<dyn Error>> {
    let artifact_node = case.add_bytes_node("artifact", artifact_bytes, Vec::new(), json!({}))?;
    let validation_node = case.add_bytes_node(
        "structure",
        artifact_bytes,
        Vec::new(),
        json!({
            "input_node": input_node,
            "object_range": {"offset": offset, "length": length},
        }),
    )?;
    Ok(ArtifactProvenance {
        id: artifact_node,
        kind: "artifact".to_owned(),
        archive_path: None,
        completion_basis: None,
        reconstruction_status: ReconstructionStatus::Unknown,
        structural_validation: StructuralValidation::Validated {
            format: "structure",
            evidence_node: Some(validation_node),
        },
        extension_evidence_node: None,
    })
}

pub(super) fn source_range(packet: u64, offset: u64, length: u64) -> SourceRange {
    SourceRange {
        source: format!("sha256:{}", "f".repeat(64)),
        packet: Some(packet),
        offset,
        length,
    }
}

pub(super) fn add_source(case: &mut Case) -> Result<(), Box<dyn Error>> {
    case.add_source("mapped-input.pcap", "capture", 1_024, &"f".repeat(64), None)?;
    Ok(())
}
