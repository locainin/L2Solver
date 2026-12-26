use super::*;
use crate::{
    evidence::{Case, Edge, EvidenceStatus, SourceRange},
    recovery::{RecoveryResourcePolicy, RecoveryStage, RecoveryTask},
};
use serde_json::json;

#[test]
fn self_parent_observed_validation_checkpoint_is_rejected() -> Result<(), Box<dyn std::error::Error>>
{
    let mut case = Case::new();
    let blob = case.add_blob(b"payload")?;
    let source = case.add_source(
        "capture.bin",
        "file",
        7,
        &crate::sha256(b"payload"),
        Some(&blob),
    )?;
    let origin = case.add_node(
        "payload",
        Some(&blob),
        vec![SourceRange {
            source: source.clone(),
            packet: None,
            offset: 0,
            length: 7,
        }],
        json!({}),
    )?;
    let validated = case.add_node(
        "validated_range",
        None,
        vec![SourceRange {
            source,
            packet: None,
            offset: 0,
            length: 7,
        }],
        json!({}),
    )?;
    case.add_edge(Edge {
        from: origin,
        to: validated,
        relation: "validated_range".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "test".to_owned(),
    })?;

    let policy = RecoveryResourcePolicy {
        max_candidates: 8,
        max_frontier: 8,
        max_inputs_per_candidate: 4,
        max_origins_per_candidate: 4,
        max_input_bytes_per_item: 1024,
        max_total_input_bytes_per_candidate: 1024,
        max_depth: 4,
        max_output_bytes: 1024,
        max_work_bytes: 4096,
        max_candidate_task_identity_bytes: 4096,
        max_transform_proposal_identity_bytes: 4096,
        max_transform_proposal_associations: 16,
        max_parent_links: 16,
        max_lineage_work: 64,
        max_context_aliases: 16,
        max_pending_origin_links: 16,
    };
    let mut coordinator = RecoveryCoordinator::new(policy);
    coordinator.candidates.push(RecoveryCandidate {
        inputs: vec![RecoveryInput {
            blob_id: blob,
            origin_node_ids: vec![origin],
            origin_node_id_set: HashSet::from([origin]),
        }],
        task: RecoveryTask::StructuralValidation,
        depth: 0,
        parent_ids: vec![RecoveryCandidateId(0)],
        parent_id_set: HashSet::from([RecoveryCandidateId(0)]),
        origin_node_ids: HashSet::from([origin]),
        pending_origin_node_ids: Vec::new(),
        completion_priority: false,
        state: RecoveryCandidateState::Finished {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation { node_id: validated },
        },
    });

    assert!(matches!(
        validate_parents(&case, &coordinator),
        Err(RecoveryError::InvalidCheckpoint)
    ));
    Ok(())
}
