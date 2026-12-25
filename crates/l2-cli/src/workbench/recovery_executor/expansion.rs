use super::super::expand;
use super::evidence::{add_transaction_edge, add_transaction_links};
use super::format::is_recovery_byte_child_kind;
use super::{
    DERIVED_REASON, Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission,
    RecoveryStage, RecoveryTask,
};
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus},
    recovery::{BudgetCheck, RecoveryError, RecoveryResult},
};
use serde_json::json;

struct ExpansionCommit {
    complete: bool,
    created_node_count: usize,
    committed_member_count: usize,
    enqueue_children: bool,
    children: Vec<u64>,
}

struct ExpansionRequest<'a> {
    candidate_id: RecoveryCandidateId,
    input_node: u64,
    depth: usize,
    origins: &'a [u64],
    limits: super::ExpansionLimits,
}

impl Executor<'_> {
    pub(super) fn run_expansion(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        input_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        let depth = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .depth();
        let limits = self.policy.expansion_limits;
        let memory = self.memory.clone();
        let commit =
            self.case_transaction_and_finish_with_coordinator(candidate_id, |case, coordinator| {
                let request = ExpansionRequest {
                    candidate_id,
                    input_node,
                    depth,
                    origins,
                    limits,
                };
                probe_expansion(case, coordinator, &request, memory.as_ref())
            });
        let commit = match commit {
            Ok(commit) => commit,
            Err(error) => {
                self.finish_case_evidence_quota(
                    candidate_id,
                    RecoveryTask::RecursiveExpansion,
                    origins,
                    error,
                )?;
                return Ok(());
            }
        };
        // Expansion members count only after the case transaction commits
        if let Some(progress) = &self.job {
            progress.expanded_members_committed(commit.committed_member_count)?;
        }
        if !commit.complete {
            self.omissions.push(RecoveryOmission::ArtifactExpansion {
                input_node_id: input_node,
                created_node_count: commit.created_node_count,
            });
        }
        if commit.enqueue_children {
            self.enqueue_derived_children(candidate_id, &commit.children, false)?;
        }
        Ok(())
    }
}

fn probe_expansion(
    case: &mut Case,
    coordinator: &mut l2_workbench::recovery::RecoveryCoordinator,
    request: &ExpansionRequest<'_>,
    memory: Option<&l2_workbench::job::MemoryBudget>,
) -> Result<(ExpansionCommit, RecoveryResult), RecoveryExecutionError> {
    let expansion = {
        let mut service = expand::ExpansionService::new(case, request.limits, memory);
        service.probe_candidate_at_with_work(
            request.input_node,
            request.depth,
            coordinator.remaining_work_bytes(),
        )
    };
    let expansion = match expansion {
        Ok(expansion) => expansion,
        Err(expand::ExpansionError::Rejected(rejection)) => {
            return reject_probe(
                case,
                request.input_node,
                request.origins,
                rejection.format,
                &rejection.message,
            );
        }
        Err(source) => {
            return Err(RecoveryExecutionError::Operational {
                stage: RecoveryStage::RecursiveExpansion,
                source: Box::new(source),
            });
        }
    };
    match coordinator.charge_work(request.candidate_id, expansion.work_bytes)? {
        BudgetCheck::WithinBudget => {}
        BudgetCheck::Exhausted { .. } => return Err(RecoveryError::InvariantFailure.into()),
    }
    let (children, committed_member_count, result) = record_expansion(
        case,
        request.input_node,
        request.depth,
        request.origins,
        &expansion,
    )?;
    let enqueue_children = matches!(result, RecoveryResult::Derived { .. });
    Ok((
        ExpansionCommit {
            complete: expansion.complete,
            created_node_count: expansion.created_nodes.len(),
            committed_member_count,
            enqueue_children,
            children,
        },
        result,
    ))
}

fn reject_probe(
    case: &mut Case,
    input_node: u64,
    origins: &[u64],
    format: &str,
    message: &str,
) -> Result<(ExpansionCommit, RecoveryResult), RecoveryExecutionError> {
    let details = json!({"input_node":input_node,"format":format,"reason":message});
    let receipt_bytes =
        serde_json::to_vec(&details).map_err(|source| RecoveryExecutionError::Operational {
            stage: RecoveryStage::RecursiveExpansion,
            source: Box::new(source),
        })?;
    let receipt = case.add_bytes_node(
        "artifact_parse_rejection",
        &receipt_bytes,
        Vec::new(),
        details,
    )?;
    add_transaction_links(
        case,
        receipt,
        origins,
        "expansion_rejected",
        EvidenceStatus::ConstraintFailed,
        "A speculative parser rejected this candidate and the frontier continues",
    )?;
    Ok((
        ExpansionCommit {
            complete: true,
            created_node_count: 0,
            committed_member_count: 0,
            enqueue_children: false,
            children: Vec::new(),
        },
        RecoveryResult::Rejected { node_id: receipt },
    ))
}

fn record_expansion(
    case: &mut Case,
    input_node: u64,
    depth: usize,
    origins: &[u64],
    expansion: &expand::ExpansionOutcome,
) -> Result<(Vec<u64>, usize, RecoveryResult), RecoveryExecutionError> {
    let (output_nodes, archive_child_count, supported_structure_count) =
        collect_expansion_outputs(case, expansion);
    let root_rejection = expansion
        .rejections
        .iter()
        .find(|item| item.node == input_node);
    let details = json!({
        "input_node":input_node,
        "start_depth":depth,
        "complete":expansion.complete,
        "created_node_count":expansion.created_nodes.len(),
        "archive_child_count":archive_child_count,
        "root_rejection":root_rejection.map(|item| json!({"format":item.format,"reason":item.message}))
    });
    let receipt_bytes =
        serde_json::to_vec(&details).map_err(|source| RecoveryExecutionError::Operational {
            stage: RecoveryStage::RecursiveExpansion,
            source: Box::new(source),
        })?;
    let receipt = case.add_bytes_node(
        "artifact_expansion_receipt",
        &receipt_bytes,
        Vec::new(),
        details,
    )?;
    let result = if let Some(rejection) = root_rejection
        && output_nodes.is_empty()
        && supported_structure_count == 0
    {
        add_transaction_links(
            case,
            receipt,
            origins,
            "expansion_rejected",
            EvidenceStatus::ConstraintFailed,
            &format!(
                "The {} parser rejected the exact retained candidate",
                rejection.format
            ),
        )?;
        RecoveryResult::Rejected { node_id: receipt }
    } else if output_nodes.is_empty() && supported_structure_count == 0 {
        RecoveryResult::Unsupported
    } else {
        add_transaction_links(
            case,
            receipt,
            origins,
            "expanded_by",
            EvidenceStatus::Observed,
            "The existing artifact service inspected this candidate and retained exact descendants or structure evidence",
        )?;
        for member in &output_nodes {
            add_transaction_edge(
                case,
                Edge {
                    from: *member,
                    to: receipt,
                    relation: "derived_from".to_owned(),
                    status: EvidenceStatus::Observed,
                    reason: DERIVED_REASON.to_owned(),
                },
            )?;
        }
        RecoveryResult::Derived {
            evidence_node_id: receipt,
        }
    };
    Ok((output_nodes, archive_child_count, result))
}

fn collect_expansion_outputs(
    case: &Case,
    expansion: &expand::ExpansionOutcome,
) -> (Vec<u64>, usize, usize) {
    let mut output_nodes = Vec::new();
    let mut archive_child_count = 0_usize;
    let mut supported_structure_count = 0_usize;
    for node_id in expansion.created_nodes.iter().copied() {
        let Some(kind) = case.node(node_id).map(|node| node.kind.as_str()) else {
            continue;
        };
        if is_recovery_byte_child_kind(kind) {
            output_nodes.push(node_id);
            if kind == "archive_member" {
                archive_child_count += 1;
            }
        }
        if matches!(
            kind,
            "archive_structure" | "png_structure" | "der_structure"
        ) {
            supported_structure_count += 1;
        }
    }
    (output_nodes, archive_child_count, supported_structure_count)
}
