use super::super::{
    DERIVED_REASON, Executor, RESULT_REASON, RecoveryCandidateId, RecoveryExecutionError,
    contextual_view_key,
};
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus},
    recovery::{RecoveryCandidateState, RecoveryCoordinator, RecoveryError, RecoveryResult},
};
use serde_json::{Value, json};

pub(in crate::workbench::recovery_executor) fn add_transaction_edge(
    case: &mut Case,
    edge: Edge,
) -> Result<(), RecoveryExecutionError> {
    // The Case index includes edges added earlier in this transaction
    if case.contains_exact_edge(
        edge.from,
        edge.to,
        &edge.relation,
        edge.status,
        &edge.reason,
    )? {
        return Ok(());
    }
    case.add_edge(edge)?;
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn add_transaction_links(
    case: &mut Case,
    from: u64,
    origins: &[u64],
    relation: &str,
    status: EvidenceStatus,
    reason: &str,
) -> Result<(), RecoveryExecutionError> {
    for origin in origins {
        add_transaction_edge(
            case,
            Edge {
                from,
                to: *origin,
                relation: relation.to_owned(),
                status,
                reason: reason.to_owned(),
            },
        )?;
    }
    Ok(())
}

fn contextual_decoding_view_edges(view_node: u64, receipt_node: u64, input_node: u64) -> [Edge; 3] {
    [
        Edge {
            from: receipt_node,
            to: view_node,
            relation: "produced".to_owned(),
            status: EvidenceStatus::Observed,
            reason: DERIVED_REASON.to_owned(),
        },
        Edge {
            from: view_node,
            to: receipt_node,
            relation: "derived_from".to_owned(),
            status: EvidenceStatus::Observed,
            reason: DERIVED_REASON.to_owned(),
        },
        Edge {
            from: view_node,
            to: input_node,
            relation: "derived_from".to_owned(),
            status: EvidenceStatus::Observed,
            reason: DERIVED_REASON.to_owned(),
        },
    ]
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn contextual_decoding_view(
        &mut self,
        output_node: u64,
        receipt_node: u64,
        input_node: u64,
    ) -> Result<u64, RecoveryExecutionError> {
        let blob_id = self.node_blob_id(output_node)?.to_owned();
        let key = contextual_view_key(&blob_id, receipt_node, input_node)?;
        if let Some(view_node) = self.case_index.contextual_decoding_views.get(&key)? {
            self.ensure_contextual_decoding_view_edges(view_node, receipt_node, input_node)?;
            return Ok(view_node);
        }

        let case = &mut *self.case;
        let view_node = case.transaction(|case| {
            let view = case.add_node(
                "decoding_output",
                Some(&blob_id),
                Vec::new(),
                json!({
                    "external_acceptance":"not_tested",
                    "shared_transform_receipt":receipt_node,
                    "source_input_node":input_node
                }),
            )?;
            for edge in contextual_decoding_view_edges(view, receipt_node, input_node) {
                add_transaction_edge(case, edge)?;
            }
            Ok::<u64, RecoveryExecutionError>(view)
        })?;
        self.refresh_case_index()?;
        Ok(view_node)
    }

    fn ensure_contextual_decoding_view_edges(
        &mut self,
        view_node: u64,
        receipt_node: u64,
        input_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        let edges = contextual_decoding_view_edges(view_node, receipt_node, input_node);
        let mut all_edges_exist = true;
        for edge in &edges {
            if !self.case.contains_exact_edge(
                edge.from,
                edge.to,
                &edge.relation,
                edge.status,
                &edge.reason,
            )? {
                all_edges_exist = false;
                break;
            }
        }
        if all_edges_exist {
            return Ok(());
        }

        let case = &mut *self.case;
        case.transaction(|case| {
            for edge in edges {
                add_transaction_edge(case, edge)?;
            }
            Ok::<(), RecoveryExecutionError>(())
        })?;
        self.refresh_case_index()
    }

    pub(in crate::workbench::recovery_executor) fn finish(
        &mut self,
        candidate_id: RecoveryCandidateId,
        result: RecoveryResult,
    ) -> Result<(), RecoveryExecutionError> {
        self.case_transaction_and_finish(candidate_id, |_case| Ok(((), result)))?;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn case_transaction_and_finish<T>(
        &mut self,
        candidate_id: RecoveryCandidateId,
        write: impl FnOnce(&mut Case) -> Result<(T, RecoveryResult), RecoveryExecutionError>,
    ) -> Result<T, RecoveryExecutionError> {
        self.case_transaction_and_finish_with_context(candidate_id, |case, _, _| write(case))
    }

    pub(in crate::workbench::recovery_executor) fn case_transaction_and_finish_with_context<T>(
        &mut self,
        candidate_id: RecoveryCandidateId,
        write: impl FnOnce(
            &mut Case,
            &mut RecoveryCoordinator,
            &super::super::CaseIndex,
        ) -> Result<(T, RecoveryResult), RecoveryExecutionError>,
    ) -> Result<T, RecoveryExecutionError> {
        self.refresh_case_index()?;
        let origins = self.candidate_origins(candidate_id)?;
        let case = &mut *self.case;
        let coordinator = &mut self.coordinator;
        let result = case.transaction(|case| {
            let (value, recovery_result) = write(case, coordinator, &self.case_index)?;
            if let Some(contract) = recovery_result.evidence_link_contract() {
                add_transaction_links(
                    case,
                    contract.node_id,
                    &origins,
                    contract.relation,
                    contract.status,
                    RESULT_REASON,
                )?;
            }
            // Completion is last so failed validation rolls the Case back unchanged
            coordinator.finish(case, candidate_id, recovery_result)?;
            Ok::<T, RecoveryExecutionError>(value)
        });
        self.refresh_case_index()?;
        result
    }

    pub(in crate::workbench::recovery_executor) fn case_transaction<T>(
        &mut self,
        write: impl FnOnce(&mut Case) -> Result<T, RecoveryExecutionError>,
    ) -> Result<T, RecoveryExecutionError> {
        self.refresh_case_index()?;
        let case = &mut *self.case;
        let result = case.transaction(write);
        self.refresh_case_index()?;
        result
    }

    fn candidate_origins(
        &self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<Vec<u64>, RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        Ok(candidate
            .inputs()
            .iter()
            .flat_map(|input| input.origin_node_ids().iter().copied())
            .collect())
    }

    pub(in crate::workbench::recovery_executor) fn ensure_edge(
        &mut self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> Result<(), RecoveryExecutionError> {
        self.refresh_case_index()?;
        if self
            .case
            .contains_exact_edge(from, to, relation, status, reason)?
        {
            return Ok(());
        }
        self.case.add_edge(Edge {
            from,
            to,
            relation: relation.to_owned(),
            status,
            reason: reason.to_owned(),
        })?;
        self.refresh_case_index()
    }

    pub(in crate::workbench::recovery_executor) fn receipt_node_bytes_and_finish(
        &mut self,
        candidate_id: RecoveryCandidateId,
        kind: &str,
        bytes: &[u8],
        details: Value,
        result_for_node: impl FnOnce(u64) -> RecoveryResult,
    ) -> Result<u64, RecoveryExecutionError> {
        let export = !self.snapshot_candidates;
        self.case_transaction_and_finish(candidate_id, |case| {
            let node_id = if export {
                case.add_export_receipt_node(kind, bytes, details)?
            } else {
                case.add_bytes_node(kind, bytes, Vec::new(), details)?
            };
            let result = result_for_node(node_id);
            Ok((node_id, result))
        })
    }

    pub(in crate::workbench::recovery_executor) fn derived_result(
        &self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<u64, RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        match candidate.state() {
            RecoveryCandidateState::Finished {
                result: RecoveryResult::Derived { evidence_node_id },
                ..
            } => Ok(*evidence_node_id),
            _ => Err(RecoveryError::InvariantFailure.into()),
        }
    }

    pub(in crate::workbench::recovery_executor) fn node_kind(
        &mut self,
        node_id: u64,
    ) -> Result<&str, RecoveryExecutionError> {
        self.refresh_case_index()?;
        // Case already provides constant-time lookup for its sequential node identifiers
        self.case
            .node(node_id)
            .map(|node| node.kind.as_str())
            .ok_or_else(|| RecoveryError::UnknownEvidenceNode { node_id }.into())
    }

    pub(in crate::workbench::recovery_executor) fn node_blob_id(
        &mut self,
        node_id: u64,
    ) -> Result<&str, RecoveryExecutionError> {
        self.refresh_case_index()?;
        self.case
            .node(node_id)
            .ok_or(RecoveryError::UnknownEvidenceNode { node_id })?
            .blob
            .as_deref()
            .ok_or_else(|| RecoveryError::InputBlobMissing { node_id }.into())
    }

    pub(in crate::workbench::recovery_executor) fn node_bytes(
        &mut self,
        node_id: u64,
    ) -> Result<&[u8], RecoveryExecutionError> {
        self.refresh_case_index()?;
        let blob_id = self
            .case
            .node(node_id)
            .ok_or(RecoveryError::UnknownEvidenceNode { node_id })?
            .blob
            .as_deref()
            .ok_or(RecoveryError::InputBlobMissing { node_id })?;
        // Reuse the canonical content index without cloning a digest for every read
        self.case
            .blob(blob_id)
            .map(|blob| blob.bytes.as_slice())
            .ok_or_else(|| RecoveryError::InvariantFailure.into())
    }
}

pub(in crate::workbench::recovery_executor) fn canonical_result_link(
    result: &RecoveryResult,
) -> Option<(u64, &'static str, EvidenceStatus)> {
    result
        .evidence_link_contract()
        .map(|contract| (contract.node_id, contract.relation, contract.status))
}
