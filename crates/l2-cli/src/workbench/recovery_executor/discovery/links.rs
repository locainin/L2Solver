use super::state::{TransformDiscoveryContext, add_transform_proposal_edges};
use crate::workbench::recovery_executor::{
    Executor, PROPOSED_BY_REASON, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission,
    RecoveryStage, RecoveryTask, TransformSlot, case_input::vec_with_exact,
    evidence::case_evidence_quota, scheduler::enqueue_candidate_id,
};
use l2_workbench::{
    derivation::Recipe,
    evidence::EvidenceStatus,
    recovery::{
        RecoveryCandidateState, RecoveryError, RecoveryResource, RecoveryResult,
        TransformProposalAssociationOutcome,
    },
};

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn link_transform_proposals(
        &mut self,
        candidate_id: RecoveryCandidateId,
        transform_receipt: u64,
    ) -> Result<(), RecoveryExecutionError> {
        if self
            .transform_proposal_receipts
            .get(&candidate_id)
            .is_some_and(|receipts| receipts.blocked_omission_index(transform_receipt).is_some())
        {
            return Ok(());
        }

        let Some(receipts) = self.unlinked_proposal_receipts(candidate_id, transform_receipt)?
        else {
            return Ok(());
        };
        if receipts.is_empty() {
            self.transform_proposal_receipts
                .get_mut(&candidate_id)
                .ok_or(RecoveryError::InvariantFailure)?
                .mark_linked(transform_receipt);
            return Ok(());
        }

        let requested = receipts.len();
        match self.case_transaction(|case| {
            add_transform_proposal_edges(case, transform_receipt, &receipts)
        }) {
            Ok(()) => {
                self.transform_proposal_receipts
                    .get_mut(&candidate_id)
                    .ok_or(RecoveryError::InvariantFailure)?
                    .mark_linked(transform_receipt);
                Ok(())
            }
            Err(RecoveryExecutionError::Evidence(error)) => {
                let Some((RecoveryResource::EvidenceEdges, limit, used)) =
                    case_evidence_quota(self.case, &error)
                else {
                    return Err(RecoveryExecutionError::Evidence(error));
                };
                let candidate = self
                    .coordinator
                    .candidate(candidate_id)
                    .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
                let task = candidate.task().clone();
                let input_node_ids = candidate
                    .inputs()
                    .iter()
                    .flat_map(|input| input.origin_node_ids().iter().copied())
                    .collect();
                let resource = RecoveryResource::EvidenceEdges;
                let omission_index = self.omissions.len();
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task,
                    input_node_ids,
                    resource,
                    limit,
                    used,
                    requested,
                });
                self.transform_proposal_receipts
                    .get_mut(&candidate_id)
                    .ok_or(RecoveryError::InvariantFailure)?
                    .mark_blocked(transform_receipt, omission_index);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn unlinked_proposal_receipts(
        &mut self,
        candidate_id: RecoveryCandidateId,
        transform_receipt: u64,
    ) -> Result<Option<Vec<u64>>, RecoveryExecutionError> {
        let pending_receipt_count =
            self.transform_proposal_receipts
                .get(&candidate_id)
                .map_or(Ok(0), |receipts| {
                    receipts
                        .pending_for(transform_receipt)
                        .map(<[u64]>::len)
                        .ok_or(RecoveryError::InvariantFailure)
                })?;
        if pending_receipt_count == 0 {
            return Ok(None);
        }

        let mut receipts = Vec::new();
        receipts
            .try_reserve_exact(pending_receipt_count)
            .map_err(|source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::TransformDiscovery,
                source: Box::new(source),
            })?;
        let registered = self
            .transform_proposal_receipts
            .get(&candidate_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        receipts.extend_from_slice(
            registered
                .pending_for(transform_receipt)
                .ok_or(RecoveryError::InvariantFailure)?,
        );
        self.refresh_case_index()?;
        receipts.retain(|proposal_receipt| {
            !self.case.contains_exact_edge(
                transform_receipt,
                *proposal_receipt,
                "proposed_by",
                EvidenceStatus::Unresolved,
                PROPOSED_BY_REASON,
            )
        });
        Ok(Some(receipts))
    }

    fn admit_proposal_association(
        &mut self,
        report_node: u64,
        input_node: u64,
        recipe: &Recipe,
        remaining_count: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        match self
            .coordinator
            .admit_transform_proposal_association(report_node, recipe)?
        {
            TransformProposalAssociationOutcome::Admitted
            | TransformProposalAssociationOutcome::AlreadyRetained => Ok(true),
            TransformProposalAssociationOutcome::ResourceExhausted {
                limit,
                used,
                requested,
                ..
            } => {
                self.omissions
                    .push(RecoveryOmission::TransformProposalAssociations {
                        report_node_id: report_node,
                        input_node_id: input_node,
                        used,
                        limit,
                        requested,
                        omitted_count: remaining_count,
                    });
                Ok(false)
            }
        }
    }

    pub(super) fn enqueue_proposals_for_context(
        &mut self,
        discovery_candidate: RecoveryCandidateId,
        context: TransformDiscoveryContext,
        report_node: u64,
        recipes: &[Recipe],
    ) -> Result<(), RecoveryExecutionError> {
        for (index, recipe) in recipes.iter().enumerate() {
            // Reuse each retained report pair when a context arrives after discovery
            if !self.admit_proposal_association(
                report_node,
                context.input_node,
                recipe,
                recipes.len() - index,
            )? {
                break;
            }
            let task = RecoveryTask::Transform(recipe.clone());
            let result = match context.byte_parent {
                Some(parent_id) => self.coordinator.enqueue_derived(
                    parent_id,
                    self.case,
                    &[context.input_node],
                    task.clone(),
                )?,
                None => self
                    .coordinator
                    .enqueue(self.case, context.input_node, task.clone())?,
            };
            let candidate_id = enqueue_candidate_id(&result);
            self.record_enqueue(result, &task, &[context.input_node])?;
            if let Some(candidate_id) = candidate_id {
                self.associate_proposal(candidate_id, report_node)?;
                if self.derived_discovery.has_context(context.input_node) {
                    // Keep per-origin lineage when a derived TCP consumer needs the view
                    self.enqueue_transform_cohort(
                        task,
                        vec![TransformSlot {
                            parent: context.byte_parent.unwrap_or(discovery_candidate),
                            input_node: context.input_node,
                            candidate: candidate_id,
                        }],
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn admit_proposal_prefix(
        &mut self,
        report_node: u64,
        input_node: u64,
        recipes: &[Recipe],
    ) -> Result<Vec<Recipe>, RecoveryExecutionError> {
        let mut admitted = vec_with_exact(
            recipes.len(),
            RecoveryStage::TransformDiscovery,
            "transform proposal list allocation failed",
        )?;
        for (index, recipe) in recipes.iter().enumerate() {
            if !self.admit_proposal_association(
                report_node,
                input_node,
                recipe,
                recipes.len() - index,
            )? {
                break;
            }
            admitted.push(recipe.clone());
        }
        Ok(admitted)
    }

    pub(super) fn associate_proposal(
        &mut self,
        candidate_id: RecoveryCandidateId,
        proposal_receipt: u64,
    ) -> Result<(), RecoveryExecutionError> {
        if !self.transform_proposal_receipts.contains_key(&candidate_id) {
            self.transform_proposal_receipts
                .try_reserve(1)
                .map_err(|source| RecoveryExecutionError::Operational {
                    stage: RecoveryStage::TransformDiscovery,
                    source: Box::new(source),
                })?;
        }
        let receipts = self
            .transform_proposal_receipts
            .entry(candidate_id)
            .or_default();
        let inserted = receipts.try_insert(proposal_receipt).map_err(|source| {
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::TransformDiscovery,
                source: Box::new(source),
            }
        })?;
        if !inserted {
            return Ok(());
        }
        let transform_receipt = self
            .coordinator
            .candidate(candidate_id)
            .and_then(|candidate| match candidate.state() {
                RecoveryCandidateState::Finished { result, .. }
                | RecoveryCandidateState::ContextPending { result, .. } => match result {
                    RecoveryResult::Derived { evidence_node_id }
                    | RecoveryResult::Rejected {
                        node_id: evidence_node_id,
                    } => Some(*evidence_node_id),
                    RecoveryResult::ObservedValidation { .. }
                    | RecoveryResult::Hypothesis { .. }
                    | RecoveryResult::Unsupported
                    | RecoveryResult::Omitted
                    | RecoveryResult::ResourceExhausted { .. } => None,
                },
                RecoveryCandidateState::Queued | RecoveryCandidateState::Running(_) => None,
            });
        if let Some(transform_receipt) = transform_receipt {
            let blocked_omission_index = self
                .transform_proposal_receipts
                .get(&candidate_id)
                .and_then(|receipts| receipts.blocked_omission_index(transform_receipt));
            if let Some(omission_index) = blocked_omission_index {
                if !self.case.contains_exact_edge(
                    transform_receipt,
                    proposal_receipt,
                    "proposed_by",
                    EvidenceStatus::Unresolved,
                    PROPOSED_BY_REASON,
                ) {
                    self.extend_proposal_link_omission(omission_index)?;
                }
                return Ok(());
            }
            self.link_transform_proposals(candidate_id, transform_receipt)?;
        }
        Ok(())
    }

    fn extend_proposal_link_omission(
        &mut self,
        omission_index: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let omission = self
            .omissions
            .get_mut(omission_index)
            .ok_or(RecoveryError::InvariantFailure)?;
        let RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::Transform(_),
            resource: RecoveryResource::EvidenceEdges,
            requested,
            ..
        } = omission
        else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        *requested = requested
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
        Ok(())
    }
}
