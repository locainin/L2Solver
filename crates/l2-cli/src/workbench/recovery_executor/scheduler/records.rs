use super::enqueue::enqueue_candidate_id;
use crate::workbench::recovery_executor::{
    Executor, RECORD_SCHEMA_SELECTED_FROM_REASON, RecoveryCandidateId, RecoveryExecutionError,
    RecoveryOmission, RecoveryStage, RecoveryTask, evidence::add_transaction_edge,
};
use l2_workbench::{
    evidence::{Edge, EvidenceError, EvidenceStatus},
    protocol::RecordSchema,
    recovery::{
        EnqueueOutcome, RecoveryCandidateState, RecoveryError, RecoveryResource, RecoveryResult,
    },
};
use std::collections::{HashSet, VecDeque};

#[derive(serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct PendingRecordAssembly {
    pub(in crate::workbench::recovery_executor) input_node_ids: Vec<u64>,
    pub(in crate::workbench::recovery_executor) parent_child_pairs:
        Option<Vec<(RecoveryCandidateId, u64)>>,
    pub(in crate::workbench::recovery_executor) schema: RecordSchema,
    pub(super) report_node_id: Option<u64>,
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn enqueue_derived_record_batch(
        &mut self,
        parent_child_pairs: &[(RecoveryCandidateId, u64)],
        schema: &RecordSchema,
    ) -> Result<(), RecoveryExecutionError> {
        if parent_child_pairs.is_empty() {
            return Ok(());
        }
        let mut node_ids = Vec::new();
        node_ids
            .try_reserve_exact(parent_child_pairs.len())
            .map_err(assemble_allocation_error)?;
        node_ids.extend(parent_child_pairs.iter().map(|(_, node_id)| *node_id));
        let mut pairs = Vec::new();
        pairs
            .try_reserve_exact(parent_child_pairs.len())
            .map_err(assemble_allocation_error)?;
        pairs.extend_from_slice(parent_child_pairs);
        self.defer_record_assembly(PendingRecordAssembly {
            input_node_ids: node_ids,
            parent_child_pairs: Some(pairs),
            schema: schema.clone(),
            report_node_id: None,
        })
    }

    fn enqueue_derived_record_batch_now(
        &mut self,
        parent_child_pairs: &[(RecoveryCandidateId, u64)],
        schema: &RecordSchema,
    ) -> Result<(), RecoveryExecutionError> {
        if parent_child_pairs.is_empty() {
            return Ok(());
        }
        let task = RecoveryTask::AssembleRecords(schema.clone());
        let node_ids = parent_child_pairs
            .iter()
            .map(|(_, node_id)| *node_id)
            .collect::<Vec<_>>();
        let result =
            self.coordinator
                .enqueue_derived_many(self.case, parent_child_pairs, task.clone())?;
        let retry_as_singletons = matches!(
            result,
            EnqueueOutcome::ResourceExhausted {
                resource: RecoveryResource::InputCount
                    | RecoveryResource::InputBytesPerItem
                    | RecoveryResource::TotalInputBytes
                    | RecoveryResource::OriginCount,
                ..
            }
        );
        self.record_completion_enqueue(result, &task, &node_ids)?;
        if retry_as_singletons {
            let mut scheduled = HashSet::new();
            scheduled
                .try_reserve(parent_child_pairs.len())
                .map_err(assemble_allocation_error)?;
            for (parent_id, child_id) in parent_child_pairs {
                if scheduled.insert((*parent_id, *child_id)) {
                    self.enqueue_derived_task_now(*parent_id, *child_id, &task)?;
                }
            }
        }
        Ok(())
    }

    fn enqueue_derived_task_now(
        &mut self,
        parent_id: RecoveryCandidateId,
        child_id: u64,
        task: &RecoveryTask,
    ) -> Result<Option<RecoveryCandidateId>, RecoveryExecutionError> {
        let result =
            self.coordinator
                .enqueue_derived(parent_id, self.case, &[child_id], task.clone())?;
        let candidate_id = enqueue_candidate_id(&result);
        self.record_enqueue(result, task, &[child_id])?;
        Ok(candidate_id)
    }

    pub(super) fn defer_record_assembly(
        &mut self,
        pending: PendingRecordAssembly,
    ) -> Result<(), RecoveryExecutionError> {
        self.defer_record_assembly_group(VecDeque::from([pending]))
    }

    fn defer_record_assembly_group(
        &mut self,
        mut group: VecDeque<PendingRecordAssembly>,
    ) -> Result<(), RecoveryExecutionError> {
        if group.is_empty() {
            return Ok(());
        }
        let remaining = self
            .policy
            .resources
            .max_candidates
            .checked_sub(self.pending_record_assembly_count)
            .ok_or(RecoveryError::InvariantFailure)?;
        let omitted = if group.len() > remaining {
            Some(group.split_off(remaining))
        } else {
            None
        };
        if let Some(omitted) = omitted {
            let example = omitted.front().ok_or(RecoveryError::InvariantFailure)?;
            self.omissions.push(RecoveryOmission::ResourceExhausted {
                task: RecoveryTask::AssembleRecords(example.schema.clone()),
                input_node_ids: example.input_node_ids.clone(),
                resource: RecoveryResource::CandidateCount,
                limit: self.policy.resources.max_candidates,
                used: self
                    .pending_record_assembly_count
                    .checked_add(group.len())
                    .ok_or(RecoveryError::InvariantFailure)?,
                requested: omitted.len(),
            });
        }
        if group.is_empty() {
            return Ok(());
        }
        self.pending_record_assemblies
            .try_reserve(1)
            .map_err(assemble_allocation_error)?;
        self.pending_record_assembly_count = self
            .pending_record_assembly_count
            .checked_add(group.len())
            .ok_or(RecoveryError::InvariantFailure)?;
        self.pending_record_assemblies.push_back(group);
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn flush_pending_record_assemblies(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        if self.pending_record_assemblies.is_empty() {
            return Ok(false);
        }
        let mut group = self
            .pending_record_assemblies
            .pop_front()
            .ok_or(RecoveryError::InvariantFailure)?;
        let request = group.pop_front().ok_or(RecoveryError::InvariantFailure)?;
        self.pending_record_assembly_count = self
            .pending_record_assembly_count
            .checked_sub(1)
            .ok_or(RecoveryError::InvariantFailure)?;
        if !group.is_empty() {
            self.pending_record_assemblies.push_back(group);
        }
        if let Some(parent_child_pairs) = request.parent_child_pairs {
            self.enqueue_derived_record_batch_now(&parent_child_pairs, &request.schema)?;
        } else if let Some(report_node_id) = request.report_node_id {
            self.enqueue_record_schema_now(
                &request.input_node_ids,
                &request.schema,
                report_node_id,
            )?;
        } else {
            self.enqueue_root_record_batch(&request.input_node_ids, &request.schema)?;
        }
        Ok(true)
    }

    fn enqueue_root_record_batch(
        &mut self,
        node_ids: &[u64],
        schema: &RecordSchema,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::AssembleRecords(schema.clone());
        let result = self
            .coordinator
            .enqueue_nodes(self.case, node_ids, task.clone())?;
        self.record_completion_enqueue(result, &task, node_ids)
    }

    #[cfg(test)]
    pub(in crate::workbench::recovery_executor) fn enqueue_record_schema_from_report(
        &mut self,
        node_ids: &[u64],
        schema: &RecordSchema,
        report_node_id: u64,
    ) -> Result<(), RecoveryExecutionError> {
        self.enqueue_record_schema_now(node_ids, schema, report_node_id)
    }

    pub(in crate::workbench::recovery_executor) fn defer_record_schema_group(
        &mut self,
        requests: Vec<(Vec<u64>, RecordSchema, u64)>,
    ) -> Result<(), RecoveryExecutionError> {
        let mut group = VecDeque::new();
        group
            .try_reserve(requests.len())
            .map_err(assemble_allocation_error)?;
        group.extend(
            requests
                .into_iter()
                .map(
                    |(input_node_ids, schema, report_node_id)| PendingRecordAssembly {
                        input_node_ids,
                        parent_child_pairs: None,
                        schema,
                        report_node_id: Some(report_node_id),
                    },
                ),
        );
        self.defer_record_assembly_group(group)
    }

    fn enqueue_record_schema_now(
        &mut self,
        node_ids: &[u64],
        schema: &RecordSchema,
        report_node_id: u64,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::AssembleRecords(schema.clone());
        let result = self
            .coordinator
            .enqueue_nodes(self.case, node_ids, task.clone())?;
        let candidate_id = enqueue_candidate_id(&result);
        self.record_completion_enqueue(result, &task, node_ids)?;
        let Some(candidate_id) = candidate_id else {
            return Ok(());
        };
        if self
            .record_schema_report_links
            .get(&candidate_id)
            .is_some_and(|receipts| receipts.contains(report_node_id))
        {
            return Ok(());
        }
        if self.record_schema_associations_charged >= self.policy.resources.max_pending_origin_links
        {
            self.omissions.push(RecoveryOmission::ResourceExhausted {
                task,
                input_node_ids: node_ids.to_vec(),
                resource: RecoveryResource::PendingOriginLinks,
                limit: self.policy.resources.max_pending_origin_links,
                used: self.record_schema_associations_charged,
                requested: 1,
            });
            return Ok(());
        }
        let receipts = self
            .record_schema_report_links
            .entry(candidate_id)
            .or_default();
        if receipts
            .try_insert(report_node_id)
            .map_err(assemble_allocation_error)?
        {
            self.record_schema_associations_charged = self
                .record_schema_associations_charged
                .checked_add(1)
                .ok_or_else(|| {
                    RecoveryExecutionError::InvalidPolicy(
                        "record schema association count overflowed".to_owned(),
                    )
                })?;
        }
        let receipt_node_id = self
            .coordinator
            .candidate(candidate_id)
            .and_then(|candidate| match candidate.state() {
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Derived { evidence_node_id },
                    ..
                }
                | RecoveryCandidateState::ContextPending {
                    result: RecoveryResult::Derived { evidence_node_id },
                    ..
                } => Some(*evidence_node_id),
                RecoveryCandidateState::Finished {
                    result: RecoveryResult::Rejected { node_id },
                    ..
                }
                | RecoveryCandidateState::ContextPending {
                    result: RecoveryResult::Rejected { node_id },
                    ..
                } => Some(*node_id),
                _ => None,
            });
        if let Some(receipt_node_id) = receipt_node_id {
            self.link_late_record_schema_reports(candidate_id, receipt_node_id, &task, node_ids)?;
        }
        Ok(())
    }

    fn link_late_record_schema_reports(
        &mut self,
        candidate_id: RecoveryCandidateId,
        receipt_node_id: u64,
        task: &RecoveryTask,
        node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        let report_nodes = self
            .record_schema_report_links
            .get(&candidate_id)
            .map(|links| links.pending_for(receipt_node_id).to_vec())
            .unwrap_or_default();
        if report_nodes.is_empty() {
            return Ok(());
        }
        let linked = self.case_transaction(|case| {
            for report_node_id in &report_nodes {
                add_transaction_edge(
                    case,
                    Edge {
                        from: *report_node_id,
                        to: receipt_node_id,
                        relation: "record_schema_selected_from".to_owned(),
                        status: EvidenceStatus::Unresolved,
                        reason: RECORD_SCHEMA_SELECTED_FROM_REASON.to_owned(),
                    },
                )?;
            }
            Ok(())
        });
        match linked {
            Ok(()) => {
                if let Some(links) = self.record_schema_report_links.get_mut(&candidate_id) {
                    links.mark_linked(receipt_node_id);
                }
                Ok(())
            }
            Err(RecoveryExecutionError::Evidence(EvidenceError::QuotaExceeded {
                field: "edges",
                maximum,
            })) => {
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task: task.clone(),
                    input_node_ids: node_ids.to_vec(),
                    resource: RecoveryResource::EvidenceEdges,
                    limit: maximum,
                    used: self.case.relationship_usage(),
                    requested: report_nodes.len(),
                });
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

fn assemble_allocation_error(source: std::collections::TryReserveError) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::AssembleRecords,
        source: Box::new(source),
    }
}
