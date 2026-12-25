use super::records::PendingRecordAssembly;
use crate::workbench::{
    framing_materialize::FramingSelectionBasis,
    recovery_executor::{
        DERIVED_REASON, Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission,
        RecoveryStage, RecoveryTask, TransformSlot, lineage::DerivedTaskEnqueue,
        policy::task_templates_for_node, records::discovered_record_task_allowed,
    },
};
use l2_workbench::{
    evidence::EvidenceStatus,
    protocol::FramingKind,
    recovery::{EnqueueOutcome, RecoveryError},
};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
enum ChildTaskPolicy {
    Standard,
    TransformCohort,
    DiscoveredRecords,
}

impl Executor<'_> {
    /// Whether the queued task should run before another deferred assembly
    pub(in crate::workbench::recovery_executor) fn next_candidate_precedes_deferred_assembly(
        &self,
    ) -> bool {
        self.coordinator
            .peek_next_id()
            .and_then(|candidate_id| self.coordinator.candidate(candidate_id))
            .is_some_and(|candidate| {
                candidate.completion_priority()
                    || candidate.task() == &RecoveryTask::RecordDiscovery
            })
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_root(
        &mut self,
        node_id: u64,
        kind: &str,
    ) -> Result<(), RecoveryExecutionError> {
        for task in self.tasks_for_node(kind, false) {
            if let RecoveryTask::AssembleRecords(schema) = &task {
                self.defer_record_assembly(PendingRecordAssembly {
                    input_node_ids: vec![node_id],
                    parent_child_pairs: None,
                    schema: schema.clone(),
                    report_node_id: None,
                })?;
                continue;
            }
            let result = self.coordinator.enqueue(self.case, node_id, task.clone())?;
            let candidate_id = enqueue_candidate_id(&result);
            let framing_candidate = match &result {
                EnqueueOutcome::Queued(id)
                | EnqueueOutcome::Merged(id)
                | EnqueueOutcome::MergedNeedsContext(id) => Some(*id),
                EnqueueOutcome::CycleSkipped { .. } | EnqueueOutcome::ResourceExhausted { .. } => {
                    None
                }
            };
            self.record_enqueue(result, &task, &[node_id])?;
            if let (RecoveryTask::TransformDiscovery, Some(candidate_id)) = (&task, candidate_id) {
                self.register_transform_discovery_context(candidate_id, None, node_id)?;
            }
            if let (RecoveryTask::MaterializeFraming(_), Some(candidate_id)) =
                (&task, framing_candidate)
            {
                self.remember_caller_framing_basis(candidate_id);
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_discovered_framing(
        &mut self,
        input_node: u64,
        rule: &FramingKind,
        report_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        self.enqueue_discovered_framing_with(None, input_node, rule, report_node)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_discovered_framing_derived(
        &mut self,
        parent_id: RecoveryCandidateId,
        input_node: u64,
        rule: &FramingKind,
        report_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        self.enqueue_discovered_framing_with(Some(parent_id), input_node, rule, report_node)
    }

    fn enqueue_discovered_framing_with(
        &mut self,
        parent_id: Option<RecoveryCandidateId>,
        input_node: u64,
        rule: &FramingKind,
        report_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::MaterializeFraming(rule.clone());
        let result = match parent_id {
            Some(parent_id) => self.coordinator.enqueue_derived(
                parent_id,
                self.case,
                &[input_node],
                task.clone(),
            )?,
            None => self
                .coordinator
                .enqueue(self.case, input_node, task.clone())?,
        };
        let scheduled_candidate = match &result {
            EnqueueOutcome::Queued(id) => Some((*id, false)),
            EnqueueOutcome::Merged(id) | EnqueueOutcome::MergedNeedsContext(id) => {
                Some((*id, true))
            }
            EnqueueOutcome::CycleSkipped { .. } | EnqueueOutcome::ResourceExhausted { .. } => None,
        };
        self.record_enqueue(result, &task, &[input_node])?;
        if let Some((candidate_id, merged)) = scheduled_candidate {
            self.remember_discovered_framing_basis(candidate_id, report_node, merged)?;
        }
        Ok(())
    }

    fn remember_caller_framing_basis(&mut self, candidate_id: RecoveryCandidateId) {
        match self.framing_selection_bases.entry(candidate_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(FramingSelectionBasis::CallerSupplied {});
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if let FramingSelectionBasis::Discovered { report_node } = *entry.get() {
                    entry.insert(FramingSelectionBasis::CallerAndDiscovered { report_node });
                }
            }
        }
    }

    fn remember_discovered_framing_basis(
        &mut self,
        candidate_id: RecoveryCandidateId,
        report_node: u64,
        merged: bool,
    ) -> Result<(), RecoveryExecutionError> {
        match self.framing_selection_bases.entry(candidate_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                let basis = if merged {
                    FramingSelectionBasis::CallerAndDiscovered { report_node }
                } else {
                    FramingSelectionBasis::Discovered { report_node }
                };
                entry.insert(basis);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => match *entry.get() {
                FramingSelectionBasis::CallerSupplied {} => {
                    entry.insert(FramingSelectionBasis::CallerAndDiscovered { report_node });
                }
                FramingSelectionBasis::Discovered {
                    report_node: retained,
                }
                | FramingSelectionBasis::CallerAndDiscovered {
                    report_node: retained,
                } => {
                    if retained != report_node {
                        return Err(RecoveryError::InvariantFailure.into());
                    }
                }
            },
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_children(
        &mut self,
        parent_id: RecoveryCandidateId,
        children: &[u64],
        include_expansion: bool,
    ) -> Result<(), RecoveryExecutionError> {
        self.enqueue_derived_children_with_policy(
            parent_id,
            children,
            include_expansion,
            ChildTaskPolicy::Standard,
        )
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_children_filtered(
        &mut self,
        parent_id: RecoveryCandidateId,
        children: &[u64],
        include_expansion: bool,
        skip_cohort_tasks: bool,
    ) -> Result<(), RecoveryExecutionError> {
        let policy = if skip_cohort_tasks {
            ChildTaskPolicy::TransformCohort
        } else {
            ChildTaskPolicy::Standard
        };
        self.enqueue_derived_children_with_policy(parent_id, children, include_expansion, policy)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_discovered_record_children(
        &mut self,
        parent_id: RecoveryCandidateId,
        children: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.enqueue_derived_children_with_policy(
            parent_id,
            children,
            false,
            ChildTaskPolicy::DiscoveredRecords,
        )
    }

    fn enqueue_derived_children_with_policy(
        &mut self,
        parent_id: RecoveryCandidateId,
        children: &[u64],
        include_expansion: bool,
        policy: ChildTaskPolicy,
    ) -> Result<(), RecoveryExecutionError> {
        let parent_result = self.derived_result(parent_id)?;
        let mut unique = BTreeSet::new();
        for child_id in children.iter().copied() {
            if !unique.insert(child_id) {
                continue;
            }
            let child = self
                .case
                .node(child_id)
                .ok_or(RecoveryError::UnknownEvidenceNode { node_id: child_id })?;
            let child_kind = child.kind.clone();
            let child_details =
                matches!(policy, ChildTaskPolicy::DiscoveredRecords).then(|| child.details.clone());
            for task in self.tasks_for_node(&child_kind, include_expansion) {
                let allowed = match policy {
                    ChildTaskPolicy::Standard => true,
                    ChildTaskPolicy::TransformCohort => !matches!(
                        task,
                        RecoveryTask::Transform(_) | RecoveryTask::AssembleRecords(_)
                    ),
                    ChildTaskPolicy::DiscoveredRecords => {
                        child_details.as_ref().is_some_and(|details| {
                            discovered_record_task_allowed(&child_kind, details, &task)
                        })
                    }
                };
                if !allowed {
                    continue;
                }
                self.ensure_edge(
                    child_id,
                    parent_result,
                    "derived_from",
                    EvidenceStatus::Observed,
                    DERIVED_REASON,
                )?;
                self.enqueue_derived_task(parent_id, child_id, &task)?;
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_task(
        &mut self,
        parent_id: RecoveryCandidateId,
        child_id: u64,
        task: &RecoveryTask,
    ) -> Result<Option<RecoveryCandidateId>, RecoveryExecutionError> {
        if let RecoveryTask::AssembleRecords(schema) = task {
            self.defer_record_assembly(PendingRecordAssembly {
                input_node_ids: vec![child_id],
                parent_child_pairs: Some(vec![(parent_id, child_id)]),
                schema: schema.clone(),
                report_node_id: None,
            })?;
            return Ok(None);
        }
        match self.enqueue_derived_task_detailed(parent_id, child_id, task)? {
            DerivedTaskEnqueue::Candidate(candidate)
            | DerivedTaskEnqueue::CycleSkipped(candidate) => Ok(Some(candidate)),
            DerivedTaskEnqueue::ResourceExhausted => Ok(None),
        }
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_validated_task(
        &mut self,
        parent_id: RecoveryCandidateId,
        child_id: u64,
        task: &RecoveryTask,
    ) -> Result<Option<RecoveryCandidateId>, RecoveryExecutionError> {
        let result =
            self.coordinator
                .enqueue_validated(parent_id, self.case, &[child_id], task.clone())?;
        let candidate_id = enqueue_candidate_id(&result);
        self.record_completion_enqueue_from_parent(result, parent_id, task, &[child_id])?;
        Ok(candidate_id)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_task_detailed(
        &mut self,
        parent_id: RecoveryCandidateId,
        child_id: u64,
        task: &RecoveryTask,
    ) -> Result<DerivedTaskEnqueue, RecoveryExecutionError> {
        let result =
            self.coordinator
                .enqueue_derived(parent_id, self.case, &[child_id], task.clone())?;
        let outcome = match &result {
            EnqueueOutcome::Queued(id)
            | EnqueueOutcome::Merged(id)
            | EnqueueOutcome::MergedNeedsContext(id) => DerivedTaskEnqueue::Candidate(*id),
            EnqueueOutcome::CycleSkipped { candidate_id } => {
                DerivedTaskEnqueue::CycleSkipped(*candidate_id)
            }
            EnqueueOutcome::ResourceExhausted { .. } => DerivedTaskEnqueue::ResourceExhausted,
        };
        self.record_completion_enqueue_from_parent(result, parent_id, task, &[child_id])?;
        if let (RecoveryTask::TransformDiscovery, DerivedTaskEnqueue::Candidate(candidate)) =
            (task, &outcome)
        {
            self.register_transform_discovery_context(*candidate, Some(parent_id), child_id)?;
        }
        Ok(outcome)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_framed_children(
        &mut self,
        parent_id: RecoveryCandidateId,
        frame_node_ids: &[u64],
        tail_node_id: Option<u64>,
    ) -> Result<(), RecoveryExecutionError> {
        let frame_tasks = if let Some(frame_node_id) = frame_node_ids.first() {
            let frame_kind = self.node_kind(*frame_node_id)?.to_owned();
            self.tasks_for_node(&frame_kind, false)
        } else {
            Vec::new()
        };
        for task in frame_tasks {
            match &task {
                RecoveryTask::Transform(_) => {
                    let mut slots = Vec::new();
                    slots
                        .try_reserve_exact(frame_node_ids.len())
                        .map_err(|source| RecoveryExecutionError::Operational {
                            stage: RecoveryStage::Transform,
                            source: Box::new(source),
                        })?;
                    for input_node_id in frame_node_ids {
                        if let DerivedTaskEnqueue::Candidate(candidate) =
                            self.enqueue_transform_slot(parent_id, *input_node_id, &task)?
                        {
                            slots.push(TransformSlot {
                                parent: parent_id,
                                input_node: *input_node_id,
                                candidate,
                            });
                        }
                    }
                    self.enqueue_transform_cohort(task.clone(), slots);
                }
                RecoveryTask::AssembleRecords(schema) => {
                    let pairs = frame_node_ids
                        .iter()
                        .map(|node_id| (parent_id, *node_id))
                        .collect::<Vec<_>>();
                    self.enqueue_derived_record_batch(&pairs, schema)?;
                }
                other => {
                    for frame_node_id in frame_node_ids {
                        self.enqueue_derived_task(parent_id, *frame_node_id, other)?;
                    }
                }
            }
        }
        if let Some(tail_node_id) = tail_node_id {
            self.enqueue_derived_children(parent_id, &[tail_node_id], false)?;
        }
        Ok(())
    }

    fn tasks_for_node(&self, kind: &str, include_expansion: bool) -> Vec<RecoveryTask> {
        task_templates_for_node(self.plan, kind, include_expansion)
    }

    pub(in crate::workbench::recovery_executor) fn record_enqueue(
        &mut self,
        result: EnqueueOutcome,
        task: &RecoveryTask,
        node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        match result {
            EnqueueOutcome::Queued(id)
            | EnqueueOutcome::Merged(id)
            | EnqueueOutcome::MergedNeedsContext(id) => {
                self.remember_candidate(id)?;
                if matches!(result, EnqueueOutcome::MergedNeedsContext(_)) {
                    self.refresh_late_context(id)?;
                }
            }
            EnqueueOutcome::ResourceExhausted {
                resource,
                limit,
                used,
                requested,
            } => self.omissions.push(RecoveryOmission::ResourceExhausted {
                task: task.clone(),
                input_node_ids: node_ids.to_vec(),
                resource,
                limit,
                used,
                requested,
            }),
            EnqueueOutcome::CycleSkipped { candidate_id } => {
                self.remember_candidate(candidate_id)?;
                self.cycle_skips = self.cycle_skips.saturating_add(1);
                self.refresh_late_context(candidate_id)?;
            }
        }
        Ok(())
    }

    pub(super) fn record_completion_enqueue(
        &mut self,
        result: EnqueueOutcome,
        task: &RecoveryTask,
        node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.record_enqueue(result, task, node_ids)?;
        self.coordinator.prioritize_newly_queued(&result)?;
        Ok(())
    }

    fn record_completion_enqueue_from_parent(
        &mut self,
        result: EnqueueOutcome,
        parent_id: RecoveryCandidateId,
        task: &RecoveryTask,
        node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.record_enqueue(result, task, node_ids)?;
        if is_record_completion_task(task) {
            self.coordinator
                .prioritize_queued_from_parent(&result, parent_id)?;
        }
        Ok(())
    }

    fn remember_candidate(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        if self.snapshot_candidates && self.candidate_index.insert(candidate_id) {
            self.candidate_ids.try_reserve(1).map_err(|error| {
                RecoveryExecutionError::Operational {
                    stage: RecoveryStage::StructuralValidation,
                    source: Box::new(error),
                }
            })?;
            self.candidate_ids.push(candidate_id);
        }
        Ok(())
    }
}

const fn is_record_completion_task(task: &RecoveryTask) -> bool {
    matches!(
        task,
        RecoveryTask::AssembleRecords(_)
            | RecoveryTask::StructuralValidation
            | RecoveryTask::RecursiveExpansion
    )
}

pub(in crate::workbench::recovery_executor) const fn enqueue_candidate_id(
    outcome: &EnqueueOutcome,
) -> Option<RecoveryCandidateId> {
    match outcome {
        EnqueueOutcome::Queued(id)
        | EnqueueOutcome::Merged(id)
        | EnqueueOutcome::MergedNeedsContext(id)
        | EnqueueOutcome::CycleSkipped { candidate_id: id } => Some(*id),
        EnqueueOutcome::ResourceExhausted { .. } => None,
    }
}
