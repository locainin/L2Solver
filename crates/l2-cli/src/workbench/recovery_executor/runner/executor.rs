use super::case_index::{CaseIndex, index_allocation_error};
use crate::workbench::{
    framing_materialize::FramingSelectionBasis,
    recovery_executor::{
        case_input, derived_discovery, diagnostics,
        discovery::{self, TransformDiscoveryState},
        evidence, framing_discovery,
        lineage::TransformCohort,
        model::{
            RecoveryExecutionError, RecoveryExecutionOutcome, RecoveryExecutionPolicy,
            RecoveryOmission, RecoveryPlan, RecoveryResourceSummary,
        },
        record_discovery,
        relational::{RelationalDiscoveryContext, RelationalSampleCollections},
        scheduler,
    },
};
use l2_workbench::{
    evidence::{Case, EvidenceError, EvidenceStatus},
    job::{Counter, Job, JobError, MemoryBudget, MemoryLease, Phase},
    recovery::{
        RecoveryCandidateId, RecoveryCandidateState, RecoveryCoordinator, RecoveryError,
        RecoveryResource, RecoveryResult, RecoveryStage, RecoveryTask,
    },
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

pub(in crate::workbench::recovery_executor) struct Executor<'a> {
    // A skipped live reservation depends on concurrent work and cannot be replayed safely
    pub(in crate::workbench::recovery_executor) memory_limited: bool,
    pub(in crate::workbench::recovery_executor) memory: Option<MemoryBudget>,
    pub(in crate::workbench::recovery_executor) case: &'a mut Case,
    pub(in crate::workbench::recovery_executor) plan: &'a RecoveryPlan,
    pub(in crate::workbench::recovery_executor) policy: RecoveryExecutionPolicy,
    pub(in crate::workbench::recovery_executor) coordinator: RecoveryCoordinator,
    pub(in crate::workbench::recovery_executor) case_index: CaseIndex,
    pub(in crate::workbench::recovery_executor) candidate_ids: Vec<RecoveryCandidateId>,
    pub(in crate::workbench::recovery_executor) candidate_index: HashSet<RecoveryCandidateId>,
    pub(in crate::workbench::recovery_executor) snapshot_candidates: bool,
    pub(in crate::workbench::recovery_executor) job: Option<JobProgress>,
    pub(in crate::workbench::recovery_executor) validated_artifacts: HashSet<String>,
    pub(in crate::workbench::recovery_executor) transform_cohorts: Vec<TransformCohort>,
    pub(in crate::workbench::recovery_executor) transform_cohort_candidates:
        HashSet<RecoveryCandidateId>,
    pub(in crate::workbench::recovery_executor) derived_discovery:
        derived_discovery::DerivedDiscovery,
    pub(in crate::workbench::recovery_executor) transform_discoveries:
        HashMap<RecoveryCandidateId, TransformDiscoveryState>,
    pub(in crate::workbench::recovery_executor) framing_selection_bases:
        HashMap<RecoveryCandidateId, FramingSelectionBasis>,
    pub(in crate::workbench::recovery_executor) framing_discoveries:
        HashMap<RecoveryCandidateId, framing_discovery::FramingDiscoveryContext>,
    pub(in crate::workbench::recovery_executor) record_discoveries:
        HashMap<RecoveryCandidateId, Vec<record_discovery::RecordDiscoveryContext>>,
    pub(in crate::workbench::recovery_executor) record_discovery_context_by_report:
        HashMap<u64, record_discovery::RecordDiscoveryContext>,
    pub(in crate::workbench::recovery_executor) deferred_record_discovery_plan:
        Option<record_discovery::RecordDiscoveryPlan>,
    pub(in crate::workbench::recovery_executor) record_schema_report_links:
        HashMap<RecoveryCandidateId, record_discovery::RecordSchemaReportLinks>,
    pub(in crate::workbench::recovery_executor) record_schema_associations_charged: usize,
    pub(in crate::workbench::recovery_executor) record_phase_work_charged: usize,
    pub(in crate::workbench::recovery_executor) pending_record_assemblies:
        VecDeque<VecDeque<scheduler::PendingRecordAssembly>>,
    pub(in crate::workbench::recovery_executor) pending_record_suffixes:
        VecDeque<record_discovery::PendingRecordSuffix>,
    pub(in crate::workbench::recovery_executor) pending_record_assembly_count: usize,
    pub(in crate::workbench::recovery_executor) prefetched_records:
        VecDeque<super::super::records::PrefetchedRecord>,
    pub(in crate::workbench::recovery_executor) receipt_packers:
        Vec<l2_workbench::evidence::ReceiptPacker>,
    pub(in crate::workbench::recovery_executor) relational_samples: RelationalSampleCollections,
    pub(in crate::workbench::recovery_executor) relational_discoveries:
        HashMap<RecoveryCandidateId, Vec<RelationalDiscoveryContext>>,
    pub(in crate::workbench::recovery_executor) transform_proposal_receipts:
        HashMap<RecoveryCandidateId, discovery::OrderedProposalReceipts>,
    pub(in crate::workbench::recovery_executor) frame_queue: super::super::frame_queue::FrameQueue,
    pub(in crate::workbench::recovery_executor) omissions: Vec<RecoveryOmission>,
    pub(in crate::workbench::recovery_executor) complete_negative_transform_searches: usize,
    pub(in crate::workbench::recovery_executor) cycle_skips: usize,
    // Restored allocations are dropped before their shared admission
    pub(in crate::workbench::recovery_executor) checkpoint_memory: Option<Arc<MemoryLease>>,
    // Family report contexts remain live until the executor is dropped
    pub(in crate::workbench::recovery_executor) family_memory: Vec<MemoryLease>,
}

#[derive(Clone)]
pub(in crate::workbench::recovery_executor) struct JobProgress {
    pub(in crate::workbench::recovery_executor) job: Job,
}

impl JobProgress {
    pub(in crate::workbench::recovery_executor) const fn new(job: Job) -> Self {
        Self { job }
    }

    pub(in crate::workbench::recovery_executor) fn begin_candidate(
        &self,
        task: &RecoveryTask,
    ) -> Result<(), RecoveryExecutionError> {
        self.job.check_cancelled()?;
        let phase = phase_for_task(task);
        self.job
            .record_work(phase, Counter::CandidatesExamined, 1)?;
        match self.job.set_current(phase, task_progress_label(task)) {
            Ok(()) | Err(JobError::PhaseNotInProgress(_)) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn finish_candidate(
        &self,
        candidate_id: RecoveryCandidateId,
        coordinator: &RecoveryCoordinator,
        case: &Case,
        omissions: &[RecoveryOmission],
    ) -> Result<(), RecoveryExecutionError> {
        diagnostics::record_candidate(&self.job, case, coordinator, candidate_id, omissions)?;
        let rejected = coordinator
            .candidate(candidate_id)
            .is_some_and(|candidate| {
                matches!(
                    candidate.state(),
                    RecoveryCandidateState::Finished {
                        result: RecoveryResult::Rejected { .. },
                        ..
                    }
                )
            });
        if rejected {
            self.job.increment(Counter::CandidatesRejected, 1)?;
        }
        Ok(())
    }

    fn increment_count(
        &self,
        counter: Counter,
        count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let count = u64::try_from(count).map_err(|_| RecoveryError::InvariantFailure)?;
        self.job.increment(counter, count)?;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn validated_artifact_committed(
        &self,
    ) -> Result<(), RecoveryExecutionError> {
        self.job.increment(Counter::ValidatedArtifacts, 1)?;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn expanded_members_committed(
        &self,
        member_count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        if member_count == 0 {
            return Ok(());
        }
        self.increment_count(Counter::ExpandedMembers, member_count)
    }

    pub(in crate::workbench::recovery_executor) fn record_input_applications_committed(
        &self,
        input_count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        self.increment_count(Counter::RecordInputApplications, input_count)
    }

    pub(in crate::workbench::recovery_executor) fn parsed_records_committed(
        &self,
        record_count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        if record_count == 0 {
            return Ok(());
        }
        self.increment_count(Counter::Records, record_count)
    }
}

const fn task_progress_label(task: &RecoveryTask) -> &'static str {
    match task {
        RecoveryTask::Transform(_) => "running transform",
        RecoveryTask::TransformDiscovery => "discovering transforms",
        RecoveryTask::FramingDiscovery => "discovering framing",
        RecoveryTask::MaterializeFraming(_) => "materializing frames",
        RecoveryTask::RecordDiscovery => "discovering records",
        RecoveryTask::RelationalTransformDiscovery => "discovering relational transforms",
        RecoveryTask::RelationalTransformDiscoveryIncremental => {
            "extending relational transform search"
        }
        RecoveryTask::AssembleRecords(_) => "assembling records",
        RecoveryTask::EmbeddedDiscovery => "discovering embedded content",
        RecoveryTask::StructuralValidation => "validating structure",
        RecoveryTask::RecursiveExpansion => "expanding validated content",
    }
}

const fn phase_for_task(task: &RecoveryTask) -> Phase {
    match task {
        RecoveryTask::FramingDiscovery
        | RecoveryTask::MaterializeFraming(_)
        | RecoveryTask::RecordDiscovery => Phase::FramingRecordDiscovery,
        RecoveryTask::TransformDiscovery
        | RecoveryTask::RelationalTransformDiscovery
        | RecoveryTask::RelationalTransformDiscoveryIncremental => Phase::TransformDiscovery,
        RecoveryTask::Transform(_)
        | RecoveryTask::AssembleRecords(_)
        | RecoveryTask::EmbeddedDiscovery
        | RecoveryTask::StructuralValidation
        | RecoveryTask::RecursiveExpansion => Phase::AssemblyValidation,
    }
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn check_cancelled(
        &self,
    ) -> Result<(), RecoveryExecutionError> {
        if let Some(progress) = &self.job {
            progress.job.check_cancelled()?;
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn initialize_case_index(
        &mut self,
    ) -> Result<usize, RecoveryExecutionError> {
        self.case_index.initialize(self.case)
    }

    pub(in crate::workbench::recovery_executor) fn refresh_case_index(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        self.case_index.refresh(self.case)
    }

    pub(in crate::workbench::recovery_executor) fn finish_resource_exhausted(
        &mut self,
        candidate_id: RecoveryCandidateId,
        task: RecoveryTask,
        origins: &[u64],
        resource: RecoveryResource,
        (limit, used, requested): (usize, usize, usize),
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions.push(RecoveryOmission::ResourceExhausted {
            task,
            input_node_ids: origins.to_vec(),
            resource,
            limit,
            used,
            requested,
        });
        self.finish(
            candidate_id,
            RecoveryResult::ResourceExhausted {
                resource,
                limit,
                used,
                requested,
            },
        )
    }

    pub(in crate::workbench::recovery_executor) fn finish_case_evidence_quota(
        &mut self,
        candidate_id: RecoveryCandidateId,
        task: RecoveryTask,
        origins: &[u64],
        error: RecoveryExecutionError,
    ) -> Result<(), RecoveryExecutionError> {
        let evidence_error = match &error {
            RecoveryExecutionError::Evidence(evidence_error) => Some(evidence_error),
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::RecursiveExpansion,
                source,
            } => source
                .source()
                .and_then(|cause| cause.downcast_ref::<EvidenceError>()),
            _ => None,
        };
        let Some((resource, limit, used)) = evidence_error
            .and_then(|evidence_error| evidence::case_evidence_quota(self.case, evidence_error))
        else {
            return Err(error);
        };
        self.finish_resource_exhausted(candidate_id, task, origins, resource, (limit, used, 1))
    }

    pub(in crate::workbench::recovery_executor) fn record_phase_work_budget(
        &self,
    ) -> Result<(usize, usize, usize), RecoveryExecutionError> {
        let record_remaining = self
            .policy
            .record_phase_work_limit
            .checked_sub(self.record_phase_work_charged)
            .ok_or(RecoveryError::InvariantFailure)?;
        let global_remaining = self.coordinator.remaining_work_bytes();
        if record_remaining <= global_remaining {
            Ok((
                record_remaining,
                self.policy.record_phase_work_limit,
                self.record_phase_work_charged,
            ))
        } else {
            Ok((
                global_remaining,
                self.policy.resources.max_work_bytes,
                self.coordinator.work_bytes_charged(),
            ))
        }
    }

    pub(in crate::workbench::recovery_executor) fn finish_json_receipt(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        spec: JsonReceiptSpec,
        build_result: impl FnOnce(u64) -> RecoveryResult,
    ) -> Result<(), RecoveryExecutionError> {
        let receipt_bytes = serde_json::to_vec(&spec.details).map_err(|source| {
            case_input::operational(spec.stage, "receipt serialization failed", source)
        })?;
        self.case_transaction_and_finish(candidate_id, |case| {
            let receipt =
                case.add_bytes_node(spec.node_kind, &receipt_bytes, Vec::new(), spec.details)?;
            evidence::add_transaction_links(
                case,
                receipt,
                origins,
                spec.relation,
                spec.status,
                spec.reason,
            )?;
            Ok(((), build_result(receipt)))
        })
    }
}

pub(in crate::workbench::recovery_executor) struct JsonReceiptSpec {
    pub(in crate::workbench::recovery_executor) stage: RecoveryStage,
    pub(in crate::workbench::recovery_executor) node_kind: &'static str,
    pub(in crate::workbench::recovery_executor) details: serde_json::Value,
    pub(in crate::workbench::recovery_executor) relation: &'static str,
    pub(in crate::workbench::recovery_executor) status: EvidenceStatus,
    pub(in crate::workbench::recovery_executor) reason: &'static str,
}

pub(in crate::workbench::recovery_executor) fn finish_executor(
    mut executor: Executor<'_>,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    // A borrowed page can resolve the final pending learning occurrence.
    // Keep its slot stable until no candidate or checkpoint refers to indexes
    executor.omissions.retain(|item| {
        !matches!(
            item,
            RecoveryOmission::RecordDiscoveryLearningSample {
                unsampled_frames: 0,
                ..
            }
        )
    });
    let candidate_count = executor.coordinator.candidate_count();
    #[cfg(test)]
    let candidates = snapshot_candidates(&mut executor)?;
    #[cfg(test)]
    let complete = executor.omissions.is_empty() && executor.case.collection_complete();
    let resources = resource_summary(&executor)?;
    let (stages, task_dispositions) =
        crate::recovery_ledger::StageLedger::capture(executor.coordinator.candidates())
            .map_err(index_allocation_error)?;
    Ok(RecoveryExecutionOutcome {
        memory_limited: executor.memory_limited,
        #[cfg(test)]
        candidates,
        candidate_count,
        stages,
        task_dispositions,
        complete_negative_transform_searches: executor.complete_negative_transform_searches,
        validated_artifact_count: executor.validated_artifacts.len(),
        omissions: executor.omissions,
        cycle_skips: executor.cycle_skips,
        resources,
        #[cfg(test)]
        complete,
        checkpoint_memory: executor.checkpoint_memory,
    })
}

fn remaining_budget(max: usize, used: usize) -> Result<usize, RecoveryExecutionError> {
    Ok(max
        .checked_sub(used)
        .ok_or(RecoveryError::InvariantFailure)?)
}

fn resource_summary(
    executor: &Executor<'_>,
) -> Result<RecoveryResourceSummary, RecoveryExecutionError> {
    let res = &executor.policy.resources;
    let coord = &executor.coordinator;
    let scan = &executor.case_index.scan_ledger;
    let parent_links_retained = coord.parent_links_retained();
    let context_aliases_retained = coord.context_aliases_retained();
    let pending_origin_links_retained = coord.pending_origin_links_retained();
    Ok(RecoveryResourceSummary {
        max_input_bytes: res.max_input_bytes_per_item,
        max_output_bytes: res.max_output_bytes,
        max_work_bytes: res.max_work_bytes,
        work_charged_bytes: coord.work_bytes_charged(),
        work_remaining_bytes: coord.remaining_work_bytes(),
        max_case_index_work_units: scan.maximum(),
        case_index_work_units_charged: scan.charged(),
        case_index_work_units_remaining: scan.remaining()?,
        max_record_phase_work: executor.policy.record_phase_work_limit,
        record_phase_work_charged: executor.record_phase_work_charged,
        record_phase_work_remaining: remaining_budget(
            executor.policy.record_phase_work_limit,
            executor.record_phase_work_charged,
        )?,
        max_candidate_task_identity_bytes: res.max_candidate_task_identity_bytes,
        candidate_task_identity_bytes_charged: coord.candidate_task_identity_bytes_charged(),
        candidate_task_identity_bytes_remaining: coord.remaining_candidate_task_identity_bytes(),
        max_transform_proposal_identity_bytes: res.max_transform_proposal_identity_bytes,
        transform_proposal_identity_bytes_charged: coord
            .transform_proposal_identity_bytes_charged(),
        transform_proposal_identity_bytes_remaining: coord
            .remaining_transform_proposal_identity_bytes(),
        max_transform_proposal_associations: res.max_transform_proposal_associations,
        transform_proposal_associations_charged: coord.transform_proposal_associations_charged(),
        transform_proposal_associations_remaining: coord
            .remaining_transform_proposal_associations(),
        max_parent_links: res.max_parent_links,
        parent_links_retained,
        parent_links_remaining: remaining_budget(res.max_parent_links, parent_links_retained)?,
        max_lineage_work: res.max_lineage_work,
        lineage_work_charged: coord.lineage_work_charged(),
        lineage_work_remaining: coord.remaining_lineage_work(),
        max_context_aliases: res.max_context_aliases,
        context_aliases_retained,
        context_aliases_remaining: remaining_budget(
            res.max_context_aliases,
            context_aliases_retained,
        )?,
        max_pending_origin_links: res.max_pending_origin_links,
        pending_origin_links_retained,
        pending_origin_links_remaining: remaining_budget(
            res.max_pending_origin_links,
            pending_origin_links_retained,
        )?,
        max_depth: res.max_depth,
    })
}

#[cfg(test)]
fn snapshot_candidates(
    executor: &mut Executor<'_>,
) -> Result<Vec<l2_workbench::recovery::RecoveryCandidate>, RecoveryExecutionError> {
    let mut candidates = Vec::new();
    if !executor.snapshot_candidates {
        return Ok(candidates);
    }
    executor.candidate_ids.sort_unstable_by_key(|id| id.index());
    candidates
        .try_reserve_exact(executor.candidate_ids.len())
        .map_err(index_allocation_error)?;
    for candidate_id in &executor.candidate_ids {
        let candidate = executor
            .coordinator
            .candidate(*candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: *candidate_id })?;
        candidates.push(candidate.clone());
    }
    Ok(candidates)
}
