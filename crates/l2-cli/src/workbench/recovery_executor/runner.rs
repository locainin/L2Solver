//! Fixed-point recovery executor runner, progress tracking, and incremental case index

use super::super::framing_materialize::FramingSelectionBasis;
use super::{
    case_index_memory,
    case_scan::{
        CONTENT_ID_BYTES, CaseIndexScanLedger, INDEX_RADIX_PASSES, case_index_scan_bound,
        case_index_suffix_scan_bound,
    },
    checkpoint, derived_discovery, diagnostics,
    discovery::{self, TransformDiscoveryState},
    execution_state, framing_discovery,
    lineage::TransformCohort,
    model::{
        RecoveryDiscoveryStatus, RecoveryExecutionError, RecoveryExecutionOutcome,
        RecoveryExecutionPolicy, RecoveryOmission, RecoveryPlan, RecoveryResourceSummary,
        RecoveryRunSummary,
    },
    policy::{policy_for_profile, resolve_policy, source_priority},
    record_discovery,
    relational::{self, RelationalDiscoveryContext, RelationalSampleCollections},
    resume::RecoveryResume,
    scheduler,
};
#[cfg(test)]
use super::{evidence, policy};
use crate::arguments::RecoveryProfile;
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    job::{Counter, Job, JobError, MemoryBudget, Phase},
    recovery::{
        RecoveryCandidateId, RecoveryCoordinator, RecoveryError, RecoveryStage, RecoveryTask,
    },
};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    sync::Arc,
};

pub(super) const DERIVED_REASON: &str = "The selected operation retained these exact output bytes and its receipt records the input and parameters";
pub(super) const RESULT_REASON: &str =
    "This retained evidence node records the completed operation for its exact input origins";
pub(super) const CONTEXT_REASON: &str =
    "This retained evidence node supports the completed task for these exact input bytes";
pub(super) const RECORD_SCHEMA_SELECTED_FROM_REASON: &str =
    "This strict schema survived discovery for this exact session and framing cohort";
pub(super) const PROPOSED_BY_REASON: &str =
    "This canonical transform receipt was scheduled from a syntax-gated proposal report";

/// Run the empty exact plan used by top-level export
#[cfg(test)]
pub fn recover_case(case: &mut Case) -> Result<RecoveryRunSummary, RecoveryExecutionError> {
    recover_case_with_job(
        case,
        RecoveryProfile::Normal,
        policy::DEFAULT_MEMORY_LIMIT_BYTES as u64,
        None,
        None,
        None,
    )
}

/// Run default recovery with a bounded profile, memory allowance, and optional progress job
pub fn recover_case_with_job(
    case: &mut Case,
    profile: RecoveryProfile,
    memory_limit_bytes: u64,
    job: Option<&Job>,
    memory: Option<&MemoryBudget>,
    resume: Option<&mut RecoveryResume<'_>>,
) -> Result<RecoveryRunSummary, RecoveryExecutionError> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    let policy = policy_for_profile(case, profile, memory_limit_bytes)?;
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let progress = job.cloned().map(JobProgress::new);
    let outcome = execute_internal(
        case,
        &plan,
        &policy,
        false,
        progress.as_ref(),
        memory,
        resume,
    )?;
    Ok(RecoveryRunSummary {
        case_evidence_collection_complete: case.collection_complete(),
        discovery: RecoveryDiscoveryStatus {
            input_coverage_complete: discovery_input_coverage_complete(&outcome.omissions),
            search_exhaustive_within_plan: search_exhaustive_within_plan(&outcome.omissions),
            report_details_complete: report_details_complete(&outcome.omissions),
        },
        omissions: outcome.omissions,
        candidate_count: outcome.candidate_count,
        complete_negative_transform_searches: outcome.complete_negative_transform_searches,
        validated_artifact_count: outcome.validated_artifact_count,
        cycle_skips: outcome.cycle_skips,
        resources: outcome.resources,
        _checkpoint_memory: outcome.checkpoint_memory,
    })
}

const fn is_report_retention_resource(resource: l2_workbench::recovery::RecoveryResource) -> bool {
    use l2_workbench::recovery::RecoveryResource;
    matches!(
        resource,
        RecoveryResource::OutputBytes
            | RecoveryResource::EvidenceNodes
            | RecoveryResource::EvidenceEdges
            | RecoveryResource::EvidenceBlobs
            | RecoveryResource::EvidenceBlobBytes
            | RecoveryResource::EvidenceTotalDetailsBytes
            | RecoveryResource::EvidenceSourceRanges
            | RecoveryResource::EvidenceLimitations
    )
}

pub(super) fn discovery_input_coverage_complete(omissions: &[RecoveryOmission]) -> bool {
    omissions.iter().all(|omission| match omission {
        RecoveryOmission::RelationalIncrementalMetadata { .. }
        | RecoveryOmission::XorMessageOmission { .. } => false,
        RecoveryOmission::XorSearchLimit {
            sample_truncated, ..
        } => !sample_truncated,
        RecoveryOmission::RelationalTransformAnalysis {
            input_coverage_complete,
            ..
        } => *input_coverage_complete,
        RecoveryOmission::FramingDiscoveryInputs { omitted_runs, .. } => *omitted_runs == 0,
        RecoveryOmission::RecordDiscoveryInputs { omitted_frames, .. } => *omitted_frames == 0,
        RecoveryOmission::ResourceExhausted {
            task:
                RecoveryTask::FramingDiscovery
                | RecoveryTask::RecordDiscovery
                | RecoveryTask::RelationalTransformDiscovery
                | RecoveryTask::RelationalTransformDiscoveryIncremental,
            resource,
            ..
        } => is_report_retention_resource(*resource),
        _ => true,
    })
}

pub(super) fn search_exhaustive_within_plan(omissions: &[RecoveryOmission]) -> bool {
    omissions.iter().all(|omission| match omission {
        RecoveryOmission::TransformDiscoveryAnalysis {
            omitted_candidates, ..
        } => *omitted_candidates == 0,
        RecoveryOmission::RecordDiscoveryLearningSample { .. }
        | RecoveryOmission::XorSearchLimit { .. }
        | RecoveryOmission::XorMessageOmission { .. }
        | RecoveryOmission::RelationalIncrementalMetadata { .. }
        | RecoveryOmission::TransformProposalAssociations { .. }
        | RecoveryOmission::RelationalTransformAnalysis {
            search_exhaustive_within_plan: false,
            ..
        }
        | RecoveryOmission::StageWorkLimit {
            task: RecoveryTask::TransformDiscovery,
            ..
        } => false,
        RecoveryOmission::FramingDiscoveryAnalysis {
            search_exhaustive_within_plan,
            ..
        }
        | RecoveryOmission::RecordDiscoveryAnalysis {
            search_exhaustive_within_plan,
            ..
        } => *search_exhaustive_within_plan,
        RecoveryOmission::ResourceExhausted {
            task:
                RecoveryTask::TransformDiscovery
                | RecoveryTask::FramingDiscovery
                | RecoveryTask::RecordDiscovery
                | RecoveryTask::RelationalTransformDiscovery
                | RecoveryTask::RelationalTransformDiscoveryIncremental,
            resource,
            ..
        } => is_report_retention_resource(*resource),
        _ => true,
    })
}

pub(super) fn report_details_complete(omissions: &[RecoveryOmission]) -> bool {
    omissions.iter().all(|omission| match omission {
        RecoveryOmission::TransformDiscoveryAnalysis {
            omitted_reports, ..
        } => *omitted_reports == 0,
        RecoveryOmission::RelationalTransformAnalysis {
            report_details_complete,
            ..
        }
        | RecoveryOmission::FramingDiscoveryAnalysis {
            report_details_complete,
            ..
        }
        | RecoveryOmission::RecordDiscoveryAnalysis {
            report_details_complete,
            ..
        } => *report_details_complete,
        RecoveryOmission::RelationalIncrementalMetadata { .. }
        | RecoveryOmission::XorMessageOmission { .. }
        | RecoveryOmission::FramingDiscoveryReportDetails { .. }
        | RecoveryOmission::RecordDiscoveryReportDetails { .. } => false,
        RecoveryOmission::ResourceExhausted {
            task:
                RecoveryTask::TransformDiscovery
                | RecoveryTask::FramingDiscovery
                | RecoveryTask::RecordDiscovery
                | RecoveryTask::RelationalTransformDiscovery
                | RecoveryTask::RelationalTransformDiscoveryIncremental,
            resource,
            ..
        } => !is_report_retention_resource(*resource),
        _ => true,
    })
}

/// Execute exact plan operations over all retained compatible sources and their outputs
///
/// No file or directory is published here; validated nodes remain in the Case for later
/// publication while the outcome summarizes the recovery pass
#[cfg(test)]
pub(super) fn execute(
    case: &mut Case,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    execute_internal(case, plan, policy, true, None, None, None)
}

pub(super) fn execute_internal(
    case: &mut Case,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    snapshot_candidates: bool,
    job: Option<&JobProgress>,
    memory: Option<&MemoryBudget>,
    mut resume: Option<&mut RecoveryResume<'_>>,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    let policy = resolve_policy(policy.clone())?;
    let session_memory = prepare_resume(case, resume.as_deref_mut(), job, memory)?;
    // An optional resume session supplies the ledger for every restored allocation
    let memory = session_memory.as_ref().or(memory);
    if let Some(active) = resume.as_deref_mut() {
        match active.load() {
            Ok(Some(mut loaded)) => {
                match checkpoint::read(
                    &mut loaded.case,
                    plan,
                    &policy,
                    &loaded.state,
                    active.executor_limit(),
                    memory,
                ) {
                    Ok((mut executor, mut cursor)) => {
                        let prior_work = job
                            .map(|progress| progress.job.work_snapshot())
                            .transpose()?;
                        match RecoveryResume::restore_work(
                            job.map(|progress| &progress.job),
                            loaded.work,
                        ) {
                            Ok(()) => {
                                drop(loaded.state);
                                drop(loaded.state_memory);
                                executor.job = job.cloned();
                                if let Some(progress) = &executor.job {
                                    progress.job.increment(Counter::CacheHits, 1)?;
                                }
                                cursor.restoration_pending = cursor.active_relational.is_some();
                                match execute_cursor(&mut executor, &mut cursor, Some(active)) {
                                    Ok(()) => {
                                        let outcome = finish_executor(executor)?;
                                        // Restoration is isolated until all saved state has been accepted
                                        *case = loaded.case;
                                        return Ok(outcome);
                                    }
                                    Err(error) if cursor.restoration_pending => {
                                        executor.check_cancelled()?;
                                        drop(executor);
                                        let error = match error {
                                            RecoveryExecutionError::Job(_)
                                            | RecoveryExecutionError::Operational { .. }
                                            | RecoveryExecutionError::Coordinator(
                                                RecoveryError::InvalidCheckpoint
                                                | RecoveryError::AllocationFailed,
                                            ) => error,
                                            other => RecoveryExecutionError::Operational {
                                                stage: RecoveryStage::TransformDiscovery,
                                                source: Box::new(other),
                                            },
                                        };
                                        active.invalid(error, job.map(|progress| &progress.job))?;
                                        RecoveryResume::restore_work(
                                            job.map(|progress| &progress.job),
                                            prior_work,
                                        )?;
                                    }
                                    Err(error) => return Err(error),
                                }
                            }
                            Err(error) => {
                                active.invalid(error, job.map(|progress| &progress.job))?;
                            }
                        }
                    }
                    Err(error) => active.invalid(error, job.map(|progress| &progress.job))?,
                }
            }
            Ok(None) => {}
            Err(error) => active.invalid(error, job.map(|progress| &progress.job))?,
        }
    }
    let mut executor = new_executor(case, plan, policy, snapshot_candidates, job, memory)?;
    let mut cursor = execution_state::SchedulerCursor::default();
    execute_cursor(&mut executor, &mut cursor, resume)?;
    finish_executor(executor)
}

fn prepare_resume(
    case: &mut Case,
    active: Option<&mut RecoveryResume<'_>>,
    job: Option<&JobProgress>,
    memory: Option<&MemoryBudget>,
) -> Result<Option<MemoryBudget>, RecoveryExecutionError> {
    let Some(active) = active else {
        return Ok(None);
    };
    active.prepare(case)?;
    let session = active.session_memory();
    let supplied_job = job.and_then(|progress| progress.job.memory_budget());
    if memory.is_some_and(|budget| !budget.same_ledger(&session))
        || supplied_job.is_some_and(|budget| !budget.same_ledger(&session))
    {
        return Err(RecoveryExecutionError::Operational {
            stage: RecoveryStage::TransformDiscovery,
            source: Box::new(l2_workbench::job::MemoryError::IncompatibleWorkingSet),
        });
    }
    Ok(Some(session))
}

pub(super) fn new_executor<'case>(
    case: &'case mut Case,
    plan: &'case RecoveryPlan,
    policy: RecoveryExecutionPolicy,
    snapshot_candidates: bool,
    job: Option<&JobProgress>,
    memory: Option<&MemoryBudget>,
) -> Result<Executor<'case>, RecoveryExecutionError> {
    let resources = policy.resources;
    let case_index_ledger = CaseIndexScanLedger::new()?;
    Ok(Executor {
        memory: memory.cloned(),
        checkpoint_memory: None,
        case,
        plan,
        policy,
        coordinator: RecoveryCoordinator::new(resources),
        case_index: CaseIndex::with_memory(case_index_ledger, memory)?,
        candidate_ids: Vec::new(),
        candidate_index: HashSet::new(),
        snapshot_candidates,
        job: job.cloned(),
        validated_artifacts: HashSet::new(),
        transform_cohorts: Vec::new(),
        transform_cohort_candidates: HashSet::new(),
        derived_discovery: derived_discovery::DerivedDiscovery::default(),
        transform_discoveries: HashMap::new(),
        framing_selection_bases: HashMap::new(),
        framing_discoveries: HashMap::new(),
        record_discoveries: HashMap::new(),
        record_discovery_context_by_report: HashMap::new(),
        deferred_record_discovery_plan: None,
        record_schema_report_links: HashMap::new(),
        record_schema_associations_charged: 0,
        record_phase_work_charged: 0,
        pending_record_assemblies: VecDeque::new(),
        pending_record_suffixes: VecDeque::new(),
        pending_record_assembly_count: 0,
        relational_samples: RelationalSampleCollections::default(),
        relational_discoveries: HashMap::new(),
        transform_proposal_receipts: HashMap::new(),
        omissions: Vec::new(),
        complete_negative_transform_searches: 0,
        cycle_skips: 0,
        family_memory: Vec::new(),
    })
}

#[cfg(test)]
pub(super) fn execute_executor(executor: &mut Executor<'_>) -> Result<(), RecoveryExecutionError> {
    let mut cursor = execution_state::SchedulerCursor::default();
    execute_cursor(executor, &mut cursor, None)
}

pub(super) fn execute_cursor(
    executor: &mut Executor<'_>,
    cursor: &mut execution_state::SchedulerCursor,
    mut resume: Option<&mut RecoveryResume<'_>>,
) -> Result<(), RecoveryExecutionError> {
    loop {
        if let Err(error) = executor.check_cancelled() {
            if let Some(active) = resume
                .as_deref_mut()
                .filter(|_| cursor.begun_relational.is_none())
            {
                // No operation has begun, so the prior committed boundary is still safe
                let _ = active.save_at_cancel_boundary(executor, cursor);
            }
            return Err(error);
        }
        if !execution_state::step_with_resume(executor, cursor, resume.as_deref_mut())? {
            break;
        }
        if let Some(active) = resume.as_deref_mut().filter(|active| active.due()) {
            active.save_or_fallback(executor, cursor)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn drain_candidate_frontier(
    executor: &mut Executor<'_>,
    evidence_stop: &mut Option<evidence::CaseEvidenceStop>,
    evidence_stop_reported: &mut bool,
) -> Result<(), RecoveryExecutionError> {
    while execution_state::frontier_step(executor, evidence_stop, evidence_stop_reported)? {}
    Ok(())
}

pub(super) fn record_candidate_progress(
    executor: &Executor<'_>,
    candidate_id: RecoveryCandidateId,
    omission_start: usize,
) -> Result<(), RecoveryExecutionError> {
    if let Some(progress) = &executor.job {
        let omissions = executor
            .omissions
            .get(omission_start..)
            .ok_or(RecoveryError::InvariantFailure)?;
        progress.finish_candidate(
            candidate_id,
            &executor.coordinator,
            executor.case,
            omissions,
        )?;
    }
    Ok(())
}

pub(super) fn finish_executor(
    executor: Executor<'_>,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    #[cfg(test)]
    let mut executor = executor;
    let candidate_count = executor.coordinator.candidate_count();
    #[cfg(test)]
    let candidates = snapshot_candidates(&mut executor)?;
    #[cfg(test)]
    let complete = executor.omissions.is_empty() && executor.case.collection_complete();
    let resources = resource_summary(&executor)?;
    Ok(RecoveryExecutionOutcome {
        #[cfg(test)]
        candidates,
        candidate_count,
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

pub(super) struct Executor<'a> {
    pub(super) memory: Option<MemoryBudget>,
    pub(super) case: &'a mut Case,
    pub(super) plan: &'a RecoveryPlan,
    pub(super) policy: RecoveryExecutionPolicy,
    pub(super) coordinator: RecoveryCoordinator,
    pub(super) case_index: CaseIndex,
    pub(super) candidate_ids: Vec<RecoveryCandidateId>,
    pub(super) candidate_index: HashSet<RecoveryCandidateId>,
    pub(super) snapshot_candidates: bool,
    pub(super) job: Option<JobProgress>,
    pub(super) validated_artifacts: HashSet<String>,
    pub(super) transform_cohorts: Vec<TransformCohort>,
    pub(super) transform_cohort_candidates: HashSet<RecoveryCandidateId>,
    pub(super) derived_discovery: derived_discovery::DerivedDiscovery,
    pub(super) transform_discoveries: HashMap<RecoveryCandidateId, TransformDiscoveryState>,
    pub(super) framing_selection_bases: HashMap<RecoveryCandidateId, FramingSelectionBasis>,
    pub(super) framing_discoveries:
        HashMap<RecoveryCandidateId, framing_discovery::FramingDiscoveryContext>,
    pub(super) record_discoveries:
        HashMap<RecoveryCandidateId, Vec<record_discovery::RecordDiscoveryContext>>,
    pub(super) record_discovery_context_by_report:
        HashMap<u64, record_discovery::RecordDiscoveryContext>,
    pub(super) deferred_record_discovery_plan: Option<record_discovery::RecordDiscoveryPlan>,
    pub(super) record_schema_report_links:
        HashMap<RecoveryCandidateId, record_discovery::RecordSchemaReportLinks>,
    pub(super) record_schema_associations_charged: usize,
    pub(super) record_phase_work_charged: usize,
    pub(super) pending_record_assemblies: VecDeque<VecDeque<scheduler::PendingRecordAssembly>>,
    pub(super) pending_record_suffixes: VecDeque<record_discovery::PendingRecordSuffix>,
    pub(super) pending_record_assembly_count: usize,
    pub(super) relational_samples: RelationalSampleCollections,
    pub(super) relational_discoveries:
        HashMap<RecoveryCandidateId, Vec<RelationalDiscoveryContext>>,
    pub(super) transform_proposal_receipts:
        HashMap<RecoveryCandidateId, discovery::OrderedProposalReceipts>,
    pub(super) omissions: Vec<RecoveryOmission>,
    pub(super) complete_negative_transform_searches: usize,
    pub(super) cycle_skips: usize,
    // Restored allocations are dropped before their shared admission
    pub(super) checkpoint_memory: Option<Arc<l2_workbench::job::MemoryLease>>,
    // Family report contexts remain live until the executor is dropped
    pub(super) family_memory: Vec<l2_workbench::job::MemoryLease>,
}

#[derive(Clone)]
pub(super) struct JobProgress {
    pub(super) job: Job,
}

impl JobProgress {
    pub(super) const fn new(job: Job) -> Self {
        Self { job }
    }

    pub(super) fn begin_candidate(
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

    pub(super) fn finish_candidate(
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
                    l2_workbench::recovery::RecoveryCandidateState::Finished {
                        result: l2_workbench::recovery::RecoveryResult::Rejected { .. },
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

    pub(super) fn validated_artifact_committed(&self) -> Result<(), RecoveryExecutionError> {
        self.job.increment(Counter::ValidatedArtifacts, 1)?;
        Ok(())
    }

    pub(super) fn expanded_members_committed(
        &self,
        member_count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        if member_count == 0 {
            return Ok(());
        }
        self.increment_count(Counter::ExpandedMembers, member_count)
    }

    pub(super) fn record_input_applications_committed(
        &self,
        input_count: usize,
    ) -> Result<(), RecoveryExecutionError> {
        self.increment_count(Counter::RecordInputApplications, input_count)
    }

    pub(super) fn parsed_records_committed(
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
    pub(super) fn check_cancelled(&self) -> Result<(), RecoveryExecutionError> {
        if let Some(progress) = &self.job {
            progress.job.check_cancelled()?;
        }
        Ok(())
    }

    pub(super) fn initialize_case_index(
        &mut self,
    ) -> Result<Vec<(u64, String)>, RecoveryExecutionError> {
        self.case_index.initialize(self.case)
    }

    pub(super) fn refresh_case_index(&mut self) -> Result<(), RecoveryExecutionError> {
        self.case_index.refresh(self.case)
    }

    pub(super) fn finish_resource_exhausted(
        &mut self,
        candidate_id: RecoveryCandidateId,
        task: RecoveryTask,
        origins: &[u64],
        resource: l2_workbench::recovery::RecoveryResource,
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
            l2_workbench::recovery::RecoveryResult::ResourceExhausted {
                resource,
                limit,
                used,
                requested,
            },
        )
    }

    pub(super) fn finish_case_evidence_quota(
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
                .and_then(|cause| cause.downcast_ref::<l2_workbench::evidence::EvidenceError>()),
            _ => None,
        };
        let Some((resource, limit, used)) = evidence_error.and_then(|evidence_error| {
            super::evidence::case_evidence_quota(self.case, evidence_error)
        }) else {
            return Err(error);
        };
        self.finish_resource_exhausted(candidate_id, task, origins, resource, (limit, used, 1))
    }

    pub(super) fn record_phase_work_budget(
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

    pub(super) fn finish_json_receipt(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        spec: JsonReceiptSpec,
        build_result: impl FnOnce(u64) -> l2_workbench::recovery::RecoveryResult,
    ) -> Result<(), RecoveryExecutionError> {
        let receipt_bytes = serde_json::to_vec(&spec.details).map_err(|source| {
            super::case_input::operational(spec.stage, "receipt serialization failed", source)
        })?;
        self.case_transaction_and_finish(candidate_id, |case| {
            let receipt =
                case.add_bytes_node(spec.node_kind, &receipt_bytes, Vec::new(), spec.details)?;
            super::evidence::add_transaction_links(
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

pub(super) struct JsonReceiptSpec {
    pub(super) stage: RecoveryStage,
    pub(super) node_kind: &'static str,
    pub(super) details: serde_json::Value,
    pub(super) relation: &'static str,
    pub(super) status: EvidenceStatus,
    pub(super) reason: &'static str,
}

pub(super) type ContextualDecodingViewKey = ([u8; 32], u64, u64);

pub(super) fn contextual_view_key(
    blob_id: &str,
    receipt_node: u64,
    input_node: u64,
) -> Result<ContextualDecodingViewKey, RecoveryExecutionError> {
    let digest = blob_id
        .strip_prefix("sha256:")
        .and_then(l2_workbench::parse_sha256_digest)
        .ok_or(RecoveryError::InvariantFailure)?;
    Ok((digest, receipt_node, input_node))
}

#[derive(Default)]
pub(super) struct CaseIndex {
    pub(super) decoding_outputs: HashMap<u64, u64>,
    pub(super) contextual_decoding_views: HashMap<ContextualDecodingViewKey, u64>,
    pub(super) validated_ranges_by_receipt: HashMap<u64, BTreeSet<u64>>,
    pub(super) has_relational_frames: bool,
    pub(super) node_count: usize,
    pub(super) edge_count: usize,
    pub(super) scan_ledger: CaseIndexScanLedger,
    // Drop all index allocations before releasing their shared admission
    pub(super) memory: Option<l2_workbench::job::MemoryLease>,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CaseIndexCursor {
    pub(super) node_count: usize,
    pub(super) edge_count: usize,
    pub(super) scan_ledger: CaseIndexScanLedger,
}

impl CaseIndex {
    pub(super) const fn checkpoint_cursor(&self) -> CaseIndexCursor {
        CaseIndexCursor {
            node_count: self.node_count,
            edge_count: self.edge_count,
            scan_ledger: self.scan_ledger,
        }
    }

    pub(super) fn restore_from_checkpoint(
        case: &Case,
        cursor: CaseIndexCursor,
        memory: Option<&MemoryBudget>,
    ) -> Result<Self, RecoveryExecutionError> {
        if cursor.node_count > case.nodes().len()
            || cursor.edge_count > case.edges().len()
            || !cursor.scan_ledger.is_valid_checkpoint()?
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let mut index = Self::with_memory(cursor.scan_ledger, memory)?;
        index.index_new_nodes(case, false, &mut Vec::new(), cursor.node_count)?;
        index.index_new_edges(case, cursor.edge_count)?;
        index.node_count = cursor.node_count;
        index.edge_count = cursor.edge_count;
        Ok(index)
    }

    #[cfg(test)]
    pub(super) fn with_ledger(scan_ledger: CaseIndexScanLedger) -> Self {
        Self {
            scan_ledger,
            ..Self::default()
        }
    }

    pub(super) fn with_memory(
        scan_ledger: CaseIndexScanLedger,
        memory: Option<&MemoryBudget>,
    ) -> Result<Self, RecoveryExecutionError> {
        Ok(Self {
            scan_ledger,
            memory: case_index_memory::new(memory)?,
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub(super) fn new(case: &Case) -> Result<Self, RecoveryExecutionError> {
        let mut index = Self::with_ledger(CaseIndexScanLedger::new()?);
        index.initialize(case)?;
        Ok(index)
    }

    pub(super) fn initialize(
        &mut self,
        case: &Case,
    ) -> Result<Vec<(u64, String)>, RecoveryExecutionError> {
        let scan_bound = case_index_scan_bound(case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let (actual_work, seeds) = self.refresh_inner(case, true)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)?;
        Ok(seeds)
    }

    pub(super) fn refresh(&mut self, case: &Case) -> Result<(), RecoveryExecutionError> {
        let scan_bound = case_index_suffix_scan_bound(self.node_count, self.edge_count, case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let (actual_work, _) = self.refresh_inner(case, false)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)
    }

    pub(super) fn validated_range_inputs(&self, validation_node_id: u64) -> Option<&BTreeSet<u64>> {
        self.validated_ranges_by_receipt.get(&validation_node_id)
    }

    fn refresh_inner(
        &mut self,
        case: &Case,
        collect_seeds: bool,
    ) -> Result<(usize, Vec<(u64, String)>), RecoveryExecutionError> {
        if self.node_count > case.nodes().len() || self.edge_count > case.edges().len() {
            return Err(RecoveryError::InvariantFailure.into());
        }

        let mut seeds = Vec::new();
        if collect_seeds {
            seeds
                .try_reserve_exact(case.nodes().len())
                .map_err(index_allocation_error)?;
        }
        let mut work = self.index_new_nodes(case, collect_seeds, &mut seeds, case.nodes().len())?;
        work = work
            .checked_add(self.index_new_edges(case, case.edges().len())?)
            .ok_or(RecoveryError::InvariantFailure)?;

        self.node_count = case.nodes().len();
        self.edge_count = case.edges().len();
        let roots = if collect_seeds {
            let (roots, sort_work) = sort_root_seeds(&seeds)?;
            work = work
                .checked_add(sort_work)
                .ok_or(RecoveryError::InvariantFailure)?;
            roots
        } else {
            Vec::new()
        };
        Ok((work, roots))
    }

    fn index_new_nodes<'case>(
        &mut self,
        case: &'case Case,
        collect_seeds: bool,
        seeds: &mut Vec<RootSeed<'case>>,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        for node in case.nodes().iter().take(end).skip(self.node_count) {
            // Cache this marker while visiting new nodes, before validation needs lineage
            self.has_relational_frames |= node.kind == relational::DECODED_FRAME_KIND;
            work = work
                .checked_add(std::mem::size_of::<u64>())
                .and_then(|total| total.checked_add(std::mem::size_of::<usize>()))
                .and_then(|total| total.checked_add(node.kind.len()))
                .and_then(|total| total.checked_add(node.blob.as_deref().map_or(0, str::len)))
                .ok_or(RecoveryError::InvariantFailure)?;
            if node.kind == "decoding_output"
                && let (Some(blob_id), Some(receipt_node), Some(input_node)) = (
                    node.blob.as_ref(),
                    node.details
                        .get("shared_transform_receipt")
                        .and_then(serde_json::Value::as_u64),
                    node.details
                        .get("source_input_node")
                        .and_then(serde_json::Value::as_u64),
                )
            {
                work = work
                    .checked_add(blob_id.len())
                    .and_then(|total| total.checked_add(2 * std::mem::size_of::<u64>()))
                    .ok_or(RecoveryError::InvariantFailure)?;
                let key = contextual_view_key(blob_id, receipt_node, input_node)?;
                if !self.contextual_decoding_views.contains_key(&key) {
                    case_index_memory::contextual_view(&mut self.memory)?;
                    self.contextual_decoding_views
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                    self.contextual_decoding_views.insert(key, node.id);
                }
            }
            if collect_seeds
                && let (Some(priority), Some(blob_id)) =
                    (source_priority(&node.kind), node.blob.as_deref())
            {
                seeds.try_reserve(1).map_err(index_allocation_error)?;
                work = work
                    .checked_add(2)
                    .and_then(|total| total.checked_add(std::mem::size_of::<u64>()))
                    .and_then(|total| total.checked_add(node.kind.len()))
                    .and_then(|total| total.checked_add(blob_id.len()))
                    .ok_or(RecoveryError::InvariantFailure)?;
                seeds.push(RootSeed {
                    priority,
                    node_id: node.id,
                    kind: node.kind.as_str(),
                    blob_id,
                });
            }
        }
        Ok(work)
    }

    fn index_new_edges(
        &mut self,
        case: &Case,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        for edge in case.edges().iter().take(end).skip(self.edge_count) {
            work = work
                .checked_add(edge.relation.len())
                .and_then(|total| total.checked_add(edge.reason.len()))
                .and_then(|total| total.checked_add(17))
                .ok_or(RecoveryError::InvariantFailure)?;
            if edge.relation == "produced"
                && let Some(target) = case.node(edge.to)
            {
                work = work
                    .checked_add(target.kind.len())
                    .ok_or(RecoveryError::InvariantFailure)?;
                if target.kind == "decoding_output"
                    && !self.decoding_outputs.contains_key(&edge.from)
                {
                    case_index_memory::decoding_output(&mut self.memory)?;
                    self.decoding_outputs
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                    self.decoding_outputs.insert(edge.from, edge.to);
                }
            }
            if edge.relation == "validated_range"
                && edge.status == EvidenceStatus::Observed
                && !self
                    .validated_ranges_by_receipt
                    .get(&edge.to)
                    .is_some_and(|inputs| inputs.contains(&edge.from))
            {
                let new_receipt = !self.validated_ranges_by_receipt.contains_key(&edge.to);
                case_index_memory::validated_range(&mut self.memory, new_receipt)?;
                if new_receipt {
                    self.validated_ranges_by_receipt
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                }
                let inputs = self.validated_ranges_by_receipt.entry(edge.to).or_default();
                inputs.insert(edge.from);
                let map_entry_bytes = if inputs.len() == 1 {
                    2 * std::mem::size_of::<u64>()
                } else {
                    std::mem::size_of::<u64>()
                };
                work = work
                    .checked_add(map_entry_bytes)
                    .ok_or(RecoveryError::InvariantFailure)?;
            }
        }
        Ok(work)
    }
}

pub(super) fn index_allocation_error(
    source: std::collections::TryReserveError,
) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::StructuralValidation,
        source: Box::new(source),
    }
}

struct RootSeed<'case> {
    priority: (u8, u8),
    node_id: u64,
    kind: &'case str,
    blob_id: &'case str,
}

fn sort_root_seeds(
    seeds: &[RootSeed<'_>],
) -> Result<(Vec<(u64, String)>, usize), RecoveryExecutionError> {
    if seeds.len() <= 1 {
        return collect_root_seed_order(seeds, 0..seeds.len(), 0);
    }

    let mut order = Vec::new();
    order
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    order.extend(0..seeds.len());
    // Small root sets avoid 81 radix passes and 256-entry bucket scans
    if seeds.len() <= 64 {
        let mut comparisons = 0_usize;
        order.sort_unstable_by(|left, right| {
            comparisons = comparisons.saturating_add(1);
            let left = seeds.get(*left);
            let right = seeds.get(*right);
            match (left, right) {
                (Some(left), Some(right)) => left
                    .priority
                    .cmp(&right.priority)
                    .then_with(|| left.blob_id.cmp(right.blob_id))
                    .then_with(|| left.node_id.cmp(&right.node_id)),
                _ => std::cmp::Ordering::Equal,
            }
        });
        return collect_root_seed_order(seeds, order, comparisons);
    }
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    scratch.resize(seeds.len(), 0_usize);
    let mut work = 0_usize;
    let skip_sha256_prefix = seeds
        .iter()
        .all(|seed| seed.blob_id.as_bytes().starts_with(b"sha256:"));
    for pass in 0..INDEX_RADIX_PASSES {
        // The constant "sha256:" prefix occupies the final 7 content-id passes
        if skip_sha256_prefix
            && (std::mem::size_of::<u64>() + CONTENT_ID_BYTES - 7
                ..std::mem::size_of::<u64>() + CONTENT_ID_BYTES)
                .contains(&pass)
        {
            continue;
        }
        let mut counts = root_seed_bucket_offsets(seeds, &order, pass)?;
        distribute_root_seed_pass(seeds, &order, &mut counts, &mut scratch, pass)?;
        std::mem::swap(&mut order, &mut scratch);
        work = work
            .checked_add(
                seeds
                    .len()
                    .checked_mul(2)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
            .and_then(|total| total.checked_add(256))
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    collect_root_seed_order(seeds, order, work)
}

fn root_seed_bucket_offsets(
    seeds: &[RootSeed<'_>],
    order: &[usize],
    pass: usize,
) -> Result<[usize; 256], RecoveryExecutionError> {
    let mut counts = [0_usize; 256];
    for index in order {
        let seed = seeds.get(*index).ok_or(RecoveryError::InvariantFailure)?;
        let bucket = usize::from(root_seed_sort_byte(seed, pass)?);
        let count = counts
            .get_mut(bucket)
            .ok_or(RecoveryError::InvariantFailure)?;
        *count = count
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    let mut next_position = 0_usize;
    for count in &mut counts {
        let current = *count;
        *count = next_position;
        next_position = next_position
            .checked_add(current)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok(counts)
}

fn distribute_root_seed_pass(
    seeds: &[RootSeed<'_>],
    order: &[usize],
    counts: &mut [usize; 256],
    scratch: &mut [usize],
    pass: usize,
) -> Result<(), RecoveryExecutionError> {
    for index in order {
        let seed = seeds.get(*index).ok_or(RecoveryError::InvariantFailure)?;
        let bucket = usize::from(root_seed_sort_byte(seed, pass)?);
        let position = counts
            .get_mut(bucket)
            .ok_or(RecoveryError::InvariantFailure)?;
        let destination = scratch
            .get_mut(*position)
            .ok_or(RecoveryError::InvariantFailure)?;
        *destination = *index;
        *position = position
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok(())
}

fn collect_root_seed_order(
    seeds: &[RootSeed<'_>],
    order: impl IntoIterator<Item = usize>,
    mut work: usize,
) -> Result<(Vec<(u64, String)>, usize), RecoveryExecutionError> {
    let mut roots = Vec::new();
    roots
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    for index in order {
        let seed = seeds.get(index).ok_or(RecoveryError::InvariantFailure)?;
        roots.push((seed.node_id, seed.kind.to_owned()));
        work = work
            .checked_add(seed.kind.len())
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok((roots, work))
}

fn root_seed_sort_byte(seed: &RootSeed<'_>, pass: usize) -> Result<u8, RecoveryExecutionError> {
    const NODE_ID_BYTES: usize = std::mem::size_of::<u64>();
    if pass < NODE_ID_BYTES {
        let byte = seed
            .node_id
            .to_le_bytes()
            .get(pass)
            .copied()
            .ok_or(RecoveryError::InvariantFailure)?;
        return Ok(byte);
    }
    if pass < NODE_ID_BYTES + CONTENT_ID_BYTES {
        let byte_index = CONTENT_ID_BYTES
            .checked_sub(1)
            .and_then(|last| last.checked_sub(pass - NODE_ID_BYTES))
            .ok_or(RecoveryError::InvariantFailure)?;
        let byte = seed
            .blob_id
            .as_bytes()
            .get(byte_index)
            .copied()
            .ok_or(RecoveryError::InvariantFailure)?;
        return Ok(byte);
    }
    if pass == NODE_ID_BYTES + CONTENT_ID_BYTES {
        return Ok(seed.priority.1);
    }
    if pass == NODE_ID_BYTES + CONTENT_ID_BYTES + 1 {
        return Ok(seed.priority.0);
    }
    Err(RecoveryError::InvariantFailure.into())
}

#[cfg(test)]
mod regression_tests {
    use super::{
        RecoveryOmission, RecoveryTask, discovery_input_coverage_complete, report_details_complete,
        search_exhaustive_within_plan,
    };
    use l2_workbench::recovery::RecoveryResource;

    #[test]
    fn relational_resource_exhausted_marks_completeness_flags_incomplete() {
        for task in [
            RecoveryTask::RelationalTransformDiscovery,
            RecoveryTask::RelationalTransformDiscoveryIncremental,
        ] {
            let work_omission = [RecoveryOmission::ResourceExhausted {
                task: task.clone(),
                input_node_ids: vec![1],
                resource: RecoveryResource::WorkBytes,
                limit: 100,
                used: 100,
                requested: 10,
            }];
            assert!(!discovery_input_coverage_complete(&work_omission));
            assert!(!search_exhaustive_within_plan(&work_omission));
            assert!(report_details_complete(&work_omission));

            let evidence_omission = [RecoveryOmission::ResourceExhausted {
                task,
                input_node_ids: vec![1],
                resource: RecoveryResource::EvidenceNodes,
                limit: 10,
                used: 10,
                requested: 1,
            }];
            assert!(discovery_input_coverage_complete(&evidence_omission));
            assert!(search_exhaustive_within_plan(&evidence_omission));
            assert!(!report_details_complete(&evidence_omission));
        }
    }
}
