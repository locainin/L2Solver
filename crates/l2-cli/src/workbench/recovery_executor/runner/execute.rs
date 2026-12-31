use super::case_index::CaseIndex;
use super::executor::{Executor, JobProgress, finish_executor};
#[cfg(test)]
use crate::workbench::recovery_executor::{evidence, policy};
use crate::{
    arguments::RecoveryProfile,
    workbench::recovery_executor::{
        case_scan::CaseIndexScanLedger,
        checkpoint, derived_discovery, execution_state,
        model::{
            RecoveryDiscoveryStatus, RecoveryExecutionError, RecoveryExecutionOutcome,
            RecoveryExecutionPolicy, RecoveryOmission, RecoveryPlan, RecoveryRunSummary,
        },
        policy::{policy_for_profile, resolve_policy},
        relational::RelationalSampleCollections,
        resume::RecoveryResume,
    },
};
use l2_workbench::{
    evidence::Case,
    job::{Counter, Job, MemoryBudget, MemoryError},
    recovery::{
        RecoveryCandidateId, RecoveryCoordinator, RecoveryError, RecoveryResource, RecoveryStage,
        RecoveryTask,
    },
};
use std::collections::{HashMap, HashSet, VecDeque};

pub(in crate::workbench::recovery_executor) const DERIVED_REASON: &str = "The selected operation retained these exact output bytes and its receipt records the input and parameters";
pub(in crate::workbench::recovery_executor) const RESULT_REASON: &str =
    "This retained evidence node records the completed operation for its exact input origins";
pub(in crate::workbench::recovery_executor) const CONTEXT_REASON: &str =
    "This retained evidence node supports the completed task for these exact input bytes";
pub(in crate::workbench::recovery_executor) const RECORD_SCHEMA_SELECTED_FROM_REASON: &str =
    "This strict schema survived discovery for this exact session and framing cohort";
pub(in crate::workbench::recovery_executor) const PROPOSED_BY_REASON: &str =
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
        &std::env::temp_dir(),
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
    temporary_parent: &std::path::Path,
) -> Result<RecoveryRunSummary, RecoveryExecutionError> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    let mut policy = policy_for_profile(case, profile, memory_limit_bytes)?;
    temporary_parent.clone_into(&mut policy.temporary_parent);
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
        grouped_frame_negatives: crate::recovery_ledger::ByteNegatives::capture(case).map_err(
            |source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::FramingDiscovery,
                source: Box::new(source),
            },
        )?,
        record_applications: crate::recovery_ledger::RecordApplications::capture(case).map_err(
            |source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::AssembleRecords,
                source: Box::new(source),
            },
        )?,
        memory_limited: outcome.memory_limited,
        case_evidence_collection_complete: case.collection_complete(),
        discovery: RecoveryDiscoveryStatus {
            input_coverage_complete: discovery_input_coverage_complete(&outcome.omissions),
            search_exhaustive_within_plan: search_exhaustive_within_plan(&outcome.omissions),
            report_details_complete: report_details_complete(&outcome.omissions),
        },
        omissions: outcome.omissions,
        candidate_count: outcome.candidate_count,
        stages: outcome.stages,
        task_dispositions: outcome.task_dispositions,
        complete_negative_transform_searches: outcome.complete_negative_transform_searches,
        validated_artifact_count: outcome.validated_artifact_count,
        cycle_skips: outcome.cycle_skips,
        resources: outcome.resources,
        _checkpoint_memory: outcome.checkpoint_memory,
    })
}

const fn is_report_retention_resource(resource: RecoveryResource) -> bool {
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

pub(in crate::workbench::recovery_executor) fn discovery_input_coverage_complete(
    omissions: &[RecoveryOmission],
) -> bool {
    omissions.iter().all(|omission| match omission {
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            ..
        }
        | RecoveryOmission::FramingMappingRejected { .. }
        | RecoveryOmission::PagedFrameAnalysis { .. }
        | RecoveryOmission::RelationalIncrementalMetadata { .. }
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

pub(in crate::workbench::recovery_executor) fn search_exhaustive_within_plan(
    omissions: &[RecoveryOmission],
) -> bool {
    omissions.iter().all(|omission| match omission {
        RecoveryOmission::TransformDiscoveryAnalysis {
            omitted_candidates, ..
        } => *omitted_candidates == 0,
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            ..
        }
        | RecoveryOmission::FramingMappingRejected { .. }
        | RecoveryOmission::PagedFrameAnalysis { .. }
        | RecoveryOmission::FrameTransformLimit { .. }
        | RecoveryOmission::RecordDiscoveryLearningSample { .. }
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

pub(in crate::workbench::recovery_executor) fn report_details_complete(
    omissions: &[RecoveryOmission],
) -> bool {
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
        RecoveryOmission::ResourceExhausted {
            resource: RecoveryResource::MemoryBytes,
            ..
        }
        | RecoveryOmission::RelationalIncrementalMetadata { .. }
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
pub(in crate::workbench::recovery_executor) fn execute(
    case: &mut Case,
    plan: &RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    execute_internal(case, plan, policy, true, None, None, None)
}

pub(in crate::workbench::recovery_executor) fn execute_internal(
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
        // A restored graph can outlive its lease. Scratch files must stay
        // outside the directory committed as the next cache generation
        match active.load(&policy.temporary_parent) {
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
    let supplied_job = job.and_then(|progress| progress.job.memory_budget());
    if let Some(budget) = supplied_job {
        active.bind_job_memory(budget)?;
    }
    active.prepare(case)?;
    let session = active.session_memory();
    if memory.is_some_and(|budget| !budget.same_ledger(&session))
        || supplied_job.is_some_and(|budget| !budget.same_ledger(&session))
    {
        return Err(RecoveryExecutionError::Operational {
            stage: RecoveryStage::TransformDiscovery,
            source: Box::new(MemoryError::IncompatibleWorkingSet),
        });
    }
    Ok(Some(session))
}

pub(in crate::workbench::recovery_executor) fn new_executor<'case>(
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
        memory_limited: false,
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
        frame_queue: super::super::frame_queue::FrameQueue::default(),
        pending_record_assemblies: VecDeque::new(),
        pending_record_suffixes: VecDeque::new(),
        pending_record_assembly_count: 0,
        prefetched_records: VecDeque::new(),
        receipt_packers: Vec::new(),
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
pub(in crate::workbench::recovery_executor) fn execute_executor(
    executor: &mut Executor<'_>,
) -> Result<(), RecoveryExecutionError> {
    let mut cursor = execution_state::SchedulerCursor::default();
    execute_cursor(executor, &mut cursor, None)
}

pub(in crate::workbench::recovery_executor) fn execute_cursor(
    executor: &mut Executor<'_>,
    cursor: &mut execution_state::SchedulerCursor,
    mut resume: Option<&mut RecoveryResume<'_>>,
) -> Result<(), RecoveryExecutionError> {
    let mut publication = super::publication::Allowance::default();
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
        publication.update(executor)?;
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
pub(in crate::workbench::recovery_executor) fn drain_candidate_frontier(
    executor: &mut Executor<'_>,
    evidence_stop: &mut Option<evidence::CaseEvidenceStop>,
    evidence_stop_reported: &mut bool,
) -> Result<(), RecoveryExecutionError> {
    while execution_state::frontier_step(executor, evidence_stop, evidence_stop_reported)? {}
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn record_candidate_progress(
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
