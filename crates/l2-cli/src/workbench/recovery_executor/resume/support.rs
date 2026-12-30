#[cfg(test)]
use super::session::{RecoveryResume, TestCheckpointPart};
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError, RecoveryStage, checkpoint, execution_state::SchedulerCursor,
};
use l2_workbench::{
    derivation::DerivationError,
    evidence::CaseSnapshotUsage,
    job::{
        Job, JobError, JobSnapshot, JsonMemoryError, MemoryBudget, MemoryClass, MemoryError,
        MemoryLease, WorkSnapshot, admit_json, cache::CacheError,
    },
    protocol::{RecordError, RelationalCursorError, RelationalTransformError},
    recovery::RecoveryError,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::time::Duration;

pub(super) const METADATA_VERSION: u32 = 1;
pub(super) const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;

// Existing shared-cache receipts keep the compressed two-stream representation
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum GraphUsage {
    Streams(CaseSnapshotUsage),
    Database { database_bytes: u64 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub(super) version: u32,
    pub(super) usage: GraphUsage,
    pub(super) work: Option<WorkSnapshot>,
}

pub(super) struct AdmittedMetadata {
    pub(super) value: Metadata,
    pub(super) memory: MemoryLease,
}

#[derive(Serialize)]
pub(super) struct MetadataRef<'a> {
    pub(super) version: u32,
    pub(super) usage: GraphUsage,
    pub(super) work: Option<&'a WorkSnapshot>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SaveCancellation {
    Respect,
    PersistBoundary,
}

#[cfg(test)]
impl RecoveryResume<'_> {
    pub(in crate::workbench::recovery_executor) const fn wants_populated_checkpoint(&self) -> bool {
        !self.disabled
            && (self.test_hooks.forced_inner_limit.is_some()
                || self.test_hooks.pause_after_relational.is_some())
    }

    pub(in crate::workbench::recovery_executor) fn check_relational_allocation_test_failure(
        &self,
    ) -> Result<(), RecoveryExecutionError> {
        if self.test_hooks.fail_allocation_during_relational_load {
            return Err(RecoveryError::AllocationFailed.into());
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) const fn fail_allocation_during_relational_load(
        &mut self,
    ) {
        self.test_hooks.fail_allocation_during_relational_load = true;
    }

    pub(in crate::workbench::recovery_executor) fn relational_restored(
        &mut self,
        count: usize,
        job: Option<&Job>,
    ) -> Result<(), RecoveryExecutionError> {
        self.test_hooks.restored_relational =
            Some(u64::try_from(count).map_err(|_| RecoveryError::InvalidCheckpoint)?);
        if self.test_hooks.cancel_after_relational_load {
            let job = job.ok_or(RecoveryError::InvalidCheckpoint)?;
            job.request_cancel();
            job.check_cancelled()?;
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn after_populated_checkpoint(
        &mut self,
        count: usize,
        cached_plans: usize,
        job: Option<&Job>,
        history: Option<&l2_workbench::protocol::RelationalReplayHistory>,
    ) -> Result<(), RecoveryExecutionError> {
        if count > 0
            && cached_plans > 0
            && let Some(path) = self.test_hooks.pause_after_relational.take()
        {
            let job = job.ok_or(RecoveryError::InvalidCheckpoint)?;
            let peak = job
                .memory_budget()
                .ok_or(RecoveryError::InvalidCheckpoint)?
                .snapshot()
                .map_err(operational_error)?
                .peak_bytes;
            let work = job.work_snapshot()?;
            let history_entries = history
                .map(serde_json::to_value)
                .transpose()
                .map_err(operational_error)?
                .and_then(|value| {
                    value
                        .get("entries")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len)
                })
                .unwrap_or(0);
            let marker = serde_json::to_vec(&serde_json::json!({
                    "candidates_examined": count,
                    "cached_plans": cached_plans,
                    "aggregate_peak_bytes": peak,
                    "work_candidates_examined": work.counter(l2_workbench::job::Counter::CandidatesExamined),
                    "work_bytes": work.counter(l2_workbench::job::Counter::Bytes),
                    "history_storage_bytes": history.map_or(0, l2_workbench::protocol::RelationalReplayHistory::storage_bytes),
                    "history_ceiling_bytes": history.map_or(0, l2_workbench::protocol::RelationalReplayHistory::maximum_bytes),
                    "history_entries": history_entries,
                }))
                .map_err(operational_error)?;
            // The supervising test reads the marker immediately on appearance
            let pending = path.with_extension("pending");
            std::fs::write(&pending, marker).map_err(operational_error)?;
            std::fs::rename(pending, path).map_err(operational_error)?;
            loop {
                job.check_cancelled()?;
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn pause_after_populated_relational_checkpoint(
        &mut self,
        path: std::path::PathBuf,
    ) {
        self.test_hooks.pause_after_relational = Some(path);
    }

    pub(in crate::workbench::recovery_executor) const fn force_inner_checkpoint_limit(
        &mut self,
        part: TestCheckpointPart,
        limit: usize,
    ) {
        self.test_hooks.forced_inner_limit = Some((part, limit));
    }

    pub(in crate::workbench::recovery_executor) fn forced_boundary_generation(
        &self,
    ) -> Option<l2_workbench::job::cache::ExecutionGeneration> {
        self.test_hooks.forced_generation.clone()
    }

    pub(in crate::workbench::recovery_executor) fn inner_checkpoint_test_limit(
        &mut self,
        part: TestCheckpointPart,
    ) -> usize {
        if let Some((forced_part, limit)) = self.test_hooks.forced_inner_limit {
            self.test_hooks.forced_generation = self.generation.clone();
            if part == forced_part {
                return limit;
            }
        }
        self.executor_limit
    }

    pub(in crate::workbench::recovery_executor) const fn cancel_after_loading_relational_checkpoint(
        &mut self,
    ) {
        self.test_hooks.cancel_after_relational_load = true;
    }

    pub(in crate::workbench::recovery_executor) const fn cancel_after_next_case_snapshot(
        &mut self,
    ) {
        self.test_hooks.cancel_after_case_snapshot = true;
    }

    pub(in crate::workbench::recovery_executor) const fn restored_relational_candidates(
        &self,
    ) -> Option<u64> {
        self.test_hooks.restored_relational
    }
}

pub(super) fn is_runtime_failure(error: &RecoveryExecutionError) -> bool {
    crate::memory_error::any_cause(error, |cause| {
        cause.is::<MemoryError>()
            || cause.is::<JobError>()
            || cause.is::<std::collections::TryReserveError>()
            || matches!(
                cause.downcast_ref::<RecoveryError>(),
                Some(RecoveryError::AllocationFailed)
            )
            || matches!(
                cause.downcast_ref::<RecordError>(),
                Some(RecordError::AllocationFailed)
            )
            || matches!(
                cause.downcast_ref::<DerivationError>(),
                Some(DerivationError::AllocationFailed)
            )
            || matches!(
                cause.downcast_ref::<RelationalTransformError>(),
                Some(RelationalTransformError::AllocationFailed)
            )
            || matches!(
                cause.downcast_ref::<RelationalCursorError<RecoveryExecutionError>>(),
                Some(RelationalCursorError::AllocationFailed)
            )
    })
}

pub(super) fn cache_error(source: CacheError) -> RecoveryExecutionError {
    operational_error(source)
}

pub(super) fn checkpoint_progress(
    executor: &Executor<'_>,
) -> Result<(JobSnapshot, Option<WorkSnapshot>), RecoveryExecutionError> {
    if let Some(progress) = &executor.job {
        Ok((
            progress.job.checkpoint_snapshot()?,
            Some(progress.job.work_snapshot()?),
        ))
    } else {
        Ok((Job::new("recovery checkpoint").checkpoint_snapshot()?, None))
    }
}

pub(super) fn admit_metadata(
    value: &serde_json::Value,
    memory: &MemoryBudget,
) -> Result<AdmittedMetadata, RecoveryExecutionError> {
    // The parsed work copy outlives the cache entry's own metadata charge
    let limit = usize::try_from(MAX_METADATA_BYTES).unwrap_or(usize::MAX);
    let encoded = checkpoint::encode(value, limit, Some(memory))?;
    let admission =
        admit_json(&encoded.0, memory, MemoryClass::Executor).map_err(|error| match error {
            JsonMemoryError::Memory(error) => operational_error(error),
            JsonMemoryError::InvalidJson { .. } | JsonMemoryError::SizeOverflow => {
                cache_error(CacheError::CorruptCheckpoint)
            }
        })?;
    let value = serde_json::from_slice(&encoded.0)
        .map_err(|_| cache_error(CacheError::CorruptCheckpoint))?;
    let metadata = AdmittedMetadata {
        value,
        memory: admission.into_retained(),
    };
    drop(encoded);
    Ok(metadata)
}

pub(super) fn encode_executor_state<W: std::io::Write>(
    executor: &Executor<'_>,
    cursor: &SchedulerCursor,
    state: &mut W,
    executor_limit: usize,
    session_memory: &MemoryBudget,
    codec_error: &mut Option<RecoveryExecutionError>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Err(error) = checkpoint::write_with_memory(
        executor,
        cursor,
        state,
        executor_limit,
        Some(session_memory),
    ) {
        *codec_error = Some(error);
        return Err(std::io::Error::other("checkpoint encoding failed").into());
    }
    Ok(())
}

pub(super) fn unpack_encoded<T>(
    encoded: Result<T, Box<dyn std::error::Error>>,
    codec_error: &mut Option<RecoveryExecutionError>,
) -> Result<T, CacheError> {
    encoded.map_err(|error| {
        *codec_error = Some(codec_failure(error, codec_error.take()));
        CacheError::CorruptCheckpoint
    })
}

pub(super) fn unpack_save_result<T>(
    result: Result<T, CacheError>,
    codec_error: Option<RecoveryExecutionError>,
) -> Result<T, RecoveryExecutionError> {
    match (result, codec_error) {
        (Err(CacheError::CorruptCheckpoint), Some(error)) => Err(error),
        (Err(error), _) => Err(cache_error(error)),
        (Ok(value), _) => Ok(value),
    }
}

fn codec_failure(
    error: Box<dyn std::error::Error>,
    codec_error: Option<RecoveryExecutionError>,
) -> RecoveryExecutionError {
    if error.downcast_ref::<JobError>() == Some(&JobError::Cancelled) {
        return JobError::Cancelled.into();
    }
    codec_error.unwrap_or_else(|| operational(error))
}

pub(super) fn operational_error(
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    operational(Box::new(source))
}

pub(super) fn operational(source: Box<dyn std::error::Error>) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::TransformDiscovery,
        source,
    }
}

#[cfg(test)]
mod regression_tests {
    use super::{RecoveryResume, SchedulerCursor, is_runtime_failure};
    use crate::{
        arguments::RecoveryOptions,
        workbench::recovery_executor::{
            JobProgress, RecoveryExecutionError, RecoveryPlan, RecoveryStage, case_input,
            message_family, normal_policy, runner::new_executor, test_support,
        },
    };
    use l2_workbench::{
        evidence::Case,
        job::{Job, JobError, MemoryError},
    };

    #[test]
    fn operational_helpers_preserve_runtime_failure_source_chain() {
        let memory_err = case_input::operational(
            RecoveryStage::RecordDiscovery,
            "record discovery failed",
            MemoryError::IncompatibleWorkingSet,
        );
        assert!(is_runtime_failure(&memory_err));

        let reserve_err: Result<Vec<u8>, RecoveryExecutionError> =
            message_family::reserve_exact_vec(
                usize::MAX,
                RecoveryStage::RecordDiscovery,
                "family allocation failed",
            );
        assert!(reserve_err.is_err_and(|error| is_runtime_failure(&error)));
    }

    #[test]
    fn cancel_boundary_save_persists_checkpoint_when_job_is_already_cancelled()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let options = RecoveryOptions::default();
        let cache = test_support::open_cache(tmp.path(), options.cache_max_bytes)?;
        let key = test_support::stage_key(
            "cancel-boundary-test",
            "a",
            &serde_json::json!({"case": "cancel-boundary"}),
        )?;
        let mut lease = cache.lease(&key)?;
        let mut resume = RecoveryResume::new(&mut lease, &options, None);
        let mut case = Case::new();
        case.add_bytes_node("http_body", b"hello", Vec::new(), serde_json::json!({}))?;
        resume.prepare(&mut case)?;
        let session_memory = resume.session_memory();
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let job = Job::with_memory_budget("cancel boundary persistence", &session_memory)
            .work_scope(key.as_str())?;
        job.request_cancel();
        let progress = JobProgress::new(job);
        let executor = new_executor(
            &mut case,
            &plan,
            policy,
            true,
            Some(&progress),
            Some(&session_memory),
        )?;
        let cursor = SchedulerCursor::default();

        // Normal periodic save still aborts when cancelled
        let normal_save = resume.save(&executor, &cursor);
        assert!(matches!(
            normal_save,
            Err(RecoveryExecutionError::Job(JobError::Cancelled))
        ));

        // Cancel-boundary save must persist the last committed boundary so resume can load it
        resume.save_at_cancel_boundary(&executor, &cursor)?;
        let loaded = resume.load(&std::env::temp_dir())?;
        assert!(loaded.is_some());
        Ok(())
    }
}
