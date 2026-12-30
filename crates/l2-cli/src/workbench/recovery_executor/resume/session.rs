use super::support::{
    GraphUsage, MAX_METADATA_BYTES, METADATA_VERSION, MetadataRef, SaveCancellation,
    admit_metadata, cache_error, checkpoint_progress, encode_executor_state, is_runtime_failure,
    operational, operational_error, unpack_encoded, unpack_save_result,
};
use crate::{
    arguments::RecoveryOptions,
    workbench::recovery_executor::{
        Case, Executor, RecoveryExecutionError, execution_state::SchedulerCursor,
    },
};
use l2_workbench::{
    evidence::{CasePrefixBinding, CaseSnapshotLimits},
    job::{
        CacheFallbackKind, CacheStage, Job, JobError, MemoryBudget, MemoryClass, MemoryError,
        MemoryLease, WorkSnapshot,
        cache::{CacheError, ExecutionCheckpointLimits, ExecutionGeneration, Lease},
    },
    recovery::RecoveryError,
};
use std::time::{Duration, Instant};

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);

enum BudgetOrigin {
    Supplied,
    Discover,
}

// The live relationship policy comes from trusted caller state. It is
// intentionally absent from the portable evidence-prefix hash
struct InitialCase {
    binding: CasePrefixBinding,
    paged: bool,
}

/// One exclusively leased recovery stage and its checkpoint storage policy
pub struct RecoveryResume<'lease> {
    lease: &'lease mut Lease,
    case_limits: CaseSnapshotLimits,
    store_limits: ExecutionCheckpointLimits,
    pub(super) executor_limit: usize,
    session_memory: MemoryBudget,
    budget_origin: BudgetOrigin,
    memory_limit: u64,
    refresh: bool,
    strict: bool,
    pub(super) disabled: bool,
    last_save: Option<Instant>,
    initial: Option<InitialCase>,
    pub(super) generation: Option<ExecutionGeneration>,
    usage: Option<GraphUsage>,
    metadata_memory: Option<MemoryLease>,
    #[cfg(test)]
    pub(super) test_hooks: RelationalTestHooks,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct RelationalTestHooks {
    pub(super) pause_after_relational: Option<std::path::PathBuf>,
    pub(super) cancel_after_relational_load: bool,
    pub(super) fail_allocation_during_relational_load: bool,
    pub(super) restored_relational: Option<u64>,
    pub(super) forced_inner_limit: Option<(TestCheckpointPart, usize)>,
    pub(super) forced_generation: Option<ExecutionGeneration>,
    pub(super) cancel_after_case_snapshot: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::workbench::recovery_executor) enum TestCheckpointPart {
    Cursor,
    Gate,
}

pub(in crate::workbench::recovery_executor) struct Loaded {
    pub(in crate::workbench::recovery_executor) case: Case,
    pub(in crate::workbench::recovery_executor) state: Vec<u8>,
    pub(in crate::workbench::recovery_executor) work: Option<WorkSnapshot>,
    pub(in crate::workbench::recovery_executor) state_memory: MemoryLease,
}

impl<'lease> RecoveryResume<'lease> {
    pub fn new(
        lease: &'lease mut Lease,
        options: &RecoveryOptions,
        memory: Option<&MemoryBudget>,
    ) -> Self {
        // The executor ceiling bounds checkpoint structure and verification work
        let executor_bytes = options.memory_limit / 8;
        Self {
            lease,
            // Expanded bytes bound the stream; live allocations use the shared ledger
            case_limits: CaseSnapshotLimits::new(options.cache_max_bytes, options.memory_limit),
            store_limits: ExecutionCheckpointLimits {
                max_encoded_bytes: options.cache_max_bytes,
                max_executor_bytes: executor_bytes,
                max_metadata_bytes: MAX_METADATA_BYTES,
            },
            executor_limit: usize::try_from(executor_bytes).unwrap_or(usize::MAX),
            // Keep one ledger even when startup did not attach a shared budget
            session_memory: memory
                .cloned()
                .unwrap_or_else(|| MemoryBudget::new(options.memory_limit)),
            budget_origin: if memory.is_some() {
                BudgetOrigin::Supplied
            } else {
                BudgetOrigin::Discover
            },
            memory_limit: options.memory_limit,
            refresh: options.refresh,
            strict: options.strict_cache,
            disabled: false,
            last_save: None,
            initial: None,
            generation: None,
            usage: None,
            metadata_memory: None,
            #[cfg(test)]
            test_hooks: RelationalTestHooks::default(),
        }
    }

    // A job may grant more working memory than the frozen analysis plan.
    // Never derive the guard from an untrusted Case or a restored snapshot
    pub(in crate::workbench::recovery_executor) fn bind_job_memory(
        &mut self,
        budget: &MemoryBudget,
    ) -> Result<(), RecoveryExecutionError> {
        self.memory_limit = budget.snapshot().map_err(operational_error)?.limit_bytes;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn prepare(
        &mut self,
        initial: &mut Case,
    ) -> Result<(), RecoveryExecutionError> {
        if matches!(self.budget_origin, BudgetOrigin::Discover)
            && let Some(existing) = initial
                .memory_budget()
                .or_else(|| self.lease.memory_budget())
        {
            self.session_memory = existing.clone();
        }
        if self
            .session_memory
            .snapshot()
            .map_err(operational_error)?
            .limit_bytes
            > self.memory_limit
        {
            return Err(operational_error(MemoryError::IncompatibleWorkingSet));
        }
        self.lease
            .bind_memory_budget(&self.session_memory)
            .map_err(cache_error)?;
        initial.admit_memory_budget(&self.session_memory)?;
        self.initial = Some(InitialCase {
            binding: initial.checkpoint_prefix()?,
            paged: initial.relationship_limit() == l2_workbench::evidence::MAX_PAGED_EDGES,
        });
        Ok(())
    }

    // Saving and restoring both require the exact same immutable acquisition prefix
    fn check_prefix(&self, case: &Case) -> Result<(), RecoveryExecutionError> {
        let initial = self
            .initial
            .as_ref()
            .ok_or_else(|| cache_error(CacheError::CorruptCheckpoint))?;
        if !initial.binding.matches(case)? {
            return Err(cache_error(CacheError::CorruptCheckpoint));
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn load(
        &mut self,
        staging: &std::path::Path,
    ) -> Result<Option<Loaded>, RecoveryExecutionError> {
        if self.refresh || self.disabled {
            return Ok(None);
        }
        let Some(mut active) = self
            .lease
            .load_active(self.store_limits)
            .map_err(cache_error)?
        else {
            return Ok(None);
        };
        let metadata = admit_metadata(active.metadata(), &self.session_memory)?;
        if metadata.value.version != METADATA_VERSION {
            return Err(cache_error(CacheError::CorruptCheckpoint));
        }
        let generation = active.generation().clone();
        let encoded_bytes = active.executor_bytes();
        let count =
            usize::try_from(encoded_bytes).map_err(|_| cache_error(CacheError::SizeOverflow))?;
        let mut state_memory = self.reserve(encoded_bytes)?;
        let (graph, blobs, state) = active.streams();
        let paged = self.initial.as_ref().is_some_and(|initial| initial.paged);
        let mut case = match (self.lease.is_dedicated_job(), metadata.value.usage) {
            (false, GraphUsage::Streams(usage)) => crate::case_snapshot::read_streams(
                graph,
                blobs,
                usage,
                self.case_limits,
                Some(&self.session_memory),
            ),
            (dedicated, GraphUsage::Database { database_bytes }) if dedicated || paged => {
                crate::case_snapshot::database::read_workspace_checkpoint(
                    staging,
                    graph,
                    blobs,
                    database_bytes,
                    self.case_limits,
                    Some(&self.session_memory),
                )
            }
            _ => return Err(cache_error(CacheError::CorruptCheckpoint)),
        }
        .map_err(operational)?;
        // The initial Case, never checkpoint metadata, sets the live quota
        // Early checkpoints can still fit the small stream format
        if paged {
            case.enable_paged_relationships();
        }
        self.check_prefix(&case)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(count)
            .map_err(|_| RecoveryError::AllocationFailed)?;
        state_memory
            .try_resize(
                u64::try_from(bytes.capacity())
                    .map_err(|_| CacheError::SizeOverflow)
                    .map_err(cache_error)?,
            )
            .map_err(operational_error)?;
        bytes.resize(count, 0);
        state.read_exact(&mut bytes).map_err(operational_error)?;
        drop(active);
        self.generation = Some(generation);
        self.usage = Some(metadata.value.usage);
        self.metadata_memory = Some(metadata.memory);
        self.last_save = Some(Instant::now());
        Ok(Some(Loaded {
            case,
            state: bytes,
            work: metadata.value.work,
            state_memory,
        }))
    }

    pub(in crate::workbench::recovery_executor) fn restore_work(
        job: Option<&Job>,
        work: Option<WorkSnapshot>,
    ) -> Result<(), RecoveryExecutionError> {
        match (job, work) {
            (Some(job), Some(work)) => match job.restore_work(work) {
                Ok(()) => {}
                Err(JobError::InvalidWorkSnapshot) => {
                    return Err(cache_error(CacheError::CorruptCheckpoint));
                }
                Err(error) => return Err(error.into()),
            },
            (None, None) => {}
            _ => return Err(cache_error(CacheError::CorruptCheckpoint)),
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn invalid(
        &mut self,
        error: RecoveryExecutionError,
        job: Option<&Job>,
    ) -> Result<(), RecoveryExecutionError> {
        if self.strict || is_runtime_failure(&error) {
            return Err(error);
        }
        if !matches!(
            error,
            RecoveryExecutionError::Operational { .. }
                | RecoveryExecutionError::Coordinator(RecoveryError::InvalidCheckpoint)
        ) {
            return Err(error);
        }
        self.disable(
            job,
            CacheFallbackKind::InvalidEntry,
            "active recovery checkpoint could not be restored",
        )
    }

    pub(in crate::workbench::recovery_executor) fn due(&self) -> bool {
        !self.disabled
            && self
                .last_save
                .is_none_or(|last| last.elapsed() >= CHECKPOINT_INTERVAL)
    }

    fn uses_database(&self, case: &Case) -> bool {
        self.lease.is_dedicated_job() || case.requires_disk_graph()
    }

    pub(in crate::workbench::recovery_executor) fn save(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        self.save_with_cancellation(executor, cursor, SaveCancellation::Respect)
    }

    pub(in crate::workbench::recovery_executor) fn save_at_cancel_boundary(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        // Persist the last committed boundary without aborting on the already-set cancel flag
        self.save_with_cancellation(executor, cursor, SaveCancellation::PersistBoundary)
    }

    fn save_with_cancellation(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
        cancellation_mode: SaveCancellation,
    ) -> Result<(), RecoveryExecutionError> {
        // Keep the last checkpoint from before a transient admission failure
        if self.disabled || executor.memory_limited {
            return Ok(());
        }
        if cancellation_mode == SaveCancellation::Respect {
            executor.check_cancelled()?;
        }
        executor.case.validate_memory_budget(&self.session_memory)?;
        self.check_prefix(executor.case)?;
        let (snapshot, work) = checkpoint_progress(executor)?;
        let mut codec_error = None;
        let mut saved_usage = None;
        let job = match cancellation_mode {
            SaveCancellation::Respect => executor.job.as_ref().map(|progress| &progress.job),
            SaveCancellation::PersistBoundary => None,
        };
        #[cfg(test)]
        let cancel_after_case = std::mem::take(&mut self.test_hooks.cancel_after_case_snapshot);
        let staging = self
            .uses_database(executor.case)
            .then(|| self.lease.directory().to_owned());
        let result = self
            .lease
            .save_active_generation(&snapshot, self.store_limits, |writer| {
                let encoded = crate::case_snapshot::with_cancellation(job, |cancellation| {
                    let (graph, blobs, state) = writer.streams();
                    let mut state = cancellation.wrap(state);
                    let usage = if let Some(directory) = &staging {
                        let database_bytes = crate::case_snapshot::database::write_checkpoint(
                            directory,
                            graph,
                            executor.case,
                            self.case_limits,
                            Some(&self.session_memory),
                            cancellation,
                        )?;
                        GraphUsage::Database { database_bytes }
                    } else {
                        GraphUsage::Streams(crate::case_snapshot::write_streams(
                            graph,
                            blobs,
                            executor.case,
                            self.case_limits,
                            Some(&self.session_memory),
                            cancellation,
                        )?)
                    };
                    #[cfg(test)]
                    if cancel_after_case && let Some(job) = job {
                        job.request_cancel();
                    }
                    encode_executor_state(
                        executor,
                        cursor,
                        &mut state,
                        self.executor_limit,
                        &self.session_memory,
                        &mut codec_error,
                    )?;
                    Ok(usage)
                });
                let usage = unpack_encoded(encoded, &mut codec_error)?;
                saved_usage = Some(usage);
                Ok(MetadataRef {
                    version: METADATA_VERSION,
                    usage,
                    work: work.as_ref(),
                })
            });
        // Cache quotas and I/O errors explain the writer failure more precisely than the codec
        let generation = unpack_save_result(result, codec_error)?;
        self.generation = Some(generation);
        self.usage = saved_usage;
        self.last_save = Some(Instant::now());
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn save_incremental(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        // Keep the last checkpoint from before a transient admission failure
        if self.disabled || executor.memory_limited {
            return Ok(());
        }
        executor.check_cancelled()?;
        executor.case.validate_memory_budget(&self.session_memory)?;
        let usage = self
            .usage
            .ok_or_else(|| cache_error(CacheError::CorruptCheckpoint))?;
        let generation = self
            .generation
            .as_mut()
            .ok_or_else(|| cache_error(CacheError::CorruptCheckpoint))?;
        let (snapshot, work) = checkpoint_progress(executor)?;
        let executor_limit = self.executor_limit;
        let mut codec_error = None;
        let job = executor.job.as_ref().map(|progress| &progress.job);
        let result =
            self.lease
                .update_active_executor(generation, &snapshot, self.store_limits, |state| {
                    let encoded = crate::case_snapshot::with_cancellation(job, |cancellation| {
                        let mut state = cancellation.wrap(state);
                        encode_executor_state(
                            executor,
                            cursor,
                            &mut state,
                            executor_limit,
                            &self.session_memory,
                            &mut codec_error,
                        )
                    });
                    unpack_encoded(encoded, &mut codec_error)?;
                    Ok(MetadataRef {
                        version: METADATA_VERSION,
                        usage,
                        work: work.as_ref(),
                    })
                });
        unpack_save_result(result, codec_error)?;
        self.last_save = Some(Instant::now());
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn begin_relational(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        if self.uses_database(executor.case) && !self.due() {
            // Short searches share a checkpoint interval instead of rewriting
            // the entire database per candidate. The previous generation is
            // durable, but its graph may no longer match the next cursor
            self.generation = None;
            self.usage = None;
            return Ok(());
        }
        self.save_or_fallback(executor, cursor)
    }

    pub(in crate::workbench::recovery_executor) fn save_or_fallback(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        let result = self.save(executor, cursor);
        self.save_result(executor, result)
    }

    pub(in crate::workbench::recovery_executor) fn save_incremental_or_fallback(
        &mut self,
        executor: &Executor<'_>,
        cursor: &SchedulerCursor,
    ) -> Result<(), RecoveryExecutionError> {
        if self.uses_database(executor.case) && self.generation.is_none() {
            // The first durable pause after a deferred start must include the
            // graph. Later pauses within this same search can update only the cursor
            return self.save_or_fallback(executor, cursor);
        }
        let result = self.save_incremental(executor, cursor);
        self.save_result(executor, result)
    }

    pub(in crate::workbench::recovery_executor) fn unrepresentable_or_error(
        &mut self,
        executor: &Executor<'_>,
        error: RecoveryExecutionError,
    ) -> Result<(), RecoveryExecutionError> {
        if self.strict {
            return Err(error);
        }
        self.disable(
            executor.job.as_ref().map(|progress| &progress.job),
            CacheFallbackKind::CommitFailed,
            "active recovery checkpoint could not be saved",
        )
    }

    fn save_result(
        &mut self,
        executor: &Executor<'_>,
        result: Result<(), RecoveryExecutionError>,
    ) -> Result<(), RecoveryExecutionError> {
        match result {
            Ok(()) => Ok(()),
            Err(error)
                if !self.strict
                    && !is_runtime_failure(&error)
                    && matches!(error, RecoveryExecutionError::Operational { .. }) =>
            {
                self.disable(
                    executor.job.as_ref().map(|progress| &progress.job),
                    CacheFallbackKind::CommitFailed,
                    "active recovery checkpoint could not be saved",
                )
            }
            Err(error) => Err(error),
        }
    }

    fn disable(
        &mut self,
        job: Option<&Job>,
        kind: CacheFallbackKind,
        message: &'static str,
    ) -> Result<(), RecoveryExecutionError> {
        if let Some(job) = job {
            job.check_cancelled()?;
            job.record_cache_fallback(CacheStage::Checkpoint, kind, format_args!("{message}"))?;
        }
        self.disabled = true;
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) const fn executor_limit(&self) -> usize {
        self.executor_limit
    }

    pub(in crate::workbench::recovery_executor) fn session_memory(&self) -> MemoryBudget {
        self.session_memory.clone()
    }

    fn reserve(&self, bytes: u64) -> Result<MemoryLease, RecoveryExecutionError> {
        self.session_memory
            .try_reserve(MemoryClass::Executor, bytes)
            .map_err(operational_error)
    }
}
