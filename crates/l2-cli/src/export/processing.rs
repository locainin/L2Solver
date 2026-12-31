//! Recover Cases in bounded batches before serial export

mod admission;
mod case_buffer;
mod ordered;

pub(super) use ordered::process_ordered;

use super::{
    coverage::RecoveryCaseKind,
    provenance::cohort_scope,
    recovery_cache::{CachedRecovery, RecoveryContext, recover},
};
use crate::workbench::{self, full_source::IndexedSelection};
use case_buffer::BufferedResult;
use l2_workbench::{
    evidence::{Case, CaseSnapshotLimits, MAX_NODE_DETAILS_BYTES, MAX_NODES},
    investigation::BuildResult,
    job::{Counter, Job, JobError, MemoryBudget, MemoryClass, MemoryError, Phase, PhaseOutcome},
};
use std::{
    error::Error,
    fmt, io,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

// Pending native Cases and completed resident results each have a bounded buffering share
const CASE_BUFFER_DIVISOR: u64 = 4;
const COLLECTION_PHASES: [Phase; 6] = [
    Phase::Reconstruction,
    Phase::NativeExtraction,
    Phase::FramingRecordDiscovery,
    Phase::TransformDiscovery,
    Phase::AssemblyValidation,
    Phase::Expansion,
];

/// Keep collection phases active until analysis and optional extraction both finish
pub(super) struct CollectionPhases<'job> {
    job: Option<&'job Job>,
    active: bool,
}

impl<'job> CollectionPhases<'job> {
    pub(super) fn start(job: Option<&'job Job>) -> Result<Self, Box<dyn Error>> {
        if let Some(job) = job {
            // These phases overlap while Cases move through recovery and expansion
            for (started, phase) in COLLECTION_PHASES.into_iter().enumerate() {
                if let Err(error) = job.start(phase, None) {
                    for started_phase in COLLECTION_PHASES.into_iter().take(started) {
                        let _ = job.finish(started_phase, PhaseOutcome::Failed);
                    }
                    return Err(error.into());
                }
            }
        }
        Ok(Self {
            job,
            active: job.is_some(),
        })
    }

    pub(super) fn finish(mut self, outcome: PhaseOutcome) -> Result<(), Box<dyn Error>> {
        let Some(job) = self.job else {
            self.active = false;
            return Ok(());
        };
        let mut first_error = None;
        for phase in COLLECTION_PHASES {
            if let Err(error) = job.finish(phase, outcome)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        self.active = false;
        first_error.map_or(Ok(()), |error| Err(error.into()))
    }
}

impl Drop for CollectionPhases<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(job) = self.job {
            // Record the current job outcome when an operation exits before normal completion
            let outcome = if job.is_cancelled() {
                PhaseOutcome::Cancelled
            } else {
                PhaseOutcome::Failed
            };
            for phase in COLLECTION_PHASES {
                let _ = job.finish(phase, outcome);
            }
        }
    }
}

/// Set the maximum concurrency; each Case still needs live memory admission
pub(super) fn recovery_worker_count(
    requested: Option<usize>,
    available_cpus: usize,
    working_memory: u64,
) -> usize {
    // Rayon starts its pool before the first Case can request admission. Keep
    // one full report per potential worker within the Case buffering share
    // so thread startup alone cannot consume a small execution budget
    let report = l2_workbench::protocol::MAX_PROTOCOL_REPORT_BYTES as u64;
    let memory_limit = usize::try_from(working_memory / CASE_BUFFER_DIVISOR / report)
        .unwrap_or(usize::MAX)
        .max(1);
    let cpu_limit = available_cpus.max(1);
    let requested = requested.unwrap_or(cpu_limit).max(1);
    requested.min(cpu_limit).min(memory_limit)
}

/// Release queued native Cases before a CPU-sized batch consumes recovery's working room
pub(super) fn batch_ready(
    queued: &mut [PendingCase],
    workers: usize,
    memory: Option<&MemoryBudget>,
) -> Result<bool, Box<dyn Error>> {
    if queued.is_empty() {
        return Ok(false);
    }
    if queued.len() >= workers {
        return Ok(true);
    }
    let Some(memory) = memory else {
        return Ok(false);
    };
    let snapshot = memory.snapshot()?;
    let available = snapshot.limit_bytes.saturating_sub(snapshot.used_bytes);
    let mut largest_growth = 0;
    let mut concurrent_growth = 0_u64;
    for pending in queued {
        if pending.needs_exclusive_worker(available, workers)? {
            return Ok(true);
        }
        let growth = admission::startup_growth(case_mut(&mut pending.item))?;
        largest_growth = largest_growth.max(growth);
        concurrent_growth = concurrent_growth.saturating_add(growth);
    }
    // Index and cache leases reduce the room available for concurrent graph growth
    // Keep the separate cap on queued native Cases, already charged to used_bytes
    Ok(concurrent_growth >= available / CASE_BUFFER_DIVISOR
        || snapshot
            .used(MemoryClass::Case)
            .saturating_add(largest_growth)
            >= snapshot.limit_bytes / CASE_BUFFER_DIVISOR)
}

/// One analyzed Case waiting for its bounded recovery batch
pub(super) struct PendingCase {
    item: workbench::full_source::FullSourceItem,
    multi_session: bool,
    framing_growth: u64,
    kind: RecoveryCaseKind,
    scope: serde_json::Value,
}

// Both lookup and commit must bind the same strong identity and ordered selection
pub(super) fn selection_scope(
    selection: IndexedSelection<'_>,
) -> Result<(RecoveryCaseKind, serde_json::Value), Box<dyn Error>> {
    Ok(match selection {
        IndexedSelection::Flow(flow) => (
            RecoveryCaseKind::Flow,
            serde_json::json!({
                "kind": "flow",
                "source_id": flow.source_id,
                "flow_id": flow.id,
                "flow": serde_json::to_value(flow)?,
            }),
        ),
        IndexedSelection::Page {
            flow,
            page_index,
            first_packet,
            last_packet,
            selected_records,
        } => (
            RecoveryCaseKind::Flow,
            serde_json::json!({
                "kind": "flow_page",
                "source_id": flow.source_id,
                "flow_id": flow.id,
                "page_index": page_index,
                "first_packet": first_packet,
                "last_packet": last_packet,
                "selected_records": selected_records,
                "retained_records": selected_records,
                "omitted_records": 0,
                "flow": serde_json::to_value(flow)?,
            }),
        ),
        IndexedSelection::Cohort { members, split, .. } => {
            let first = members
                .first()
                .ok_or("indexed IP-pair cohort has no member flow")?;
            (
                RecoveryCaseKind::Cohort,
                serde_json::json!({
                    "kind": "cohort",
                    "source_id": first.source_id,
                    "flow_ids": members.iter().map(|flow| flow.id).collect::<Vec<_>>(),
                    "split": split,
                    "cohort_scope": cohort_scope(members, split)?,
                }),
            )
        }
    })
}

impl PendingCase {
    pub(super) fn new(
        mut item: workbench::full_source::FullSourceItem,
    ) -> Result<Self, Box<dyn Error>> {
        let selection = match &item {
            workbench::full_source::FullSourceItem::Flow(analysis) => {
                IndexedSelection::Flow(&analysis.flow)
            }
            workbench::full_source::FullSourceItem::FlowPage(page) => {
                if page.retained_records != page.selected_records || page.omitted_records != 0 {
                    return Err("indexed flow page did not retain its complete selection".into());
                }
                IndexedSelection::Page {
                    flow: &page.flow,
                    page_index: page.page_index,
                    first_packet: page.first_packet,
                    last_packet: page.last_packet,
                    selected_records: page.selected_records,
                }
            }
            workbench::full_source::FullSourceItem::Cohort(cohort) => IndexedSelection::Cohort {
                members: &cohort.member_flows,
                split: cohort.split,
                selected_records: u64::try_from(cohort.packet_flow_ids.len())?,
            },
        };
        let (kind, scope) = selection_scope(selection)?;
        // Cross-session search can build a large graph even from very small runs
        // Classify once before the collector queries this Case for batching and admission
        let case = case_mut(&mut item);
        let mut episodes = 0_usize;
        let mut run_bytes = 0_usize;
        for node in case.nodes() {
            match node.kind.as_str() {
                "tcp_episode" => episodes += 1,
                "tcp_byte_run" => {
                    if let Some(blob) = node.blob.as_deref().and_then(|id| case.blob(id)) {
                        run_bytes = run_bytes.saturating_add(blob.bytes.len());
                    }
                }
                _ => {}
            }
        }
        // Dense runs can produce a frame and a derived observation per byte.
        // This forecast governs concurrency only. Each allocation is still charged
        // when made, including graph indexes, payloads and record application
        let estimated_nodes = run_bytes.saturating_mul(2).min(MAX_NODES);
        let framing_growth = u64::try_from(estimated_nodes.saturating_mul(MAX_NODE_DETAILS_BYTES))?;
        Ok(Self {
            item,
            multi_session: episodes > 1,
            framing_growth,
            kind,
            scope,
        })
    }

    fn needs_exclusive_worker(
        &self,
        available: u64,
        workers: usize,
    ) -> Result<bool, Box<dyn Error>> {
        let shares = u64::try_from(workers)?.max(CASE_BUFFER_DIVISOR);
        Ok(self.multi_session
            || self.framing_growth > 0 && self.framing_growth >= available / shares)
    }

    fn recover(
        &mut self,
        context: &RecoveryContext<'_>,
        memory: Option<&MemoryBudget>,
        temporary_parent: &Path,
    ) -> Result<CachedRecovery, WorkerFailure> {
        // Cache work spends the same admitted credit as this Case's recovery
        let worker_cache = context
            .cache
            .zip(memory)
            .map(|(cache, memory)| cache.with_memory_scope(memory))
            .transpose()
            .map_err(|error| classify_worker_error(&error))?;
        let worker_context = RecoveryContext {
            memory,
            cache: worker_cache.as_ref().or(context.cache),
            ..*context
        };
        let native_complete = match &self.item {
            workbench::full_source::FullSourceItem::Flow(analysis) => analysis.result.complete,
            workbench::full_source::FullSourceItem::FlowPage(page) => page.result.complete,
            workbench::full_source::FullSourceItem::Cohort(cohort) => cohort.result.complete,
        };
        recover(
            case_mut(&mut self.item),
            self.kind,
            Some(native_complete),
            &self.scope,
            &worker_context,
            temporary_parent,
        )
        .map_err(|error| classify_worker_error(error.as_ref()))
    }
}

pub(super) const fn progress_counter(
    item: &workbench::full_source::FullSourceItem,
) -> Option<Counter> {
    match item {
        workbench::full_source::FullSourceItem::Flow(_) => Some(Counter::Flows),
        workbench::full_source::FullSourceItem::FlowPage(_) => None,
        workbench::full_source::FullSourceItem::Cohort(_) => Some(Counter::Cohorts),
    }
}

/// Pre-publication parameters shared across workers in a multi-Case batch
#[derive(Clone, Copy)]
pub(super) struct PrepublishContext<'a> {
    pub(super) base_ordinal: u64,
    pub(super) source_id: &'a str,
    pub(super) source_label: &'a str,
    pub(super) enabled: bool,
}

/// One Case with cached or freshly computed recovery, ready for serial output
pub(super) struct RecoveredCase<R = BuildResult> {
    pub(super) item: workbench::full_source::FullSourceItem<R>,
    pub(super) scope: serde_json::Value,
    pub(super) recovery: CachedRecovery,
    pub(super) precompressed: Option<super::evidence::PrecompressedEvidence>,
    pub(super) source_rebound: bool,
}

fn handoff_limits(
    case: &Case,
    context: &RecoveryContext<'_>,
    execution_bytes: u64,
) -> CaseSnapshotLimits {
    // Ordered worker handoffs are temporary even when the shared cache is
    // disabled or full. Only a dedicated job owns a storage allowance here
    let storage_bytes = if case.requires_disk_graph() {
        if context
            .cache
            .is_some_and(l2_workbench::job::cache::Cache::is_dedicated_job)
        {
            context.options.cache_max_bytes
        } else {
            execution_bytes.max(context.options.memory_limit)
        }
    } else {
        execution_bytes
    };
    CaseSnapshotLimits::new(storage_bytes, execution_bytes)
}

/// Recover a bounded batch in parallel, then emit each result in source order
#[cfg(test)]
pub(super) fn process_case_batch(
    batch: &mut Vec<PendingCase>,
    pool: &rayon::ThreadPool,
    temporary_parent: &Path,
    context: &RecoveryContext<'_>,
    emit: impl FnMut(RecoveredCase) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    process_case_batch_with_prepublish(batch, pool, temporary_parent, context, None, emit)
}

/// Recover a bounded batch in parallel, optionally pre-compressing evidence members
#[expect(
    clippy::too_many_lines,
    reason = "Coordinates parallel recovery, optional evidence precompression, spilling, and ordered emission"
)]
pub(super) fn process_case_batch_with_prepublish(
    batch: &mut Vec<PendingCase>,
    pool: &rayon::ThreadPool,
    temporary_parent: &Path,
    context: &RecoveryContext<'_>,
    prepublish: Option<PrepublishContext<'_>>,
    mut emit: impl FnMut(RecoveredCase) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    if batch.is_empty() {
        return Ok(());
    }
    let batch_len = batch.len();
    let (memory_limit, available) = admission::batch_memory(context)?;
    // Later resident results share one quarter of the allowance; emit the earliest directly
    let resident_limit = memory_limit / CASE_BUFFER_DIVISOR / u64::try_from(batch_len)?;
    let next = AtomicUsize::new(0);
    let mut exclusive = false;
    // Workers finish independently; only small descriptors need to wait for source order
    let items = std::mem::take(batch).into_iter().enumerate().collect();
    process_ordered(
        pool,
        items,
        |(_, pending), active| {
            // A dense run may follow small inputs in this batch. Drain them
            // before starting it, then emit its result before further admissions
            let drain = context.memory.is_some()
                && pending.needs_exclusive_worker(available, pool.current_num_threads())?;
            if active > 0 && (exclusive || drain) {
                return Ok(None);
            }
            exclusive = drain;
            admission::admit(pending, active, context)
        },
        |(index, mut pending), working_set| {
            let recovery = pending.recover(context, working_set.memory(), temporary_parent)?;
            let PendingCase {
                mut item, scope, ..
            } = pending;
            let mut precompressed = None;
            let mut source_rebound = false;
            if let Some(pre) = prepublish
                && pre.enabled
                && batch_len > 1
            {
                if recovery.graph.is_none() {
                    case_mut(&mut item)
                        .rebind_source_label(pre.source_id, pre.source_label)
                        .map_err(|error| classify_worker_error(&error))?;
                    source_rebound = true;
                }
                let mut stored = scope.clone();
                let fields = stored
                    .as_object_mut()
                    .ok_or_else(|| WorkerFailure {
                        message: "invalid recovery scope".into(),
                        cause: None,
                    })?;
                fields.insert(
                    "blocked_frames".into(),
                    serde_json::to_value(&recovery.blocked_frames)
                        .map_err(|error| classify_worker_error(&error))?,
                );
                fields.insert(
                    "recovery_ledger".into(),
                    serde_json::to_value(recovery.coverage)
                        .map_err(|error| classify_worker_error(&error))?,
                );
                fields.insert(
                    "task_dispositions".into(),
                    serde_json::Value::String(recovery.task_dispositions.clone()),
                );
                let ordinal = pre
                    .base_ordinal
                    .checked_add(index as u64)
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(|| WorkerFailure {
                        message: "evidence ordinal overflow".into(),
                        cause: None,
                    })?;
                let input = recovery.graph.as_ref().map_or_else(
                    || super::evidence::EvidenceInput::Resident(case_mut(&mut item)),
                    super::evidence::EvidenceInput::Stored,
                );
                precompressed = Some(
                    super::evidence::precompress_case_member(
                        input,
                        &stored,
                        ordinal,
                        temporary_parent,
                        working_set.memory(),
                    )
                    .map_err(|error| classify_worker_error(&error))?,
                );
            }
            let retained_bytes = case_mut(&mut item).charged_memory_bytes().unwrap_or(0);
            let spill = index > next.load(Ordering::Acquire) && retained_bytes > resident_limit;
            let mut observation = None;
            let item = item
                .try_map_result(|result| {
                    let buffered = if spill {
                        let limits = handoff_limits(&result.case, context, memory_limit);
                        BufferedResult::spill(
                            result,
                            temporary_parent,
                            limits,
                            working_set.memory(),
                            context.job,
                        )?
                    } else {
                        BufferedResult::Resident(Box::new(result))
                    };
                    observation = context
                        .memory
                        .map(|memory| buffered.observe(memory))
                        .transpose()?;
                    Ok::<_, Box<dyn Error>>(buffered)
                })
                .map_err(|error| classify_worker_error(error.as_ref()))?;
            Ok::<_, WorkerFailure>((
                // Early collection failure must end the observation before dropping its Case
                observation,
                RecoveredCase {
                    item,
                    scope,
                    recovery,
                    precompressed,
                    source_rebound,
                },
            ))
        },
        |(buffered, case): (_, RecoveredCase<BufferedResult>)| {
            // End the wait before publication; the Case still owns its allocation charges
            drop(buffered);
            let item = case
                .item
                .try_map_result(|result| result.restore(pool, context.memory, context.job))?;
            if let Some(job) = context.job {
                job.check_cancelled()?;
            }
            emit(RecoveredCase {
                item,
                scope: case.scope,
                recovery: case.recovery,
                precompressed: case.precompressed,
                source_rebound: case.source_rebound,
            })?;
            next.fetch_add(1, Ordering::Release);
            Ok(())
        },
    )
}

#[derive(Debug)]
pub(super) struct WorkerFailure {
    message: String,
    cause: Option<WorkerCause>,
}

#[derive(Debug)]
enum WorkerCause {
    Memory(MemoryError),
    Job(JobError),
    Io(io::Error),
}

impl fmt::Display for WorkerFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for WorkerFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            Some(WorkerCause::Memory(error)) => Some(error),
            Some(WorkerCause::Job(error)) => Some(error),
            Some(WorkerCause::Io(error)) => Some(error),
            None => None,
        }
    }
}

pub(super) fn classify_worker_error(error: &(dyn Error + 'static)) -> WorkerFailure {
    let mut io_cause: Option<io::Error> = None;
    let cause = crate::memory_error::find_map(error, |cause| {
        if let Some(error) = cause.downcast_ref::<io::Error>()
            && io_cause
                .as_ref()
                .and_then(io::Error::raw_os_error)
                .is_none()
        {
            // Keep the first OS error or the innermost I/O error without an errno
            io_cause = Some(error.raw_os_error().map_or_else(
                || io::Error::new(error.kind(), error.to_string()),
                io::Error::from_raw_os_error,
            ));
        }
        // Prefer memory and job causes even when an I/O wrapper appears first
        cause
            .downcast_ref::<MemoryError>()
            .copied()
            .map(WorkerCause::Memory)
            .or_else(|| {
                cause
                    .downcast_ref::<JobError>()
                    .copied()
                    .map(WorkerCause::Job)
            })
    });
    WorkerFailure {
        message: error.to_string(),
        cause: cause.or_else(|| io_cause.map(WorkerCause::Io)),
    }
}

pub(super) fn case_mut(item: &mut workbench::full_source::FullSourceItem) -> &mut Case {
    match item {
        workbench::full_source::FullSourceItem::Flow(analysis) => &mut analysis.result.case,
        workbench::full_source::FullSourceItem::FlowPage(page) => &mut page.result.case,
        workbench::full_source::FullSourceItem::Cohort(cohort) => &mut cohort.result.case,
    }
}
