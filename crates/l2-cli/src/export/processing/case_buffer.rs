//! Spill completed Case graphs without changing source metadata or publication order

#[cfg(test)]
#[path = "../../../tests/export/case_buffer.rs"]
mod tests;

use crate::case_snapshot::{database, with_cancellation};
use l2_workbench::{
    evidence::{CaseSnapshotLimits, CaseSnapshotUsage, MAX_PAGED_EDGES},
    investigation::BuildResult,
    job::{BufferedCase, Job, MemoryBudget, MemoryError},
};
use std::{
    error::Error,
    fs::File,
    io::{self, Seek},
    path::{Path, PathBuf},
};

pub(super) enum BufferedResult {
    Resident(Box<BuildResult>),
    Snapshot {
        graph: File,
        blobs: File,
        usage: CaseSnapshotUsage,
        limits: CaseSnapshotLimits,
        complete: bool,
        paged_relationships: bool,
    },
    Workspace {
        graph: File,
        staging: PathBuf,
        bytes: u64,
        limits: CaseSnapshotLimits,
        complete: bool,
    },
}

impl BufferedResult {
    pub(super) fn observe(&self, memory: &MemoryBudget) -> Result<BufferedCase, MemoryError> {
        match self {
            Self::Resident(result) => {
                memory.observe_buffered_case(result.case.charged_memory_bytes().unwrap_or(0))
            }
            // The writer bounds the combined streams before returning this usage
            Self::Snapshot { usage, .. } => {
                memory.observe_spilled_case(usage.graph_bytes + usage.blob_pack_bytes)
            }
            Self::Workspace { bytes, .. } => memory.observe_spilled_case(*bytes),
        }
    }

    pub(super) fn spill(
        result: BuildResult,
        directory: &Path,
        limits: CaseSnapshotLimits,
        memory: Option<&MemoryBudget>,
        job: Option<&Job>,
    ) -> Result<Self, Box<dyn Error>> {
        // Keep anonymous descriptors open; no path can be replaced before collection
        let mut graph = tempfile::tempfile_in(directory)?;
        if result.case.requires_disk_graph() {
            // Only graphs that exceed compact snapshot limits need SQLite
            let bytes = with_cancellation(job, |cancel| {
                database::write_checkpoint(
                    directory,
                    &mut graph,
                    &result.case,
                    limits,
                    memory,
                    cancel,
                )
            })?;
            graph.rewind()?;
            return Ok(Self::Workspace {
                graph,
                staging: directory.to_owned(),
                bytes,
                limits,
                complete: result.complete,
            });
        }
        let mut blobs = tempfile::tempfile_in(directory)?;
        let usage = crate::case_snapshot::write_files_cancellable(
            &mut graph,
            &mut blobs,
            &result.case,
            limits,
            memory,
            job,
        )?;
        let complete = result.complete;
        // The in-process worker selects the policy. Snapshot contents must
        // never grant permission to retain more relationships
        let paged_relationships = result.case.relationship_limit() == MAX_PAGED_EDGES;
        // Release the full graph before placing the completion in the ordered queue
        drop(result);
        Ok(Self::Snapshot {
            graph,
            blobs,
            usage,
            limits,
            complete,
            paged_relationships,
        })
    }

    pub(super) fn restore(
        self,
        pool: &rayon::ThreadPool,
        memory: Option<&MemoryBudget>,
        job: Option<&Job>,
    ) -> Result<BuildResult, Box<dyn Error>> {
        if let Some(job) = job {
            job.check_cancelled()?;
        }
        match self {
            Self::Resident(result) => Ok(*result),
            Self::Workspace {
                mut graph,
                staging,
                bytes,
                limits,
                complete,
            } => pool
                .install(move || {
                    let case = with_cancellation(job, |cancel| {
                        database::read_workspace_checkpoint(
                            &staging,
                            &mut cancel.wrap(&mut graph),
                            &mut io::empty(),
                            bytes,
                            limits,
                            memory,
                        )
                    })
                    .map_err(|error| super::classify_worker_error(error.as_ref()))?;
                    Ok::<_, super::WorkerFailure>(BuildResult { case, complete })
                })
                .map_err(Into::into),
            Self::Snapshot {
                mut graph,
                mut blobs,
                usage,
                limits,
                complete,
                paged_relationships,
            } => {
                // Reuse worker allocation arenas instead of building another graph in the collector
                pool.install(move || {
                    let mut case = crate::case_snapshot::read_files_cancellable(
                        &mut graph, &mut blobs, usage, limits, memory, job,
                    )
                    .map_err(|error| super::classify_worker_error(error.as_ref()))?;
                    if paged_relationships {
                        case.enable_paged_relationships();
                    }
                    Ok::<_, super::WorkerFailure>(BuildResult { case, complete })
                })
                .map_err(Into::into)
            }
        }
    }
}
