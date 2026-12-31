//! Collect native and recovered artifacts from indexed capture Cases

mod artifacts;

#[cfg(test)]
#[path = "../../tests/export/archive_parent.rs"]
mod archive_parent_tests;

#[cfg(test)]
pub(super) use artifacts::collect_case_artifacts_with_context;
pub(super) use artifacts::{CaseArtifactIndex, collect_cohort_artifacts};

use super::{
    artifact_collection::{ArtifactCollection, ArtifactLimits},
    coverage::{RecoveryCoverage, retention_limit_names},
    evidence::{EvidenceInput, EvidenceSidecar, PrecompressedEvidence},
    limitations::{CaseLimitationOrigin, LimitationSpool, add_source_limitations},
    processing::{
        self, CollectionPhases, PendingCase, PrepublishContext, RecoveredCase, batch_ready,
        process_case_batch_with_prepublish, recovery_worker_count,
    },
    recovery_cache::{CachedRecovery, RecoveryContext},
    tshark_objects,
};
use crate::{arguments::ExportOptions, workbench};
#[cfg(test)]
use artifacts::archive_member_ancestor_path;
use artifacts::collect_case_artifacts;
use l2_workbench::{
    evidence::{Case, GraphRead},
    job::{MemoryBudget, MemoryError, Phase},
    reconstruction::Limits,
    tshark::SourceIdentity,
};
use std::{
    error::Error,
    fmt, io,
    path::{Path, PathBuf},
};

const TSHARK_OBJECT_BUDGET: workbench::ObjectExportBudget = workbench::ObjectExportBudget::DEFAULT;

struct CaseCollection<'a> {
    artifacts: ArtifactCollection,
    evidence: EvidenceSidecar,
    limitations: LimitationSpool,
    recovery: RecoveryCoverage,
    memory: Option<&'a MemoryBudget>,
    job: Option<&'a l2_workbench::job::Job>,
}

pub(super) struct CollectedExport {
    pub(super) artifacts: ArtifactCollection,
    pub(super) evidence: EvidenceSidecar,
    pub(super) limitations: LimitationSpool,
    pub(super) coverage: workbench::full_source::FullSourceCoverage,
    pub(super) recovery: RecoveryCoverage,
    pub(super) tshark: tshark_objects::Collection,
    pub(super) tshark_error: Option<String>,
}

pub(super) fn collect_export(
    staging: &Path,
    options: &ExportOptions,
    limits: ArtifactLimits,
    context: &RecoveryContext<'_>,
) -> Result<CollectedExport, Box<dyn Error>> {
    collect_export_inner(staging, options, limits, context).map_err(|source| {
        Box::new(CaptureAnalysisError {
            capture: options.capture.clone(),
            source,
        }) as Box<dyn Error>
    })
}

fn collect_export_inner(
    staging: &Path,
    options: &ExportOptions,
    limits: ArtifactLimits,
    context: &RecoveryContext<'_>,
) -> Result<CollectedExport, Box<dyn Error>> {
    let mut collection = CaseCollection {
        artifacts: ArtifactCollection::new(staging, limits)?,
        evidence: EvidenceSidecar::new(staging, limits.evidence_bytes, context.memory)?,
        limitations: LimitationSpool::new(staging)?,
        recovery: RecoveryCoverage::default(),
        memory: context.memory,
        job: context.job,
    };
    let capture_cache = context
        .cache
        .filter(|_| !context.options.no_cache && options.capture != Path::new("-"));
    let mut indexed = workbench::full_source::acquire_indexed_source(
        &options.capture,
        staging,
        &workbench::full_source::AcquisitionOptions {
            cache: capture_cache,
            job: context.job,
            fingerprint: None,
            strict_cache: context.options.strict_cache,
        },
    )?;
    indexed.store.enable_paged_cases();
    if let Some(memory) = context.memory {
        indexed.store.set_memory_budget(memory.clone())?;
    }
    let worker_count = recovery_worker_count(
        context.options.jobs,
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get),
        options.working_memory(),
    );
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()?;
    let phases = CollectionPhases::start(context.job)?;
    if let Some(job) = context.job {
        job.set_current(
            Phase::Expansion,
            format!("Analyzing capture with up to {worker_count} recovery worker(s)"),
        )?;
    }
    let coverage = collect_flow_cases(&indexed, options, &mut collection, context, &pool, staging)?;
    let (tshark, tshark_error) = collect_tshark_and_finish(
        &options.capture,
        &indexed,
        staging,
        &coverage.source,
        &mut collection.artifacts,
        phases,
        context,
    )?;
    let CaseCollection {
        artifacts,
        evidence,
        limitations,
        recovery,
        memory: _,
        job: _,
    } = collection;
    Ok(CollectedExport {
        artifacts,
        evidence,
        limitations,
        coverage,
        recovery,
        tshark,
        tshark_error,
    })
}

fn collect_tshark_and_finish(
    capture: &Path,
    indexed: &workbench::full_source::IndexedSource,
    staging: &Path,
    source: &workbench::full_source::SourceCoverage,
    artifacts: &mut ArtifactCollection,
    phases: CollectionPhases<'_>,
    context: &RecoveryContext<'_>,
) -> Result<(tshark_objects::Collection, Option<String>), Box<dyn Error>> {
    let job = context.job;
    if let Some(job) = job {
        job.set_current(
            Phase::NativeExtraction,
            "Collecting optional TShark objects",
        )?;
    }
    let tshark_result = collect_tshark_objects(
        capture,
        indexed,
        staging,
        source,
        artifacts,
        TSHARK_OBJECT_BUDGET,
        context,
    );
    let phase_result = phases.finish(match &tshark_result {
        Ok(_) => l2_workbench::job::PhaseOutcome::Completed,
        Err(_) if job.is_some_and(l2_workbench::job::Job::is_cancelled) => {
            l2_workbench::job::PhaseOutcome::Cancelled
        }
        Err(_) => l2_workbench::job::PhaseOutcome::Failed,
    });
    match (tshark_result, phase_result) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(tshark_error), Err(phase_error)) => Err(io::Error::other(format!(
            "TShark object collection failed: {tshark_error}; could not finish collection progress: {phase_error}"
        ))
        .into()),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Coordinates indexed capture replay, batching, prepublish context, and ordered collection"
)]
fn collect_flow_cases(
    indexed: &workbench::full_source::IndexedSource,
    options: &ExportOptions,
    collection: &mut CaseCollection,
    context: &RecoveryContext<'_>,
    pool: &rayon::ThreadPool,
    staging: &Path,
) -> Result<workbench::full_source::FullSourceCoverage, Box<dyn Error>> {
    let native_cache = context.cache.filter(|_| !context.options.no_cache);
    let source_id = indexed.receipt.source_id.as_str();
    let source_label = workbench::full_source::source_label(&options.capture);
    let worker_count = pool.current_num_threads();
    let mut batch = Vec::with_capacity(worker_count);
    let flush_batch = |batch: &mut Vec<PendingCase>,
                       collection: &mut CaseCollection|
     -> Result<(), Box<dyn Error>> {
        // Earlier members can only reduce the space available when this batch is committed
        let coverage = collection.evidence.coverage();
        let prepublish = PrepublishContext {
            base_ordinal: coverage.selected_cases,
            source_id,
            source_label,
            available: coverage
                .budget_bytes
                .saturating_sub(coverage.retained_bytes),
        };
        process_case_batch_with_prepublish(
            batch,
            pool,
            staging,
            context,
            Some(prepublish),
            |mut case| {
                // Bind the request's basename after cached recovery and before evidence identity is written
                if !case.source_rebound && case.recovery.graph.is_none() {
                    processing::case_mut(&mut case.item)
                        .rebind_source_label(source_id, source_label)?;
                }
                collect_recovered_case(case, collection)
            },
        )
    };
    let analysis = workbench::full_source::analyze_indexed_source_with_replay(
        &indexed.store,
        &indexed.receipt,
        workbench::full_source::IndexedAnalysisOptions {
            limits: Limits::default(),
            include_cohorts: true,
        },
        workbench::full_source::IndexedAnalysisContext {
            cache: native_cache,
            job: context.job,
            strict_cache: context.options.strict_cache,
        },
        |selection| {
            if options.resume && options.workspace.is_some() {
                super::recovery_cache::replay_selection(selection, context)
            } else {
                Ok(None)
            }
        },
        |mut item, replay| {
            if let Some(job) = context.job
                && let Some(counter) = processing::progress_counter(&item)
            {
                job.increment(counter, 1)?;
            }
            if let Some((scope, recovery)) = replay {
                // Finish earlier misses before streaming a later sealed generation
                flush_batch(&mut batch, collection)?;
                let mut case = RecoveredCase {
                    item,
                    scope,
                    recovery,
                    precompressed: None,
                    source_rebound: false,
                };
                if case.recovery.graph.is_none() {
                    processing::case_mut(&mut case.item)
                        .rebind_source_label(source_id, source_label)?;
                }
                return collect_recovered_case(case, collection);
            }
            // A workspace pins the capture path. Bind it before the first durable
            // snapshot so both fresh and resumed publication use exactly this label
            if options.workspace.is_some() {
                processing::case_mut(&mut item).rebind_source_label(source_id, source_label)?;
            }
            let pending = PendingCase::new(item)?;
            batch.push(pending);
            if batch_ready(&mut batch, worker_count, context.memory)? {
                flush_batch(&mut batch, collection)?;
            }
            Ok(())
        },
    );
    let analysis = analysis.and_then(|coverage| {
        flush_batch(&mut batch, collection)?;
        Ok(coverage)
    });
    let coverage = analysis?;
    add_source_limitations(&mut collection.limitations, &coverage.source)?;
    Ok(coverage)
}

#[derive(Debug)]
struct CaptureAnalysisError {
    capture: PathBuf,
    source: Box<dyn Error>,
}

impl fmt::Display for CaptureAnalysisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "could not analyze {}: {}",
            self.capture.display().to_string().escape_debug(),
            self.source.to_string().escape_debug()
        )?;
        if matches!(
            crate::memory_error::find(self.source.as_ref()),
            Some(MemoryError::Limit { .. } | MemoryError::Pressure { .. })
        ) {
            formatter
                .write_str(". Retry with --jobs 1 or increase --memory-limit if capacity allows")?;
        }
        Ok(())
    }
}

impl Error for CaptureAnalysisError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

fn collect_recovered_case(
    case: RecoveredCase,
    collection: &mut CaseCollection,
) -> Result<(), Box<dyn Error>> {
    let RecoveredCase {
        item,
        recovery,
        mut scope,
        precompressed,
        ..
    } = case;
    // Publish suffixes after recovery so they affect the Case identity, never the lookup key
    scope
        .as_object_mut()
        .ok_or("invalid recovery scope")?
        .insert(
            "blocked_frames".into(),
            serde_json::to_value(&recovery.blocked_frames)?,
        );
    match item {
        workbench::full_source::FullSourceItem::Flow(analysis) => {
            collect_flow_case(&analysis, &recovery, &scope, precompressed, collection)
        }
        workbench::full_source::FullSourceItem::FlowPage(page) => {
            collect_flow_page_case(&page, &recovery, &scope, precompressed, collection)
        }
        workbench::full_source::FullSourceItem::Cohort(cohort) => {
            collect_cohort_case(&cohort, &recovery, &scope, precompressed, collection)
        }
    }
}

fn collect_flow_case(
    analysis: &workbench::full_source::FlowAnalysis,
    recovery: &CachedRecovery,
    scope: &serde_json::Value,
    precompressed: Option<PrecompressedEvidence>,
    collection: &mut CaseCollection,
) -> Result<(), Box<dyn Error>> {
    let flow_id = analysis.flow.id;
    collection.recovery.merge(&recovery.coverage)?;
    for omission in &recovery.omissions {
        collection.limitations.push(
            Some(flow_id),
            format!("Default recovery omission: {omission}"),
        )?;
    }
    let omissions = analysis.coverage.reconstruction_omissions;
    if analysis.coverage.omitted_records != 0 || omissions.has_omissions() {
        let limits = retention_limit_names(&analysis.coverage.retention_limits);
        collection.limitations.push_with_impact(
            Some(flow_id),
            format!(
                "Flow analysis selected {} records, retained {}, and omitted {}; retention ceilings reached: {limits}; reconstruction omissions: {} TCP records, {} fragments, {} ranges, {} TCP byte positions affected by omitted observations, span limits, or rejected ranges, {} TCP observations, {} fragment byte positions affected by omitted observations, span limits, or rejected ranges, {} fragment observations, {} state observations, {} unmeasured ranges",
                analysis.coverage.selected_records,
                analysis.coverage.retained_records,
                analysis.coverage.omitted_records,
                omissions.omitted_tcp_records,
                omissions.omitted_fragments,
                omissions.omitted_sequence_ranges,
                omissions.omitted_tcp_bytes,
                omissions.omitted_tcp_observations,
                omissions.omitted_fragment_bytes,
                omissions.omitted_fragment_observations,
                omissions.omitted_state_observations,
                omissions.unmeasured_omitted_ranges
            ),
            false,
        )?;
    }
    collect_flow_case_artifacts_and_limitations(
        &analysis.result.case,
        &analysis.flow,
        recovery,
        scope,
        precompressed,
        collection,
    )
}

fn collect_flow_page_case(
    page: &workbench::full_source::SupplementaryFlowPage,
    recovery: &CachedRecovery,
    scope: &serde_json::Value,
    precompressed: Option<PrecompressedEvidence>,
    collection: &mut CaseCollection,
) -> Result<(), Box<dyn Error>> {
    let flow_id = page.flow.id;
    collection.recovery.merge(&recovery.coverage)?;
    for omission in &recovery.omissions {
        collection.limitations.push(
            Some(flow_id),
            format!(
                "Flow page {} (packets {}–{}): default recovery omission: {omission}",
                page.page_index, page.first_packet, page.last_packet
            ),
        )?;
    }
    collection.limitations.push_with_impact(
        Some(flow_id),
        format!(
            "Flow page {} (packets {}–{}): selected records {}, retained records {}, omitted records {}; TCP/session/application state was not joined across page boundaries",
            page.page_index,
            page.first_packet,
            page.last_packet,
            page.selected_records,
            page.retained_records,
            page.omitted_records
        ),
        false,
    )?;
    collect_flow_case_artifacts_and_limitations(
        &page.result.case,
        &page.flow,
        recovery,
        scope,
        precompressed,
        collection,
    )
}

fn collect_flow_case_artifacts_and_limitations(
    case: &Case,
    flow: &l2_workbench::store::Flow,
    recovery: &CachedRecovery,
    scope: &serde_json::Value,
    precompressed: Option<PrecompressedEvidence>,
    collection: &mut CaseCollection,
) -> Result<(), Box<dyn Error>> {
    let origin = CaseLimitationOrigin::Flow(flow.id);
    let input = recovery
        .graph
        .as_ref()
        .map_or(EvidenceInput::Resident(case), EvidenceInput::Stored);
    let case_id = record_case_evidence(
        &mut collection.evidence,
        input,
        recovery,
        scope,
        precompressed,
        origin,
        &mut collection.limitations,
    )?;
    collect_case_artifacts(
        &mut collection.artifacts,
        input,
        collection.job,
        flow,
        case_id.as_deref(),
        scope,
        collection.memory,
    )?;
    collect_limitations(input, origin, collection)
}

// Keep the lead of a bounded diagnostic available for the report and its blocker.
// The full ordered membership is retained in the published Case scope
pub(super) fn cohort_label(ids: impl ExactSizeIterator<Item = i64>) -> String {
    let count = ids.len();
    let prefix: Vec<_> = ids.take(6).collect();
    if count > prefix.len() {
        format!(
            "IP-pair cohort flows {prefix:?} and {} more",
            count - prefix.len()
        )
    } else {
        format!("IP-pair cohort flows {prefix:?}")
    }
}

fn collect_cohort_case(
    cohort: &workbench::full_source::CohortAnalysis,
    recovery: &CachedRecovery,
    scope: &serde_json::Value,
    precompressed: Option<PrecompressedEvidence>,
    collection: &mut CaseCollection,
) -> Result<(), Box<dyn Error>> {
    let cohort_label = cohort_label(cohort.member_flows.iter().map(|flow| flow.id));
    collection.recovery.merge(&recovery.coverage)?;
    for omission in &recovery.omissions {
        collection.limitations.push(
            None,
            format!("{cohort_label}: Default recovery omission: {omission}"),
        )?;
    }
    let input = recovery.graph.as_ref().map_or(
        EvidenceInput::Resident(&cohort.result.case),
        EvidenceInput::Stored,
    );
    let case_id = record_case_evidence(
        &mut collection.evidence,
        input,
        recovery,
        scope,
        precompressed,
        CaseLimitationOrigin::Cohort(&cohort_label),
        &mut collection.limitations,
    )?;
    collect_cohort_artifacts(
        &mut collection.artifacts,
        input,
        collection.job,
        cohort,
        case_id.as_deref(),
        scope,
        collection.memory,
    )?;
    collect_limitations(
        input,
        CaseLimitationOrigin::Cohort(&cohort_label),
        collection,
    )
}

fn collect_limitations(
    input: EvidenceInput<'_>,
    origin: CaseLimitationOrigin<'_>,
    collection: &mut CaseCollection<'_>,
) -> Result<(), Box<dyn Error>> {
    // The sidecar assigns an ordinal even when its storage budget omits this Case
    let ordinal = collection.evidence.coverage().selected_cases;
    match input {
        EvidenceInput::Resident(case) => {
            for message in case.limitations() {
                collection
                    .limitations
                    .push_case_limitation(ordinal, origin, message)?;
            }
        }
        EvidenceInput::Stored(graph) => {
            let mut after = 0;
            loop {
                if let Some(job) = collection.job {
                    job.check_cancelled()?;
                }
                let rows = graph.limitation_page(after, 256)?;
                if rows.is_empty() {
                    break;
                }
                for (id, message) in rows {
                    collection
                        .limitations
                        .push_case_limitation(ordinal, origin, &message)?;
                    after = id;
                }
            }
        }
    }
    Ok(())
}

fn record_case_evidence(
    evidence: &mut EvidenceSidecar,
    input: EvidenceInput<'_>,
    recovery: &CachedRecovery,
    scope: &serde_json::Value,
    precompressed: Option<PrecompressedEvidence>,
    origin: CaseLimitationOrigin<'_>,
    limitations: &mut LimitationSpool,
) -> Result<Option<String>, Box<dyn Error>> {
    let result = if let Some(pre) = precompressed {
        evidence.record_precompressed(pre)?
    } else {
        // Bind the ledger to the Case digest once, without copying it to each artifact
        let mut stored = scope.clone();
        let fields = stored.as_object_mut().ok_or("invalid Case scope")?;
        fields.insert(
            "recovery_ledger".into(),
            serde_json::to_value(recovery.coverage)?,
        );
        fields.insert(
            "task_dispositions".into(),
            serde_json::Value::String(recovery.task_dispositions.clone()),
        );
        evidence.record_case(input, &stored)?
    };
    if result.retained {
        return Ok(Some(result.case_id));
    }
    let coverage = evidence.coverage();
    let message = format!(
        "Case ordinal {}: Case {} was omitted from {} as one complete record ({} compressed bytes; {} logical JSONL bytes); aggregate evidence storage budget is {} bytes",
        coverage.selected_cases,
        result.case_id,
        super::evidence::SIDECAR_FILE_NAME,
        result.compressed_bytes,
        result.encoded_bytes,
        coverage.budget_bytes
    );
    match origin {
        CaseLimitationOrigin::Flow(flow_id) => limitations.push(Some(flow_id), message)?,
        CaseLimitationOrigin::Cohort(label) => {
            limitations.push(None, format!("{label}: {message}"))?;
        }
    }
    Ok(None)
}

fn collect_tshark_objects(
    capture: &Path,
    indexed: &workbench::full_source::IndexedSource,
    staging: &Path,
    source: &workbench::full_source::SourceCoverage,
    artifacts: &mut ArtifactCollection,
    budget: workbench::ObjectExportBudget,
    context: &RecoveryContext<'_>,
) -> Result<(tshark_objects::Collection, Option<String>), Box<dyn Error>> {
    let job = context.job;
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    match workbench::export_tshark_objects_with_job(capture, indexed, staging, budget, job) {
        Ok(objects) => {
            let result =
                collect_matching_tshark_snapshot(source, &objects, artifacts, context.memory)?;
            if let Some(job) = job {
                job.check_cancelled()?;
            }
            // The private snapshot stays alive until every selected object is staged
            objects.temporary_directory.close()?;
            Ok(result)
        }
        Err(error) if job.is_some_and(l2_workbench::job::Job::is_cancelled) => Err(error),
        Err(error) => Ok((
            tshark_objects::Collection::default(),
            Some(error.to_string()),
        )),
    }
}

pub(super) fn collect_matching_tshark_snapshot(
    source: &workbench::full_source::SourceCoverage,
    objects: &workbench::ExportObjectSet,
    artifacts: &mut ArtifactCollection,
    memory: Option<&MemoryBudget>,
) -> Result<(tshark_objects::Collection, Option<String>), Box<dyn Error>> {
    let identity_matches = capture_identity_matches(source, &objects.source_identity);
    let mut collection = if identity_matches {
        tshark_objects::collect(
            &objects.directories,
            artifacts,
            objects.budget.temporary_files,
            memory,
        )?
    } else {
        tshark_objects::Collection::default()
    };
    collection.export_status = Some(objects.status);
    collection.export_budget = Some(objects.budget);
    collection.export_usage = Some(objects.usage);
    collection.containment = objects.containment;
    collection.issues.extend(objects.issues.iter().cloned());
    let mismatch = (!identity_matches).then(|| {
        String::from(
            "capture changed between full-source ingest and the TShark snapshot; TShark objects were omitted",
        )
    });
    Ok((collection, mismatch))
}

pub(super) fn capture_identity_matches(
    source: &workbench::full_source::SourceCoverage,
    identity: &SourceIdentity,
) -> bool {
    source.bytes == identity.length
        && source.source_id.strip_prefix("sha256:") == Some(identity.sha256.as_str())
}
