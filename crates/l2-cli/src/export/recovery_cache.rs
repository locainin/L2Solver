//! Cache exact per-scope default recovery results

mod blocked;
mod metadata_memory;
mod omissions;

pub use blocked::BlockedFrame;

use super::coverage::{RecoveryCaseKind, RecoveryCoverage};
use crate::{
    arguments::{RecoveryOptions, RecoveryProfile},
    input, workbench,
};
use l2_workbench::{
    evidence::{
        Case, CaseSnapshotLimits, CaseSnapshotUsage, DiskGraph, EvidenceError, GraphRead,
        MAX_CASE_JSON_BYTES,
    },
    job::{
        CacheFallbackKind, CacheStage, Counter, Job, MemoryBudget, MemoryLease, PhaseState,
        cache::{
            Cache, CacheEntry, CacheError, CacheReadPolicy, Lease, SourceIdentity, StageKey,
            StageStatus,
        },
    },
    recovery::{proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION, xor::XOR_PROPOSAL_FORMAT_VERSION},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    error::Error,
    fmt,
    io::{self, Read},
};

// Advance when recovery eligibility, generation, cohorting, or parser constraints change
// Application semantics also belong to this stage's identity
// Work accounting changes belong here when they alter which searches can finish
// Terminal-result policy changes must not replay earlier resumable entries
// Capture indexing and native reconstruction keep their separate upstream versions
// Version 52 distinguishes the fast fallback after an HTTP chunk budget stop
pub(super) const RECOVERY_STAGE_VERSION: u32 = 52;
const RECOVERY_STAGE: &str = "default_case_recovery";
const RECOVERY_ALGORITHM: &str = "l2-default-case-recovery";
const CASE_FILE: &str = "case.json";
const DISK_GRAPH_FORMAT: u32 = 2;
const CASE_SNAPSHOT_FORMAT: u32 = crate::case_snapshot::STORAGE_FORMAT;

#[cfg(test)]
#[path = "../../tests/export/recovery_cache.rs"]
mod tests;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Shared inputs for one per-Case recovery stage
pub(super) struct RecoveryContext<'a> {
    pub(super) cache: Option<&'a Cache>,
    pub(super) job: Option<&'a Job>,
    pub(super) memory: Option<&'a MemoryBudget>,
    pub(super) options: &'a RecoveryOptions,
}

/// Cached or freshly computed coverage and user-visible recovery omissions
pub(super) struct CachedRecovery {
    // Native analysis completeness predates recovery and may differ from it
    native_complete: Option<bool>,
    // Hold the same read snapshot from the committed generation through publication
    pub(super) graph: Option<DiskGraph>,
    pub(super) coverage: RecoveryCoverage,
    pub(super) omissions: Vec<String>,
    pub(super) task_dispositions: String,
    pub(super) blocked_frames: Vec<BlockedFrame>,
    // The retained strings are dropped before their allocation charge
    _omissions_memory: Option<MemoryLease>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryMetadata {
    #[serde(default)]
    native_complete: Option<bool>,
    coverage: RecoveryCoverage,
    task_dispositions: String,
    #[serde(rename = "omissions")]
    _omissions: serde::de::IgnoredAny,
    #[serde(default, rename = "blocked_frames")]
    _blocked_frames: serde::de::IgnoredAny,
    #[serde(default, deserialize_with = "deserialize_metadata_field")]
    case_storage_format: MetadataField<u32>,
    #[serde(default, deserialize_with = "deserialize_metadata_field")]
    case_snapshot_usage: MetadataField<CaseSnapshotUsage>,
}

#[derive(Default)]
enum MetadataField<T> {
    // Only absent fields identify the older JSON format; explicit null is invalid
    #[default]
    Missing,
    Null,
    Value(T),
}

fn deserialize_metadata_field<'de, D, T>(
    deserializer: D,
) -> std::result::Result<MetadataField<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
        .map(|value| value.map_or_else(|| MetadataField::Null, MetadataField::Value))
}

#[derive(Serialize)]
struct RecoveryMetadataRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    native_complete: Option<bool>,
    coverage: &'a RecoveryCoverage,
    task_dispositions: &'a str,
    omissions: &'a [String],
    #[serde(skip_serializing_if = "<[BlockedFrame]>::is_empty")]
    blocked_frames: &'a [BlockedFrame],
    case_storage_format: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_snapshot_usage: Option<&'a CaseSnapshotUsage>,
}

/// Consult the sealed generation before reading or constructing a native Case
pub(super) fn replay_selection(
    selection: workbench::full_source::IndexedSelection<'_>,
    context: &RecoveryContext<'_>,
) -> Result<Option<workbench::full_source::SelectionReplay<(Value, CachedRecovery)>>> {
    let Some(cache) = context.cache.filter(|_| !context.options.no_cache) else {
        return Ok(None);
    };
    if let Some(job) = context.job {
        job.check_cancelled()?;
    }
    let (kind, scope) = super::processing::selection_scope(selection)?;
    let key = recovery_key(kind, &scope, context.options)?;
    let Some((case, recovery)) = lookup_result(cache, &key, source_id(&scope)?, kind, context)?
    else {
        return Ok(None);
    };
    // Older entries may need native analysis to recover the original completion flag
    let (Some(graph), Some(complete)) = (&recovery.graph, recovery.native_complete) else {
        return Ok(None);
    };
    let coverage = workbench::full_source::sealed_selection_coverage(
        selection.selected_records(),
        graph,
        complete,
        context.job,
    )?;
    count_cache_hit(context.job)?;
    Ok(Some(workbench::full_source::SelectionReplay {
        result: l2_workbench::investigation::BuildResult { case, complete },
        coverage,
        recovered: (scope, recovery),
    }))
}

/// Recover one flow or cohort Case, reusing only an exact matching stage result
pub(super) fn recover(
    case: &mut Case,
    kind: RecoveryCaseKind,
    native_complete: Option<bool>,
    scope: &Value,
    context: &RecoveryContext<'_>,
    temporary_parent: &std::path::Path,
) -> Result<CachedRecovery> {
    let source_id = source_id(scope)?;
    require_case_source(case, source_id)?;
    let key = recovery_key(kind, scope, context.options)?;
    let cache = context.cache.filter(|_| !context.options.no_cache);

    if let Some(cache) = cache {
        if let Some((cached_case, result)) = lookup_result(cache, &key, source_id, kind, context)? {
            count_cache_hit(context.job)?;
            *case = cached_case;
            return Ok(result);
        }
        count_cache_miss(context.job, kind)?;
    }

    // A cache miss or unavailable lease must never shrink the analysis plan
    // The paged policy uses a 64-bit work ledger even in disposable runs
    if cfg!(target_pointer_width = "64") {
        case.enable_paged_relationships();
    }
    let mut lease = recovery_lease(cache, &key, context)?;
    let recovery_job = context
        .job
        .map(|job| job.work_scope(key.as_str()))
        .transpose()?;
    let mut resume = lease
        .as_mut()
        .map(|lease| workbench::RecoveryResume::new(lease, context.options, context.memory));
    let summary = workbench::recover_case_with_job(
        case,
        context.options.profile,
        context.options.memory_limit,
        recovery_job.as_ref(),
        context.memory,
        resume.as_mut(),
        temporary_parent,
    )?;
    drop(resume);
    let mut result = completed_result(summary, kind, native_complete, context)?;

    if let Some(lease) = lease {
        let error = match store_result(lease, case, &result, context.options, context.memory) {
            Ok(graph) => {
                if graph.is_some() {
                    // The committed snapshot owns all later reads, including
                    // ordered publication while another worker is recovering
                    *case = Case::new();
                }
                result.graph = graph;
                return Ok(result);
            }
            Err(error) => error,
        };
        if context.options.strict_cache || crate::memory_error::find(error.as_ref()).is_some() {
            return Err(error);
        }
        let fallback = cache_commit_fallback_kind(error.as_ref());
        note_cache_fallback(
            context.job,
            fallback,
            format_args!("{}", cache_commit_fallback_detail(fallback)),
        )?;
    }
    Ok(result)
}

fn completed_result(
    mut summary: workbench::RecoveryRunSummary,
    kind: RecoveryCaseKind,
    native_complete: Option<bool>,
    context: &RecoveryContext<'_>,
) -> Result<CachedRecovery> {
    let mut coverage = RecoveryCoverage::default();
    coverage.record(&summary, kind)?;
    if summary.memory_limited
        && let Some(job) = context.job
    {
        set_current_for(
            job,
            "Memory pressure skipped recovery work. This Case will not be cached",
        )?;
    }
    let (omissions, mut omissions_memory) = omissions::collect(
        summary.omissions().iter().map(Ok::<_, Box<dyn Error>>),
        context.memory,
    )?;
    let mut blocked_frames = blocked::capture(summary.omissions(), &mut omissions_memory)?;
    blocked::check(&mut blocked_frames, coverage.unexamined_frame_occurrences)?;
    // Copied omissions keep their own charge before the checkpoint admission is released
    let task_dispositions = std::mem::take(&mut summary.task_dispositions);
    drop(summary);
    charge_dispositions(&mut omissions_memory, &task_dispositions)?;
    Ok(CachedRecovery {
        native_complete,
        graph: None,
        task_dispositions,
        coverage,
        omissions,
        blocked_frames,
        _omissions_memory: omissions_memory,
    })
}

fn recovery_lease(
    cache: Option<&Cache>,
    key: &StageKey,
    context: &RecoveryContext<'_>,
) -> Result<Option<Lease>> {
    Ok(match cache {
        Some(cache) => match cache.lease(key) {
            Ok(lease) => Some(lease),
            Err(error)
                if context.options.strict_cache || crate::memory_error::find(&error).is_some() =>
            {
                return Err(error.into());
            }
            Err(_) => {
                note_cache_fallback(
                    context.job,
                    CacheFallbackKind::LeaseUnavailable,
                    format_args!("recovery cache write lease unavailable"),
                )?;
                None
            }
        },
        None => None,
    })
}

fn lookup_result(
    cache: &Cache,
    key: &StageKey,
    source_id: &str,
    kind: RecoveryCaseKind,
    context: &RecoveryContext<'_>,
) -> Result<Option<(Case, CachedRecovery)>> {
    if context.options.refresh {
        return Ok(None);
    }
    // A terminal search can retain partial coverage under its exact profile and limits
    // Unfinished work is restored through its execution checkpoint instead
    match cache.lookup(key, CacheReadPolicy::CompleteOnly) {
        Ok(Some(entry)) => {
            match cached_result(&entry, source_id, kind, context.options, context.memory) {
                Ok(result) => return Ok(Some(result)),
                Err(error)
                    if context.options.strict_cache
                        || crate::memory_error::find(error.as_ref()).is_some() =>
                {
                    return Err(error);
                }
                Err(_) => note_cache_fallback(
                    context.job,
                    CacheFallbackKind::InvalidEntry,
                    format_args!("cached Case could not be restored"),
                )?,
            }
        }
        Err(error)
            if context.options.strict_cache || crate::memory_error::find(&error).is_some() =>
        {
            return Err(error.into());
        }
        Err(_) => note_cache_fallback(
            context.job,
            CacheFallbackKind::LookupFailed,
            format_args!("recovery cache lookup failed"),
        )?,
        Ok(None) => {}
    }
    Ok(None)
}

fn note_cache_fallback(
    job: Option<&Job>,
    kind: CacheFallbackKind,
    detail: fmt::Arguments<'_>,
) -> Result<()> {
    if let Some(job) = job {
        job.record_cache_fallback(CacheStage::CaseRecovery, kind, detail)?;
    }
    Ok(())
}

fn cache_commit_fallback_kind(error: &(dyn Error + 'static)) -> CacheFallbackKind {
    if matches!(
        error.downcast_ref::<EvidenceError>(),
        Some(EvidenceError::CaseTooLarge { .. })
    ) {
        return CacheFallbackKind::CommitCaseTooLarge;
    }
    if let Some(cache_error) = error.downcast_ref::<CacheError>() {
        return match cache_error {
            CacheError::MetadataTooLarge { .. } => CacheFallbackKind::CommitMetadataTooLarge,
            CacheError::QuotaExceeded { .. } => CacheFallbackKind::CommitQuotaExceeded,
            CacheError::Io(_) => CacheFallbackKind::CommitStorageIo,
            _ => CacheFallbackKind::CommitFailed,
        };
    }
    if error.downcast_ref::<io::Error>().is_some()
        || matches!(
            error.downcast_ref::<EvidenceError>(),
            Some(EvidenceError::WriteFailed)
        )
    {
        return CacheFallbackKind::CommitStorageIo;
    }
    CacheFallbackKind::CommitFailed
}

const fn cache_commit_fallback_detail(kind: CacheFallbackKind) -> &'static str {
    match kind {
        CacheFallbackKind::CommitCaseTooLarge => {
            "recovery Case snapshot exceeds its storage or memory limit"
        }
        CacheFallbackKind::CommitMetadataTooLarge => "recovery cache metadata exceeds its limit",
        CacheFallbackKind::CommitQuotaExceeded => "recovery cache quota exceeded",
        CacheFallbackKind::CommitStorageIo => "recovery cache storage I/O failed",
        _ => "recovery cache write failed",
    }
}

fn recovery_key(
    kind: RecoveryCaseKind,
    scope: &Value,
    options: &RecoveryOptions,
) -> Result<StageKey> {
    let source = SourceIdentity::from_sha256(
        source_id(scope)?
            .strip_prefix("sha256:")
            .ok_or("recovery scope source identity is not SHA-256")?,
    )?;
    let policy = json!({
        "native_case_version": workbench::full_source::NATIVE_CASE_VERSION,
        "transform_proposal_version": TRANSFORM_PROPOSAL_FORMAT_VERSION,
        "xor_proposal_version": XOR_PROPOSAL_FORMAT_VERSION,
        "kind": kind_name(kind),
        "profile": profile_name(options.profile),
        "memory_limit_bytes": options.memory_limit,
        "scope": scope,
    });
    Ok(StageKey::new(
        RECOVERY_STAGE,
        RECOVERY_STAGE_VERSION,
        RECOVERY_ALGORITHM,
        &policy,
        &source,
        &[],
    )?)
}

fn charge_dispositions(memory: &mut Option<MemoryLease>, text: &String) -> Result<()> {
    if let Some(memory) = memory {
        let bytes = memory
            .bytes()
            .checked_add(u64::try_from(text.capacity())?)
            .ok_or("task disposition memory overflow")?;
        memory.try_resize(bytes)?;
    }
    Ok(())
}

fn cached_result(
    entry: &CacheEntry,
    expected_source_id: &str,
    kind: RecoveryCaseKind,
    options: &RecoveryOptions,
    memory: Option<&MemoryBudget>,
) -> Result<(Case, CachedRecovery)> {
    // Deserialize scalar coverage from the pinned metadata without cloning its JSON tree
    let metadata = RecoveryMetadata::deserialize(entry.metadata())?;
    let case_storage_format = metadata.case_storage_format;
    let case_snapshot_usage = metadata.case_snapshot_usage;
    let values = entry
        .metadata()
        .get("omissions")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_cache("cached recovery omissions are not an array"))?;
    let (omissions, mut omissions_memory) = omissions::collect(
        values.iter().map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid_cache("cached recovery omission is not text"))
        }),
        memory,
    )?;
    let blocked_frames = blocked::restore(entry.metadata(), &mut omissions_memory)?;
    if !metadata
        .coverage
        .matches_dispositions(&metadata.task_dispositions)
    {
        return Err(invalid_cache("invalid cached recovery ledger dispositions"));
    }
    charge_dispositions(&mut omissions_memory, &metadata.task_dispositions)?;
    let mut result = CachedRecovery {
        native_complete: metadata.native_complete,
        graph: None,
        task_dispositions: metadata.task_dispositions,
        coverage: metadata.coverage,
        omissions,
        blocked_frames,
        _omissions_memory: omissions_memory,
    };
    blocked::check(
        &mut result.blocked_frames,
        result.coverage.unexamined_frame_occurrences,
    )?;
    validate_cached_coverage(&result, kind)?;
    let (case, graph) = read_cached_case(
        entry,
        case_storage_format,
        case_snapshot_usage,
        snapshot_limits(options),
        memory,
    )?;
    let complete = checked_collection_flag(graph.as_ref(), &case, expected_source_id)?;
    result.graph = graph;
    let incomplete_case_count = match kind {
        RecoveryCaseKind::Flow => {
            result
                .coverage
                .flow_cases_with_incomplete_case_evidence_collection
        }
        RecoveryCaseKind::Cohort => {
            result
                .coverage
                .cohort_cases_with_incomplete_case_evidence_collection
        }
    };
    if incomplete_case_count != u64::from(!complete) {
        return Err(invalid_cache(
            "cached recovery coverage disagrees with the Case collection flag",
        ));
    }
    Ok((case, result))
}

fn checked_collection_flag(
    graph: Option<&DiskGraph>,
    case: &Case,
    expected_source_id: &str,
) -> Result<bool> {
    if let Some(graph) = graph {
        let mut after = 0;
        loop {
            let sources = graph.source_page(after, 8)?;
            if sources
                .iter()
                .any(|(_, source)| source.id == expected_source_id)
            {
                break;
            }
            after = sources
                .last()
                .ok_or_else(|| {
                    invalid_cache(
                        "recovery graph does not contain the scoped strong source identity",
                    )
                })?
                .0;
        }
        Ok(graph.metadata()?.collection_complete)
    } else {
        require_case_source(case, expected_source_id)?;
        Ok(case.collection_complete())
    }
}

fn validate_cached_coverage(result: &CachedRecovery, kind: RecoveryCaseKind) -> Result<()> {
    let coverage = &result.coverage;
    let (flow_cases, cohort_cases) = match kind {
        RecoveryCaseKind::Flow => (1, 0),
        RecoveryCaseKind::Cohort => (0, 1),
    };
    if coverage.memory_limited_cases != 0
        || coverage.flow_cases != flow_cases
        || coverage.cohort_cases != cohort_cases
        || !coverage.matches_total(1)
        || u64::try_from(result.omissions.len())? != coverage.omissions
    {
        return Err(invalid_cache(
            "recovery coverage does not describe one matching Case",
        ));
    }
    Ok(())
}

fn read_cached_case(
    entry: &CacheEntry,
    storage_format: MetadataField<u32>,
    usage: MetadataField<CaseSnapshotUsage>,
    limits: CaseSnapshotLimits,
    memory: Option<&MemoryBudget>,
) -> Result<(Case, Option<DiskGraph>)> {
    match (storage_format, usage) {
        (MetadataField::Missing, MetadataField::Missing) if memory.is_none() => {
            Ok((read_legacy_case(entry, limits)?, None))
        }
        (MetadataField::Value(CASE_SNAPSHOT_FORMAT), MetadataField::Value(usage)) => Ok((
            crate::case_snapshot::read(entry, usage, limits, memory)?,
            None,
        )),
        (MetadataField::Value(DISK_GRAPH_FORMAT), MetadataField::Missing) => {
            let graph = crate::case_snapshot::database::open(entry.directory())?;
            // Verify the pinned database in pages. A completed recovery has
            // no mutable executor to restore, even on a resumed extraction
            graph.verify()?;
            Ok((Case::new(), Some(graph)))
        }
        _ => Err(invalid_cache("recovery Case storage metadata is invalid")),
    }
}

fn read_legacy_case(entry: &CacheEntry, limits: CaseSnapshotLimits) -> Result<Case> {
    let path = entry.directory().join(CASE_FILE);
    let file = input::regular_no_follow(&path)?;
    let maximum = u64::try_from(MAX_CASE_JSON_BYTES)?
        .min(limits.maximum_decoded_bytes())
        .min(limits.maximum_storage_bytes());
    let file_bytes = file.metadata()?.len();
    if file_bytes > maximum {
        return Err(invalid_cache(
            "cached legacy recovery Case exceeds its size limit",
        ));
    }
    let probe = maximum
        .checked_add(1)
        .ok_or("Case JSON size limit overflow")?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::try_from(file_bytes)?)?;
    file.take(probe).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > maximum {
        return Err(invalid_cache(
            "cached legacy recovery Case exceeds its size limit",
        ));
    }
    Ok(Case::from_json(&bytes)?)
}

fn store_result(
    lease: Lease,
    case: &Case,
    result: &CachedRecovery,
    options: &RecoveryOptions,
    memory: Option<&MemoryBudget>,
) -> Result<Option<DiskGraph>> {
    // Search ceilings are repeatable. A denial caused by competing workers is not
    if result.coverage.memory_limited_cases != 0 {
        return Ok(None);
    }
    // The lease publishes the graph and its coverage together. Drop the writer
    // before hashing the generation so no transient journal can enter the manifest
    let (format, usage) = if lease.is_dedicated_job() || case.requires_disk_graph() {
        crate::case_snapshot::database::save(lease.directory(), case, memory)?;
        (DISK_GRAPH_FORMAT, None)
    } else {
        let usage = crate::case_snapshot::write(&lease, case, snapshot_limits(options), memory)?;
        (CASE_SNAPSHOT_FORMAT, Some(usage))
    };
    let metadata = RecoveryMetadataRef {
        native_complete: result
            .native_complete
            .filter(|_| format == DISK_GRAPH_FORMAT),
        coverage: &result.coverage,
        task_dispositions: &result.task_dispositions,
        omissions: &result.omissions,
        blocked_frames: &result.blocked_frames,
        case_storage_format: format,
        case_snapshot_usage: usage.as_ref(),
    };
    // The JSON value owns its own copy before the cache takes over its accounting
    let (metadata, metadata_memory) = metadata_memory::encode(&metadata, memory)?;
    // This path follows a successful executor return, so the selected work has finished
    // Source gaps and search limits remain partial claims in the coverage metadata
    let entry = if let Some(reservation) = metadata_memory {
        lease.commit_with_reserved_metadata(StageStatus::Complete, metadata, reservation)?
    } else {
        lease.commit(StageStatus::Complete, metadata)?
    };
    (format == DISK_GRAPH_FORMAT)
        .then(|| crate::case_snapshot::database::open(entry.directory()))
        .transpose()
}

const fn snapshot_limits(options: &RecoveryOptions) -> CaseSnapshotLimits {
    CaseSnapshotLimits::new(options.cache_max_bytes, options.memory_limit)
}

fn count_cache_hit(job: Option<&Job>) -> Result<()> {
    let Some(job) = job else {
        return Ok(());
    };
    job.increment(Counter::CacheHits, 1)?;
    set_current_for(job, "reused cached Case recovery")?;
    Ok(())
}

fn count_cache_miss(job: Option<&Job>, kind: RecoveryCaseKind) -> Result<()> {
    if let Some(job) = job {
        job.increment(Counter::CacheMisses, 1)?;
        set_current_for(job, &format!("recovering {} Case", kind_name(kind)))?;
    }
    Ok(())
}

fn set_current_for(job: &Job, message: &str) -> Result<()> {
    let snapshot = job.progress_snapshot()?;
    let Some(phase) = snapshot.current_phase else {
        return Ok(());
    };
    if snapshot
        .phase(phase)
        .is_some_and(|progress| progress.state == PhaseState::InProgress)
    {
        job.set_current(phase, message)?;
    }
    Ok(())
}

fn source_id(scope: &Value) -> Result<&str> {
    scope
        .get("source_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "recovery scope is missing its strong source_id".into())
}

fn require_case_source(case: &Case, expected_source_id: &str) -> Result<()> {
    if case
        .sources()
        .iter()
        .any(|source| source.id == expected_source_id)
    {
        return Ok(());
    }
    Err(invalid_cache(
        "recovery Case does not contain the scoped strong source identity",
    ))
}

const fn profile_name(profile: RecoveryProfile) -> &'static str {
    match profile {
        RecoveryProfile::Fast => "fast",
        RecoveryProfile::Normal => "normal",
        RecoveryProfile::Deep => "deep",
    }
}

const fn kind_name(kind: RecoveryCaseKind) -> &'static str {
    match kind {
        RecoveryCaseKind::Flow => "flow",
        RecoveryCaseKind::Cohort => "cohort",
    }
}

fn invalid_cache(message: &'static str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}
