//! Complete native evidence cases cached by source, flow, and reconstruction limits

use super::super::invalid;
use super::{
    IndexedAnalysisContext, LEGACY_NATIVE_CASE_VERSION, NATIVE_CASE_VERSION, Result,
    count_cache_hit, count_cache_miss, source_identity,
};
use crate::case_snapshot::{self, database};
use l2_workbench::{
    evidence::{CaseSnapshotLimits, CaseSnapshotUsage, MAX_CASE_JSON_BYTES},
    investigation::BuildResult,
    job::{
        CacheFallbackKind, CacheStage, MemoryBudget,
        cache::{Cache, CacheEntry, CacheReadPolicy, StageKey, StageStatus},
    },
    reconstruction::Limits,
    store::Store,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const NATIVE_CASE_STAGE: &str = "native_case";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeCaseMetadata {
    complete: bool,
    case_storage_format: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_snapshot_usage: Option<CaseSnapshotUsage>,
}

/// Analyze a flow while reusing its complete native evidence case when available
pub fn investigate_flow(
    store: &Store,
    source_id: &str,
    flow_id: i64,
    limits: Limits,
    context: IndexedAnalysisContext<'_>,
) -> Result<BuildResult> {
    if let Some(job) = context.job {
        job.check_cancelled()?;
    }
    let Some(cache) = context.cache else {
        let result = store.investigate_flows(&[flow_id], limits)?;
        if let Some(job) = context.job {
            job.check_cancelled()?;
        }
        return Ok(result);
    };

    // Source digest, flow identity, limits, and algorithm version define a reusable case
    let source = source_identity(source_id)?;
    let policy = json!({
        "flow_ids": [flow_id],
        "limits": limits,
    });
    let version = if store.paged_cases_enabled() {
        NATIVE_CASE_VERSION
    } else {
        LEGACY_NATIVE_CASE_VERSION
    };
    let key = StageKey::new(
        NATIVE_CASE_STAGE,
        version,
        format!("l2-native-case-v{version}"),
        &policy,
        &source,
        &[],
    )?;
    match cache.lookup(&key, CacheReadPolicy::CompleteOnly) {
        Ok(Some(entry)) => match load_cached_case(&entry, source_id, store, cache.max_bytes()) {
            Ok(result) => {
                if let Some(job) = context.job {
                    job.check_cancelled()?;
                }
                count_cache_hit(context.job)?;
                return Ok(result);
            }
            Err(error) => cache_failure(context, CacheFallbackKind::InvalidEntry, error)?,
        },
        Ok(None) => {}
        Err(error) => cache_failure(context, CacheFallbackKind::LookupFailed, error.into())?,
    }

    count_cache_miss(context.job)?;
    let result = store.investigate_flows(&[flow_id], limits)?;
    if let Some(job) = context.job {
        job.check_cancelled()?;
    }
    if let Err(error) = store_cached_case(cache, &key, &result, store.memory_budget()) {
        cache_failure(context, CacheFallbackKind::CommitFailed, error)?;
    }
    Ok(result)
}

fn load_cached_case(
    entry: &CacheEntry,
    source_id: &str,
    store: &Store,
    maximum_storage_bytes: u64,
) -> Result<BuildResult> {
    let metadata = NativeCaseMetadata::deserialize(entry.metadata())?;
    let memory = store.memory_budget();
    // Only the caller can authorize a larger graph, regardless of any cache fields
    let case = match (metadata.case_storage_format, metadata.case_snapshot_usage) {
        (case_snapshot::STORAGE_FORMAT, Some(usage)) => {
            let mut case = case_snapshot::read(
                entry,
                usage,
                snapshot_limits(maximum_storage_bytes)?,
                memory,
            )?;
            if store.paged_cases_enabled() {
                case.enable_paged_relationships();
            }
            case
        }
        (database::STORAGE_FORMAT, None)
            if store.paged_cases_enabled()
                && entry.metadata().get("case_snapshot_usage").is_none() =>
        {
            database::restore_native(entry.directory(), maximum_storage_bytes, memory)?
        }
        _ => return Err(invalid("cached native Case snapshot format is unsupported")),
    };
    if !matches!(case.sources(), [source] if source.id == source_id) {
        return Err(invalid("cached native Case belongs to a different source"));
    }
    Ok(BuildResult {
        case,
        complete: metadata.complete,
    })
}

fn store_cached_case(
    cache: &Cache,
    key: &StageKey,
    result: &BuildResult,
    memory: Option<&MemoryBudget>,
) -> Result<()> {
    let lease = cache.lease(key)?;
    let (case_storage_format, case_snapshot_usage) = if result.case.requires_disk_graph() {
        database::save(lease.directory(), &result.case, memory)?;
        (database::STORAGE_FORMAT, None)
    } else {
        let usage = case_snapshot::write(
            &lease,
            &result.case,
            snapshot_limits(cache.max_bytes())?,
            memory,
        )?;
        (case_snapshot::STORAGE_FORMAT, Some(usage))
    };
    let metadata = NativeCaseMetadata {
        complete: result.complete,
        case_storage_format,
        case_snapshot_usage,
    };
    drop(lease.commit(StageStatus::Complete, serde_json::to_value(metadata)?)?);
    Ok(())
}

fn cache_failure(
    context: IndexedAnalysisContext<'_>,
    kind: CacheFallbackKind,
    error: Box<dyn std::error::Error>,
) -> Result<()> {
    if let Some(job) = context.job {
        job.check_cancelled()?;
    }
    // Shared pressure must stop admission instead of starting uncharged replacement work
    if context.strict_cache || crate::memory_error::find(error.as_ref()).is_some() {
        return Err(error);
    }
    if let Some(job) = context.job {
        job.record_cache_fallback(
            CacheStage::CaseRecovery,
            kind,
            format_args!(
                "native Case cache {}; continuing from the capture index",
                kind.label()
            ),
        )?;
    }
    Ok(())
}

fn snapshot_limits(maximum_storage_bytes: u64) -> Result<CaseSnapshotLimits> {
    Ok(CaseSnapshotLimits::new(
        maximum_storage_bytes,
        u64::try_from(MAX_CASE_JSON_BYTES)?,
    ))
}

#[cfg(all(test, target_pointer_width = "64"))]
#[path = "../../../../tests/workbench/full_source/cache/paged.rs"]
mod paged_tests;
