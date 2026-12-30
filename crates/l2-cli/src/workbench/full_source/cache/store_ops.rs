//! Cache keys, alias validation, contention waits, and fallback accounting

use super::super::{IngestReceipt, invalid, validate_indexed_receipt};
use super::{
    AcquisitionOptions, CACHE_BUSY_FALLBACK_MESSAGE, CACHE_CONTENTION_POLL,
    CACHE_INVALID_FALLBACK_MESSAGE, CACHE_QUOTA_FALLBACK_MESSAGE, ContentIndexLookup,
    INDEX_DIRECTORY, IndexedSource, IndexedSourceStorage, Result, SOURCE_ALIAS_ALGORITHM,
    SOURCE_ALIAS_STAGE, SOURCE_INDEX_ALGORITHM, SOURCE_INDEX_STAGE, UncachedReason,
    WaitedCacheLookup,
};
use l2_workbench::{
    job::{
        CacheFallbackKind, CacheStage, Counter, Job, Phase, PhaseOutcome,
        cache::{
            Cache, CacheEntry, CacheError, CacheReadPolicy, Lease, SourceFingerprint,
            SourceIdentity, StageKey, StageStatus, Value,
        },
    },
    store::{Options, SCHEMA_VERSION, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{error::Error, io, path::Path, thread, time::Instant};

pub(super) fn current_fingerprint(
    path: &Path,
    options: &AcquisitionOptions<'_>,
) -> Result<Option<SourceFingerprint>> {
    if path == Path::new("-") {
        if options.fingerprint.is_some() {
            return Err(invalid("standard input cannot use a file fingerprint"));
        }
        return Ok(None);
    }

    let actual = SourceFingerprint::fast(path)
        .map_err(|error| crate::input::capture_access_error(path, error))?;
    // A caller-provided preflight must still describe the file before cache selection begins
    if options
        .fingerprint
        .as_ref()
        .is_some_and(|expected| expected != &actual)
    {
        return Err(CacheError::SourceChanged.into());
    }
    Ok(Some(actual))
}

pub(super) fn check_fingerprint_unchanged(
    path: &Path,
    expected: Option<&SourceFingerprint>,
) -> Result<()> {
    if let Some(expected) = expected {
        let actual = SourceFingerprint::fast(path)
            .map_err(|error| crate::input::capture_access_error(path, error))?;
        if &actual != expected {
            return Err(CacheError::SourceChanged.into());
        }
    }
    Ok(())
}

pub(super) fn alias_wait_fallback(
    cache: &Cache,
    key: &StageKey,
    options: &AcquisitionOptions<'_>,
    deadline: Instant,
) -> Result<Option<UncachedReason>> {
    match wait_for_cache_key(cache, key, options.job, deadline, true) {
        Ok(true) => Ok(None),
        Ok(false) => Ok(Some(UncachedReason::Contention)),
        Err(error) if !options.strict_cache && is_invalid_cache_entry(error.as_ref()) => {
            Ok(Some(UncachedReason::InvalidEntry))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn record_capture_fallback(
    job: Option<&Job>,
    reason: UncachedReason,
) -> Result<&'static str> {
    let (kind, message, detail) = match reason {
        UncachedReason::Contention => (
            CacheFallbackKind::ContentionFallback,
            CACHE_BUSY_FALLBACK_MESSAGE,
            CACHE_BUSY_FALLBACK_MESSAGE,
        ),
        UncachedReason::InvalidEntry => (
            CacheFallbackKind::InvalidEntry,
            CACHE_INVALID_FALLBACK_MESSAGE,
            "cached capture index could not be validated",
        ),
        UncachedReason::Quota => (
            CacheFallbackKind::CommitQuotaExceeded,
            CACHE_QUOTA_FALLBACK_MESSAGE,
            CACHE_QUOTA_FALLBACK_MESSAGE,
        ),
    };
    if let Some(job) = job {
        job.check_cancelled()?;
        job.record_cache_fallback(CacheStage::CaptureIndex, kind, format_args!("{detail}"))?;
    }
    Ok(message)
}

fn lookup_after_wait<T>(
    cache: &Cache,
    key: &StageKey,
    job: Option<&Job>,
    deadline: Instant,
    count_contention: bool,
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<WaitedCacheLookup<T>> {
    loop {
        match attempt() {
            Ok(value) => return Ok(WaitedCacheLookup::Ready(value)),
            Err(error) if is_cache_lock_busy(error.as_ref()) => {
                if wait_for_cache_key(cache, key, job, deadline, count_contention)? {
                    continue;
                }
                return Ok(WaitedCacheLookup::Busy);
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn lookup_content_index(
    cache: &Cache,
    key: &StageKey,
    source_id: &str,
    job: Option<&Job>,
    deadline: Instant,
) -> Result<ContentIndexLookup> {
    match lookup_after_wait(cache, key, job, deadline, false, || {
        cached_index(cache, key, source_id)
    })? {
        WaitedCacheLookup::Ready(Some((entry, receipt))) => {
            Ok(ContentIndexLookup::Cached(Box::new(entry), receipt))
        }
        WaitedCacheLookup::Ready(None) => Ok(ContentIndexLookup::Missing),
        WaitedCacheLookup::Busy => Ok(ContentIndexLookup::Busy),
    }
}

pub(super) fn source_alias_key(fingerprint: &SourceFingerprint) -> Result<StageKey> {
    // The sample hint locates candidates while the receipt retains the full fingerprint
    StageKey::new(
        SOURCE_ALIAS_STAGE,
        SCHEMA_VERSION,
        SOURCE_ALIAS_ALGORITHM,
        &json!({}),
        &SourceIdentity::Fast(fingerprint.sample_hint()),
        &[],
    )
    .map_err(Into::into)
}

pub(super) fn source_index_key(source_id: &str) -> Result<StageKey> {
    let source = source_identity(source_id)?;
    StageKey::new(
        SOURCE_INDEX_STAGE,
        SCHEMA_VERSION,
        SOURCE_INDEX_ALGORITHM,
        &json!({}),
        &source,
        &[],
    )
    .map_err(Into::into)
}

pub(super) fn source_identity(source_id: &str) -> Result<SourceIdentity> {
    let digest = source_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("capture source identity has no SHA-256 prefix"))?;
    SourceIdentity::from_sha256(digest.to_owned()).map_err(Into::into)
}

fn source_id_from_identity(identity: &SourceIdentity) -> Result<String> {
    match identity {
        SourceIdentity::Sha256(digest) => Ok(format!("sha256:{digest}")),
        SourceIdentity::Fast(_) => Err(invalid("capture cache requires a strong source identity")),
        _ => Err(invalid(
            "capture cache source identity has an unsupported variant",
        )),
    }
}

#[derive(Deserialize, Serialize)]
struct SourceAliasMetadata {
    fingerprint: SourceFingerprint,
    receipt: IngestReceipt,
}

pub(super) fn alias_metadata_value(
    fingerprint: &SourceFingerprint,
    receipt: &IngestReceipt,
) -> Result<Value> {
    serde_json::to_value(SourceAliasMetadata {
        fingerprint: fingerprint.clone(),
        receipt: receipt.clone(),
    })
    .map_err(Into::into)
}

fn cached_index(
    cache: &Cache,
    key: &StageKey,
    expected_source_id: &str,
) -> Result<Option<(CacheEntry, IngestReceipt)>> {
    let Some(entry) = cache.lookup(key, CacheReadPolicy::CompleteOnly)? else {
        return Ok(None);
    };
    let receipt = receipt_from_index_entry(&entry, expected_source_id)
        .map_err(classify_cached_index_error)?;
    Ok(Some((entry, receipt)))
}

pub(super) fn lookup_alias_after_wait(
    cache: &Cache,
    key: &StageKey,
    job: Option<&Job>,
    deadline: Instant,
) -> Result<WaitedCacheLookup<Option<CacheEntry>>> {
    lookup_after_wait(cache, key, job, deadline, true, || {
        cache
            .lookup(key, CacheReadPolicy::CompleteOnly)
            .map_err(Into::into)
    })
}

pub(super) fn lookup_index_after_wait(
    cache: &Cache,
    key: &StageKey,
    source_id: &str,
    job: Option<&Job>,
    deadline: Instant,
) -> Result<WaitedCacheLookup<Option<(CacheEntry, IngestReceipt)>>> {
    lookup_after_wait(cache, key, job, deadline, true, || {
        cached_index(cache, key, source_id)
    })
}

pub(super) fn verified_source_id(
    path: &Path,
    fingerprint: &SourceFingerprint,
    strict_cache: bool,
    alias_entry: Option<&CacheEntry>,
    job: Option<&Job>,
) -> Result<Option<String>> {
    let alias_valid = match alias_entry {
        Some(entry) => {
            if serde::Deserialize::deserialize(entry.metadata())
                .map(|_: SourceAliasMetadata| ())
                .is_ok()
            {
                true
            } else if strict_cache {
                return Err(CacheError::CorruptEntry(
                    "capture source alias metadata is invalid".to_owned(),
                )
                .into());
            } else {
                if let Some(job) = job {
                    job.record_cache_fallback(
                        CacheStage::CaptureIndex,
                        CacheFallbackKind::InvalidEntry,
                        format_args!("capture source alias metadata was rejected"),
                    )?;
                }
                false
            }
        }
        None => false,
    };
    // An alias is only a hint; its receipt cannot prove the current source bytes
    if strict_cache || alias_valid {
        let identity = SourceIdentity::sha256_file_with_check_and_observer(
            path,
            || {
                if let Some(job) = job {
                    job.check_cancelled().map_err(io::Error::other)?;
                }
                Ok(())
            },
            |count| {
                if let Some(job) = job {
                    job.increment(
                        Counter::SourceReadBytes,
                        u64::try_from(count).map_err(io::Error::other)?,
                    )
                    .map_err(io::Error::other)?;
                    job.check_cancelled().map_err(io::Error::other)?;
                }
                Ok(())
            },
        )?;
        check_fingerprint_unchanged(path, Some(fingerprint))?;
        return Ok(Some(source_id_from_identity(&identity)?));
    }
    Ok(None)
}

fn is_cache_lock_busy(error: &(dyn Error + 'static)) -> bool {
    error
        .downcast_ref::<CacheError>()
        .is_some_and(|cache_error| matches!(cache_error, CacheError::LockBusy))
}

pub(super) fn is_invalid_cache_entry(error: &(dyn Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<CacheError>(),
        Some(CacheError::CorruptEntry(_))
    )
}

fn classify_cached_index_error(error: Box<dyn Error>) -> Box<dyn Error> {
    // Only data read from the cached index reaches this classification
    let invalid_data = error
        .downcast_ref::<io::Error>()
        .is_some_and(|source| source.kind() == io::ErrorKind::InvalidData);
    if (invalid_data || error.is::<serde_json::Error>())
        && crate::memory_error::find(error.as_ref()).is_none()
    {
        CacheError::CorruptEntry("cached capture index data is invalid".to_owned()).into()
    } else {
        error
    }
}

pub(super) fn receipt_from_index_entry(
    entry: &CacheEntry,
    expected_source_id: &str,
) -> Result<IngestReceipt> {
    let receipt = entry
        .metadata()
        .get("receipt")
        .ok_or_else(|| invalid("cached capture index is missing its receipt"))?;
    let receipt: IngestReceipt = serde::Deserialize::deserialize(receipt)?;
    if receipt.source_id != expected_source_id {
        return Err(invalid(
            "cached capture index receipt has the wrong source identity",
        ));
    }
    Ok(receipt)
}

pub(super) fn indexed_from_cache(
    entry: CacheEntry,
    receipt: IngestReceipt,
) -> Result<IndexedSource> {
    let directory = entry.directory().join(INDEX_DIRECTORY);
    let store = Store::open(&directory, Options::default()).map_err(classify_cached_index_error)?;
    validate_indexed_receipt(&store, &receipt).map_err(classify_cached_index_error)?;
    Ok(IndexedSource {
        store,
        receipt,
        _storage: IndexedSourceStorage::Cached { _entry: entry },
    })
}

pub(super) fn wait_for_cache_key(
    cache: &Cache,
    key: &StageKey,
    job: Option<&Job>,
    deadline: Instant,
    ingestion_pending: bool,
) -> Result<bool> {
    loop {
        check_cache_cancellation(job, ingestion_pending)?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        thread::sleep(remaining.min(CACHE_CONTENTION_POLL));
        match cache.lookup(key, CacheReadPolicy::CompleteOnly) {
            Ok(entry) => {
                drop(entry);
                return Ok(true);
            }
            Err(CacheError::LockBusy) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn check_cache_cancellation(job: Option<&Job>, ingestion_pending: bool) -> Result<()> {
    if let Some(job) = job
        && job.is_cancelled()
    {
        if ingestion_pending {
            job.start(Phase::Ingestion, None)?;
            job.finish(Phase::Ingestion, PhaseOutcome::Cancelled)?;
        }
        return Err(l2_workbench::job::JobError::Cancelled.into());
    }
    Ok(())
}

pub(super) fn ensure_source_alias(
    cache: &Cache,
    alias_key: &StageKey,
    fingerprint: &SourceFingerprint,
    receipt: &IngestReceipt,
    job: Option<&Job>,
    deadline: Instant,
    strict_cache: bool,
) -> Result<()> {
    let value = alias_metadata_value(fingerprint, receipt)?;
    loop {
        match cache.lookup(alias_key, CacheReadPolicy::CompleteOnly) {
            Ok(Some(entry)) if entry.metadata() == &value => return Ok(()),
            Ok(entry) => drop(entry),
            Err(CacheError::LockBusy) => {
                if !wait_for_cache_key(cache, alias_key, job, deadline, true)? {
                    return Ok(());
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        }

        match cache.lease(alias_key) {
            Ok(lease) => {
                return commit_source_alias(lease, value, strict_cache, job);
            }
            Err(CacheError::LockBusy) => {
                if !wait_for_cache_key(cache, alias_key, job, deadline, true)? {
                    return Ok(());
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn commit_source_alias(
    lease: Lease,
    metadata: Value,
    strict_cache: bool,
    job: Option<&Job>,
) -> Result<()> {
    match lease.commit(StageStatus::Complete, metadata) {
        Ok(entry) => drop(entry),
        Err(CacheError::QuotaExceeded { .. }) if !strict_cache => {
            record_capture_fallback(job, UncachedReason::Quota)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn count_cache_hit(job: Option<&Job>) -> Result<()> {
    if let Some(job) = job {
        job.increment(Counter::CacheHits, 1)?;
    }
    Ok(())
}

pub(super) fn count_cache_miss(job: Option<&Job>) -> Result<()> {
    if let Some(job) = job {
        job.increment(Counter::CacheMisses, 1)?;
    }
    Ok(())
}

pub(super) fn skip_ingestion(job: Option<&Job>) -> Result<()> {
    if let Some(job) = job {
        job.finish(Phase::Ingestion, PhaseOutcome::Skipped)?;
    }
    Ok(())
}
