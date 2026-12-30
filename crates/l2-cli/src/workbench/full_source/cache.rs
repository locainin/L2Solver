//! Content-addressed capture indexes and native analysis cases

mod cases;
mod store_ops;

#[cfg(test)]
#[path = "../../../tests/workbench/full_source/cache/wait.rs"]
mod wait_tests;

pub(super) use cases::investigate_flow;

use super::{IngestReceipt, input, invalid, label, validate_indexed_receipt};
use l2_workbench::{
    job::{
        Counter, Job, Phase, PhaseOutcome,
        cache::{
            Cache, CacheEntry, CacheError, CommitOutcome, Lease, SourceFingerprint, StageKey,
            StageStatus,
        },
    },
    store::{Options, Store},
};
use serde_json::json;
use std::{
    error::Error,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use store_ops::{
    alias_metadata_value, alias_wait_fallback, check_cache_cancellation,
    check_fingerprint_unchanged, commit_source_alias, count_cache_hit, count_cache_miss,
    current_fingerprint, ensure_source_alias, indexed_from_cache, is_invalid_cache_entry,
    lookup_alias_after_wait, lookup_content_index, lookup_index_after_wait,
    receipt_from_index_entry, record_capture_fallback, skip_ingestion, source_alias_key,
    source_identity, source_index_key, verified_source_id, wait_for_cache_key,
};

const SOURCE_ALIAS_STAGE: &str = "capture_source";
const SOURCE_ALIAS_ALGORITHM: &str = "pcap-source-alias-v2";
const SOURCE_INDEX_STAGE: &str = "capture_index";
const SOURCE_INDEX_ALGORITHM: &str = "pcap-index-v3";
const INDEX_DIRECTORY: &str = "index";
const CACHE_CONTENTION_WAIT: Duration = Duration::from_secs(5);
const CACHE_CONTENTION_POLL: Duration = Duration::from_millis(20);
const CACHE_BUSY_FALLBACK_MESSAGE: &str = "Cache is busy; building a temporary index";
const CACHE_INVALID_FALLBACK_MESSAGE: &str =
    "Cached capture index is invalid; building a temporary index";
const CACHE_QUOTA_FALLBACK_MESSAGE: &str =
    "Cache quota reached; continuing with the available capture index";

// Earlier native Cases capped complete chunked messages at the header budget
const LEGACY_NATIVE_CASE_VERSION: u32 = 10;
// Extraction must never reuse results truncated by the older aggregate graph limits
pub const NATIVE_CASE_VERSION: u32 = if cfg!(target_pointer_width = "64") {
    11
} else {
    LEGACY_NATIVE_CASE_VERSION
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Optional shared services used while acquiring an indexed capture
#[derive(Clone, Default)]
pub struct AcquisitionOptions<'a> {
    /// Persistent cache used for reusable capture indexes
    pub cache: Option<&'a Cache>,
    /// Progress and cooperative cancellation state for capture ingestion
    pub job: Option<&'a Job>,
    /// Fingerprint sampled by a caller before acquisition began
    pub fingerprint: Option<SourceFingerprint>,
    /// Require strict handling of cache failures and verify cold source identities
    pub strict_cache: bool,
}

/// A disk index and the receipt that identifies its source
///
/// The backing directory is held after the store so the read-only store closes before its
/// temporary directory or cache pin is released
pub struct IndexedSource {
    /// Read-only disk index for the capture source
    pub store: Store,
    /// Source identity and collection totals recorded during ingestion
    pub receipt: IngestReceipt,
    _storage: IndexedSourceStorage,
}

enum IndexedSourceStorage {
    Temporary { _directory: tempfile::TempDir },
    Cached { _entry: CacheEntry },
    Uncached { _lease: Lease },
}

/// Optional cache and progress services used for indexed flow analysis
#[derive(Clone, Copy, Default)]
pub struct IndexedAnalysisContext<'a> {
    /// Persistent cache used for native evidence cases
    pub cache: Option<&'a Cache>,
    /// Cumulative progress and cache counters
    pub job: Option<&'a Job>,
    /// Require native Case cache operations to succeed rather than recomputing safely
    pub strict_cache: bool,
}

struct CachedIndexWork<'a> {
    cache: &'a Cache,
    path: &'a Path,
    fingerprint: SourceFingerprint,
    job: Option<&'a Job>,
    deadline: Instant,
    alias_lease: Lease,
    index_directory: PathBuf,
    expected_source_id: Option<String>,
    cache_miss_counted: bool,
    strict_cache: bool,
}

enum WaitedCacheLookup<T> {
    Ready(T),
    Busy,
}

enum AliasDecision {
    Reused(Box<IndexedSource>),
    Build {
        entry: Option<CacheEntry>,
        source_id: Option<String>,
        cache_miss_counted: bool,
    },
    Busy,
}

enum ContentIndexLookup {
    Cached(Box<CacheEntry>, IngestReceipt),
    Missing,
    Busy,
}

#[derive(Clone, Copy)]
enum UncachedReason {
    Contention,
    InvalidEntry,
    Quota,
}

/// Index a capture or reopen its complete content-addressed disk index
///
/// Cached indexes are keyed by the source SHA-256 digest. A fast metadata and sample alias locates
/// candidates, and the complete source is hashed before a cached index is reused. New index
/// contents are built inside a cache lease and committed only after ingestion has finished and
/// the open store has been closed
///
/// # Errors
/// Returns capture, filesystem, cache, source-change, or progress errors
pub fn acquire_indexed_source(
    path: &Path,
    temporary_parent: &Path,
    options: &AcquisitionOptions<'_>,
) -> Result<IndexedSource> {
    let fingerprint = current_fingerprint(path, options)?;
    if options.cache.is_none() {
        return acquire_temporary_index(
            path,
            temporary_parent,
            fingerprint.as_ref(),
            options.job,
            None,
        );
    }

    let fingerprint = fingerprint
        .ok_or_else(|| invalid("standard input cannot use the persistent capture index cache"))?;
    acquire_cached_index(path, temporary_parent, &fingerprint, options)
}

fn acquire_temporary_index(
    path: &Path,
    temporary_parent: &Path,
    fingerprint: Option<&SourceFingerprint>,
    job: Option<&Job>,
    progress_message: Option<&str>,
) -> Result<IndexedSource> {
    let temporary = tempfile::tempdir_in(temporary_parent)?;
    let temporary_path = temporary.path().to_path_buf();
    let indexed_path = temporary_path.clone();
    ingest_capture_then(
        path,
        &temporary_path,
        fingerprint,
        job,
        progress_message,
        move |store, receipt| {
            drop(store);
            let store = Store::open(&indexed_path, Options::default())?;
            validate_indexed_receipt(&store, &receipt)?;
            check_fingerprint_unchanged(path, fingerprint)?;
            Ok(IndexedSource {
                store,
                receipt,
                _storage: IndexedSourceStorage::Temporary {
                    _directory: temporary,
                },
            })
        },
    )
}

fn acquire_cached_index(
    path: &Path,
    temporary_parent: &Path,
    fingerprint: &SourceFingerprint,
    options: &AcquisitionOptions<'_>,
) -> Result<IndexedSource> {
    let cache = options
        .cache
        .ok_or_else(|| invalid("capture cache is missing"))?;
    let alias_key = source_alias_key(fingerprint)?;
    let deadline = Instant::now() + CACHE_CONTENTION_WAIT;
    let fallback = |reason, miss_counted| {
        temporary_cache_fallback(
            path,
            temporary_parent,
            fingerprint,
            options.job,
            reason,
            miss_counted,
        )
    };
    loop {
        let decision = inspect_cached_alias(
            path,
            fingerprint,
            options.strict_cache,
            cache,
            &alias_key,
            options.job,
            deadline,
        );
        let (entry, source_id, cache_miss_counted) = match decision {
            Err(error) if !options.strict_cache && is_invalid_cache_entry(error.as_ref()) => {
                // Keep the unusable entry intact while rebuilding from the capture
                return fallback(UncachedReason::InvalidEntry, false);
            }
            Err(error) => return Err(error),
            Ok(AliasDecision::Reused(indexed)) => return Ok(*indexed),
            Ok(AliasDecision::Busy) => {
                return fallback(UncachedReason::Contention, false);
            }
            Ok(AliasDecision::Build {
                entry,
                source_id,
                cache_miss_counted,
            }) => (entry, source_id, cache_miss_counted),
        };

        // Hold the alias lease so another process cannot publish a stale sample mapping
        drop(entry);
        let alias_lease = match cache.lease(&alias_key) {
            Ok(lease) => lease,
            Err(CacheError::LockBusy) => {
                let Some(reason) = alias_wait_fallback(cache, &alias_key, options, deadline)?
                else {
                    continue;
                };
                return fallback(reason, cache_miss_counted);
            }
            Err(error) => return Err(error.into()),
        };
        let index_directory = alias_lease.directory().join(INDEX_DIRECTORY);
        fs::create_dir(&index_directory)?;
        let work = CachedIndexWork {
            cache,
            path,
            fingerprint: fingerprint.clone(),
            job: options.job,
            deadline,
            alias_lease,
            index_directory: index_directory.clone(),
            expected_source_id: source_id,
            cache_miss_counted,
            strict_cache: options.strict_cache,
        };

        return ingest_capture_then(
            path,
            &index_directory,
            Some(fingerprint),
            options.job,
            None,
            move |store, receipt| publish_ingested_index(store, receipt, work),
        );
    }
}

fn inspect_cached_alias(
    path: &Path,
    fingerprint: &SourceFingerprint,
    strict_cache: bool,
    cache: &Cache,
    alias_key: &StageKey,
    job: Option<&Job>,
    deadline: Instant,
) -> Result<AliasDecision> {
    let entry = match lookup_alias_after_wait(cache, alias_key, job, deadline)? {
        WaitedCacheLookup::Ready(entry) => entry,
        WaitedCacheLookup::Busy => return Ok(AliasDecision::Busy),
    };
    let source_id = verified_source_id(path, fingerprint, strict_cache, entry.as_ref(), job);
    check_cache_cancellation(job, true)?;
    let source_id = source_id?;
    let Some(source_id) = source_id else {
        return Ok(AliasDecision::Build {
            entry,
            source_id: None,
            cache_miss_counted: false,
        });
    };

    let key = source_index_key(&source_id)?;
    match lookup_index_after_wait(cache, &key, &source_id, job, deadline)? {
        WaitedCacheLookup::Ready(Some((cached_entry, receipt))) => {
            drop(entry);
            let indexed = indexed_from_cache(cached_entry, receipt)?;
            check_fingerprint_unchanged(path, Some(fingerprint))?;
            ensure_source_alias(
                cache,
                alias_key,
                fingerprint,
                &indexed.receipt,
                job,
                deadline,
                strict_cache,
            )?;
            check_cache_cancellation(job, true)?;
            count_cache_hit(job)?;
            skip_ingestion(job)?;
            Ok(AliasDecision::Reused(Box::new(indexed)))
        }
        WaitedCacheLookup::Ready(None) => {
            count_cache_miss(job)?;
            Ok(AliasDecision::Build {
                entry,
                source_id: Some(source_id),
                cache_miss_counted: true,
            })
        }
        WaitedCacheLookup::Busy => {
            drop(entry);
            Ok(AliasDecision::Busy)
        }
    }
}

fn temporary_cache_fallback(
    path: &Path,
    temporary_parent: &Path,
    fingerprint: &SourceFingerprint,
    job: Option<&Job>,
    reason: UncachedReason,
    cache_miss_counted: bool,
) -> Result<IndexedSource> {
    let message = record_capture_fallback(job, reason)?;
    if !cache_miss_counted {
        count_cache_miss(job)?;
    }
    acquire_temporary_index(
        path,
        temporary_parent,
        Some(fingerprint),
        job,
        Some(message),
    )
}

fn ingest_capture_then<T>(
    path: &Path,
    directory: &Path,
    fingerprint: Option<&SourceFingerprint>,
    job: Option<&Job>,
    progress_message: Option<&str>,
    complete: impl FnOnce(Store, IngestReceipt) -> Result<T>,
) -> Result<T> {
    if let Some(job) = job {
        job.start(Phase::Ingestion, fingerprint.map(|value| value.size_bytes))?;
        if let Some(message) = progress_message {
            job.set_current(Phase::Ingestion, message)?;
        }
    }

    let ingestion = (|| {
        let mut store = Store::create(directory, Options::default())?;
        let input = input::capture(path)?;
        let reader = IngestionReader { input, job };
        let receipt = store
            .ingest(label(path, "capture"), reader)
            .map_err(|error| input::boxed_capture_error(path, error))?;
        if let Some(job) = job {
            job.increment(Counter::Packets, receipt.packets)?;
            job.check_cancelled()?;
        }
        complete(store, receipt)
    })();

    if let Some(job) = job {
        let outcome = match &ingestion {
            Ok(_) => PhaseOutcome::Completed,
            Err(_) if job.is_cancelled() => PhaseOutcome::Cancelled,
            Err(_) => PhaseOutcome::Failed,
        };
        job.finish(Phase::Ingestion, outcome)?;
    }
    ingestion
}

fn publish_ingested_index(
    store: Store,
    receipt: IngestReceipt,
    work: CachedIndexWork<'_>,
) -> Result<IndexedSource> {
    check_fingerprint_unchanged(work.path, Some(&work.fingerprint))?;
    // Closing SQLite releases all handles before the index directory moves to its content key
    drop(store);

    if work
        .expected_source_id
        .as_ref()
        .is_some_and(|source_id| source_id != &receipt.source_id)
    {
        return Err(CacheError::SourceChanged.into());
    }

    let source_key = source_index_key(&receipt.source_id)?;
    loop {
        let lookup = lookup_content_index(
            work.cache,
            &source_key,
            &receipt.source_id,
            work.job,
            work.deadline,
        );
        match lookup {
            Ok(ContentIndexLookup::Cached(entry, cached_receipt)) => {
                return open_cached_winner(*entry, cached_receipt, receipt, work);
            }
            Ok(ContentIndexLookup::Missing) => {}
            Ok(ContentIndexLookup::Busy) => {
                return use_uncached_index(receipt, work, UncachedReason::Contention);
            }
            Err(error) if !work.strict_cache && is_invalid_cache_entry(error.as_ref()) => {
                return use_uncached_index(receipt, work, UncachedReason::InvalidEntry);
            }
            Err(error) => return Err(error),
        }

        match work.cache.lease(&source_key) {
            Ok(store_lease) => return commit_content_index(store_lease, &receipt, work),
            Err(CacheError::LockBusy) => {
                let available = match wait_for_cache_key(
                    work.cache,
                    &source_key,
                    work.job,
                    work.deadline,
                    false,
                ) {
                    Ok(available) => available,
                    Err(error) if !work.strict_cache && is_invalid_cache_entry(error.as_ref()) => {
                        return use_uncached_index(receipt, work, UncachedReason::InvalidEntry);
                    }
                    Err(error) => return Err(error),
                };
                if available {
                    continue;
                }
                return use_uncached_index(receipt, work, UncachedReason::Contention);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn open_cached_winner(
    entry: CacheEntry,
    cached_receipt: IngestReceipt,
    ingested_receipt: IngestReceipt,
    work: CachedIndexWork<'_>,
) -> Result<IndexedSource> {
    // Validate the cached winner before committing the staged source alias
    let indexed = match indexed_from_cache(entry, cached_receipt) {
        Ok(indexed) => indexed,
        Err(error) if !work.strict_cache && is_invalid_cache_entry(error.as_ref()) => {
            return use_uncached_index(ingested_receipt, work, UncachedReason::InvalidEntry);
        }
        Err(error) => return Err(error),
    };
    check_fingerprint_unchanged(work.path, Some(&work.fingerprint))?;
    // The content winner already owns this index; aliases carry metadata only
    fs::remove_dir_all(&work.index_directory)?;
    commit_source_alias(
        work.alias_lease,
        alias_metadata_value(&work.fingerprint, &indexed.receipt)?,
        work.strict_cache,
        work.job,
    )?;
    check_fingerprint_unchanged(work.path, Some(&work.fingerprint))?;
    count_cache_hit(work.job)?;
    Ok(indexed)
}

fn commit_content_index(
    lease: Lease,
    receipt: &IngestReceipt,
    mut work: CachedIndexWork<'_>,
) -> Result<IndexedSource> {
    if !work.cache_miss_counted {
        count_cache_miss(work.job)?;
        work.cache_miss_counted = true;
    }
    let destination = lease.directory().join(INDEX_DIRECTORY);
    fs::rename(&work.index_directory, &destination)?;
    let metadata = json!({"receipt": receipt});
    let entry = if work.strict_cache {
        lease.commit(StageStatus::Complete, metadata)?
    } else {
        match lease.commit_or_retain(StageStatus::Complete, metadata)? {
            CommitOutcome::Committed(entry) => entry,
            CommitOutcome::QuotaExceeded(lease) => {
                // Move the completed index back before releasing the denied cache lease
                fs::rename(&destination, &work.index_directory)?;
                drop(lease);
                return use_uncached_index(receipt.clone(), work, UncachedReason::Quota);
            }
        }
    };
    commit_source_alias(
        work.alias_lease,
        alias_metadata_value(&work.fingerprint, receipt)?,
        work.strict_cache,
        work.job,
    )?;
    let receipt = receipt_from_index_entry(&entry, &receipt.source_id)?;
    let indexed = indexed_from_cache(entry, receipt)?;
    check_fingerprint_unchanged(work.path, Some(&work.fingerprint))?;
    Ok(indexed)
}

fn use_uncached_index(
    receipt: IngestReceipt,
    work: CachedIndexWork<'_>,
    reason: UncachedReason,
) -> Result<IndexedSource> {
    if let Some(job) = work.job {
        job.check_cancelled()?;
    }
    if !work.cache_miss_counted {
        count_cache_miss(work.job)?;
    }
    let message = record_capture_fallback(work.job, reason)?;
    if let Some(job) = work.job {
        job.set_current(Phase::Ingestion, message)?;
    }
    let store = Store::open(&work.index_directory, Options::default())?;
    validate_indexed_receipt(&store, &receipt)?;
    check_fingerprint_unchanged(work.path, Some(&work.fingerprint))?;
    if let Some(job) = work.job {
        job.check_cancelled()?;
    }
    Ok(IndexedSource {
        store,
        receipt,
        _storage: IndexedSourceStorage::Uncached {
            _lease: work.alias_lease,
        },
    })
}

struct IngestionReader<'a, R> {
    input: R,
    job: Option<&'a Job>,
}

impl<R: Read> Read for IngestionReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Check cancellation before the capture reader consumes the next buffer
        if let Some(job) = self.job {
            job.check_cancelled().map_err(io::Error::other)?;
        }
        let count = self.input.read(buffer)?;
        // Keep the byte counter aligned with the source bytes read by Store::ingest
        if count != 0
            && let Some(job) = self.job
        {
            job.advance(
                Phase::Ingestion,
                u64::try_from(count).map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
        }
        Ok(count)
    }
}
