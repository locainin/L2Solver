//! Cache handle initialization, root pairing, locking, memory scopes, and entry commits

use super::sql::now_ns;
use crate::job::{
    JobSnapshot, MemoryBudget, MemoryLease,
    cache::{
        database,
        error::{CacheError, Result},
        filesystem::{HeldDirectory, LockGuard},
        key::StageKey,
        memory,
        model::{CheckpointStatus, StageStatus},
        pairing, retired,
    },
};
use rusqlite::{TransactionBehavior, params};
use std::{
    env,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

const KEY_LOCK_SUFFIX: &str = ".lock";
const QUOTA_LOCK: &str = "quota.lock";
const JOB_LOCK_PREFIX: &str = "job-";
// One row, directory entry, and their bounded path buffers are live at a time
pub(super) const MAINTENANCE_BYTES: u64 = 64 * 1024;

/// A process-safe `SQLite` and filesystem cache for stable recovery stages
#[derive(Clone)]
pub struct Cache {
    pub(in crate::job::cache) inner: Arc<CacheInner>,
    pub(in crate::job::cache) memory_scope: Option<MemoryBudget>,
}

/// Exclusive ownership of one job's shared progress checkpoint
pub struct JobCheckpointOwner {
    _lock: LockGuard,
}

pub(in crate::job::cache) struct CacheInner {
    pub(in crate::job::cache) cache_root: HeldDirectory,
    pub(in crate::job::cache) state_root: HeldDirectory,
    pub(in crate::job::cache) entries: HeldDirectory,
    pub(in crate::job::cache) staging: HeldDirectory,
    locks: HeldDirectory,
    pub(in crate::job::cache) max_bytes: u64,
    pub(in crate::job::cache) dedicated_job: bool,
    memory_budget: OnceLock<Option<MemoryBudget>>,
}

#[derive(Clone, Copy)]
pub(in crate::job::cache) enum StateRecord {
    Stage,
    Checkpoint,
    Execution,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Cache")
            .field("cache_root", &self.inner.cache_root.path())
            .field("state_root", &self.inner.state_root.path())
            .field("max_bytes", &self.inner.max_bytes)
            .finish_non_exhaustive()
    }
}

impl CacheInner {
    pub(in crate::job::cache) fn check_locations(&self) -> Result<()> {
        self.cache_root.check_location()?;
        self.state_root.check_location()?;
        self.entries.check_location()?;
        self.staging.check_location()?;
        self.locks.check_location()?;
        Ok(())
    }

    pub(super) fn lock(&self, key: &StageKey, exclusive: bool) -> Result<LockGuard> {
        key.validate()?;
        self.check_locations()?;
        // New key pins pass a shared gate so quota maintenance can plan without retaining locks
        let gate = self.locks.lock_with_retry(QUOTA_LOCK, false)?;
        let result = self
            .locks
            .lock(&format!("{}{KEY_LOCK_SUFFIX}", key.as_str()), exclusive);
        drop(gate);
        result
    }

    pub(in crate::job::cache) fn quota_lock(&self) -> Result<LockGuard> {
        self.check_locations()?;
        self.locks.lock_with_retry(QUOTA_LOCK, true)
    }

    pub(super) fn try_lock_key(&self, key: &str) -> Result<Option<LockGuard>> {
        match self.locks.lock(&format!("{key}{KEY_LOCK_SUFFIX}"), true) {
            Ok(lock) => Ok(Some(lock)),
            Err(CacheError::LockBusy) => Ok(None),
            Err(error) => Err(error),
        }
    }

    // The quota lock is held while this reservation is created
    pub(in crate::job::cache) fn reserve_stage(
        &self,
        key: &StageKey,
        token: &str,
        bytes: i64,
    ) -> Result<()> {
        let connection = database::open_writer(&self.state_root)?;
        connection.execute(
            "INSERT INTO execution_reservations(token, key, bytes) VALUES (?1, ?2, ?3)",
            params![token, key.as_str(), bytes],
        )?;
        Ok(())
    }

    pub(in crate::job::cache) fn record_entry(
        &self,
        key: &StageKey,
        status: StageStatus,
        relative_path: &str,
        metadata_json: &str,
        manifest_json: &str,
        bytes: i64,
    ) -> Result<()> {
        let mut connection = database::open_writer(&self.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Keep old bytes counted in the transaction that switches the live pointer
        let old_stage = retired::record_current(
            &transaction,
            &self.entries,
            retired::Current::Stage,
            key.as_str(),
            relative_path,
        )?;
        let old_execution = if status == StageStatus::Complete {
            retired::record_current(
                &transaction,
                &self.entries,
                retired::Current::Execution,
                key.as_str(),
                relative_path,
            )?
        } else {
            None
        };
        let now = now_ns();
        transaction.execute(
            "INSERT INTO entries (key, stage, status, relative_path, metadata_json, manifest_json, bytes, created_ns, accessed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(key) DO UPDATE SET
                 stage = excluded.stage,
                 status = excluded.status,
                 relative_path = excluded.relative_path,
                 metadata_json = excluded.metadata_json,
                 manifest_json = excluded.manifest_json,
                 bytes = excluded.bytes,
                 created_ns = excluded.created_ns,
                 accessed_ns = excluded.accessed_ns",
            params![
                key.as_str(),
                key.stage(),
                status.to_database(),
                relative_path,
                metadata_json,
                manifest_json,
                bytes,
                now,
            ],
        )?;
        if transaction.execute(
            "DELETE FROM execution_reservations WHERE token = ?1 AND key = ?2",
            params![relative_path, key.as_str()],
        )? != 1
        {
            return Err(CacheError::CorruptDatabase);
        }
        if status == StageStatus::Complete {
            // Keep the terminal result and cursor retirement in the same transaction
            transaction.execute("DELETE FROM executions WHERE key = ?1", [key.as_str()])?;
            transaction.execute(
                "UPDATE checkpoints SET status = ?1 WHERE key = ?2",
                params![CheckpointStatus::Complete.to_database(), key.as_str()],
            )?;
        }
        transaction.commit()?;
        drop(connection);
        for old in [old_stage, old_execution].into_iter().flatten() {
            // Cleanup failure cannot undo a committed result or release its old quota
            let _ = retired::cleanup(self, key.as_str(), &old);
        }
        Ok(())
    }
}

impl Cache {
    /// Whether this store belongs to a persistent extraction job
    #[must_use]
    pub fn is_dedicated_job(&self) -> bool {
        self.inner.dedicated_job
    }

    /// Own a job checkpoint until the returned guard is dropped
    ///
    /// This lock is separate from stage pins so the owner can still save progress
    ///
    /// # Errors
    /// Returns an error if another job owns this checkpoint or the cache is unavailable
    pub fn own_job_checkpoint(&self, key: &StageKey) -> Result<JobCheckpointOwner> {
        key.validate()?;
        self.inner.check_locations()?;
        let name = format!("{JOB_LOCK_PREFIX}{}{KEY_LOCK_SUFFIX}", key.as_str());
        Ok(JobCheckpointOwner {
            _lock: self.inner.locks.lock(&name, true)?,
        })
    }

    pub(in crate::job::cache) fn configured_memory_budget(&self) -> Option<&MemoryBudget> {
        self.memory_scope
            .as_ref()
            .or_else(|| self.inner.memory_budget.get().and_then(Option::as_ref))
    }

    pub(in crate::job::cache) fn memory_budget(&self) -> Option<&MemoryBudget> {
        // Data access fixes the shared choice, while startup maintenance leaves it attachable
        let _ = self.inner.memory_budget.get_or_init(|| None);
        self.configured_memory_budget()
    }

    pub(super) fn maintenance_charge(&self) -> Result<Option<MemoryLease>> {
        memory::reserve(self.configured_memory_budget(), MAINTENANCE_BYTES)
    }

    pub(in crate::job::cache) fn encode_checkpoint(
        &self,
        snapshot: &JobSnapshot,
    ) -> Result<(String, Option<MemoryLease>)> {
        memory::encode_json(
            snapshot,
            self.memory_budget(),
            None,
            memory::checkpoint_charge,
        )
    }

    /// Opens a cache in explicit cache and state directories
    ///
    /// The cache directory stores stage files. The state directory stores the versioned `SQLite`
    /// index and held-file lock objects. Opening also prunes old unpinned entries; active leases
    /// can leave `stats().over_limit_bytes` positive until a later prune
    ///
    /// # Errors
    /// Returns an error when either root is unsafe, the `SQLite` schema is incompatible, or storage
    /// cannot be initialized
    pub fn open_at(
        cache_root: impl AsRef<Path>,
        state_root: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Self> {
        Self::open_for_recovery(
            cache_root.as_ref(),
            state_root.as_ref(),
            max_bytes,
            None,
            false,
        )
    }

    /// Opens a cache with its shared memory budget installed before startup maintenance
    ///
    /// # Errors
    /// Returns an error if the budget cannot admit maintenance or the cache cannot be opened
    pub fn open_at_with_memory_budget(
        cache_root: impl AsRef<Path>,
        state_root: impl AsRef<Path>,
        max_bytes: u64,
        budget: MemoryBudget,
    ) -> Result<Self> {
        Self::open_for_recovery(
            cache_root.as_ref(),
            state_root.as_ref(),
            max_bytes,
            Some(budget),
            false,
        )
    }

    /// Open a private extraction job whose committed stages live until the examiner removes it
    ///
    /// The caller holds the workspace lock. Startup still reclaims abandoned staging directories
    /// and retired generations. The signed database accounting limit replaces shared cache eviction
    ///
    /// # Errors
    /// Returns an error if the roots are unsafe, incompatible or cannot support maintenance
    pub fn open_job(root: &Path, budget: MemoryBudget) -> Result<Self> {
        Self::open_for_recovery(
            &root.join("stages"),
            &root.join("state"),
            i64::MAX.unsigned_abs(),
            Some(budget),
            true,
        )
    }

    fn open_for_recovery(
        cache_root: &Path,
        state_root: &Path,
        max_bytes: u64,
        budget: Option<MemoryBudget>,
        dedicated_job: bool,
    ) -> Result<Self> {
        let cache = Self::open_paired(cache_root, state_root, max_bytes, budget, dedicated_job)?;
        match cache.prune() {
            Ok(_) | Err(CacheError::CacheBusy) => {}
            Err(error) => return Err(error),
        }
        Ok(cache)
    }

    // Recovery and maintenance share root checks and pairing before any eviction
    fn open_paired(
        cache_root: &Path,
        state_root: &Path,
        max_bytes: u64,
        budget: Option<MemoryBudget>,
        dedicated_job: bool,
    ) -> Result<Self> {
        let cache_root = HeldDirectory::open_root(cache_root)?;
        let mut state_root = HeldDirectory::open_root(state_root)?;
        if cache_root.path().starts_with(state_root.path())
            || state_root.path().starts_with(cache_root.path())
        {
            return Err(CacheError::InvalidInput(
                "cache and state roots must be separate",
            ));
        }

        let entries = cache_root.open_child_or_create("entries")?;
        let staging = cache_root.open_child_or_create("staging")?;
        let locks = state_root.open_child_or_create("locks")?;
        // Pair both roots before startup maintenance can remove any generations
        let _cache_pair = cache_root.lock_with_retry("pairing.lock", true)?;
        let _state_pair = state_root.lock_with_retry("pairing.lock", true)?;
        pairing::bind(&cache_root, &state_root, &entries, &staging, &locks)?;
        database::configure_limit(&mut state_root, max_bytes)?;
        let memory_budget =
            budget.map_or_else(OnceLock::new, |budget| OnceLock::from(Some(budget)));
        let inner = Arc::new(CacheInner {
            cache_root,
            state_root,
            entries,
            staging,
            locks,
            max_bytes,
            dedicated_job,
            memory_budget,
        });
        inner.check_locations()?;
        Ok(Self {
            inner,
            memory_scope: None,
        })
    }

    /// Opens the default cache under the user's XDG cache and state directories
    ///
    /// `XDG_CACHE_HOME/l2solver` stores stage directories and `XDG_STATE_HOME/l2solver` stores
    /// durable progress checkpoints and `SQLite` metadata. When either XDG variable is unset, the
    /// standard `$HOME/.cache` or `$HOME/.local/state` directory is used
    ///
    /// # Errors
    /// Returns an error when the required home or XDG paths are missing, relative, or unsafe
    pub fn from_environment(max_bytes: u64) -> Result<Self> {
        let (cache, state) = environment_roots()?;
        Self::open_at(cache, state, max_bytes)
    }

    /// Opens the default cache with a budget installed before startup maintenance
    ///
    /// # Errors
    /// Returns an error if the budget cannot admit maintenance or the cache cannot be opened
    pub fn from_environment_with_memory_budget(
        max_bytes: u64,
        budget: MemoryBudget,
    ) -> Result<Self> {
        let (cache, state) = environment_roots()?;
        Self::open_at_with_memory_budget(cache, state, max_bytes, budget)
    }

    /// Opens the default cache for inspection or explicit maintenance without startup pruning
    ///
    /// The size limit applies to this handle and is enforced by an explicit call to [`Self::prune`]
    ///
    /// # Errors
    /// Returns an error if the XDG roots cannot be resolved or the cache cannot be opened safely
    pub fn open_for_maintenance(max_bytes: u64) -> Result<Self> {
        let (cache, state) = environment_roots()?;
        Self::open_paired(&cache, &state, max_bytes, None, false)
    }

    /// Attaches the shared live-memory budget before the first cache data operation
    ///
    /// Cache clones share this one-time choice. Lookup and commit keep the metadata charge while
    /// the returned entry lives; checkpoint snapshot charges cover decoding only
    ///
    /// Lookup reserves 128 logical bytes per encoded metadata byte plus 256 bytes for the retained
    /// value. Its temporary allowance reserves 128 per encoded manifest byte, twice the encoded
    /// row string sizes, and 64 KiB for traversal. These are logical estimates rather than exact
    /// allocator or process RSS limits. `SQLite` connection and page-cache allocations are not
    /// included, and callers must account for metadata or checkpoint snapshots they clone
    ///
    /// # Errors
    /// Returns an error if a budget was already attached or cache data was already accessed
    pub fn attach_memory_budget(&self, budget: MemoryBudget) -> Result<()> {
        self.inner
            .memory_budget
            .set(Some(budget))
            .map_err(|_| CacheError::InvalidInput("cache memory budget is already fixed"))
    }

    /// Returns a handle that charges this worker's budget for cache operations
    ///
    /// The new handle shares cache data and locks, while other handles keep their own budgets
    /// The supplied budget must belong to the cache's already attached aggregate ledger
    /// Dropping a worker guard releases its unused credit; live entries retain their charges
    ///
    /// # Errors
    /// Returns an error when the cache has no attached budget or uses a different ledger
    pub fn with_memory_scope(&self, budget: &MemoryBudget) -> Result<Self> {
        let attached = self
            .inner
            .memory_budget
            .get()
            .and_then(Option::as_ref)
            .ok_or(CacheError::InvalidInput(
                "cache memory budget is not attached",
            ))?;
        if !attached.same_ledger(budget) {
            return Err(CacheError::InvalidInput(
                "cache memory scope belongs to another budget",
            ));
        }
        Ok(Self {
            inner: Arc::clone(&self.inner),
            memory_scope: Some(budget.clone()),
        })
    }

    /// Returns the configured maximum size in bytes
    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        self.inner.max_bytes
    }
}

fn environment_roots() -> Result<(PathBuf, PathBuf)> {
    let cache_base = xdg_path("XDG_CACHE_HOME", Path::new(".cache"))?;
    let state_fallback = PathBuf::from(".local").join("state");
    let state_base = xdg_path("XDG_STATE_HOME", &state_fallback)?;
    Ok((cache_base.join("l2solver"), state_base.join("l2solver")))
}

fn xdg_path(name: &str, fallback: &Path) -> Result<PathBuf> {
    let path = if let Some(path) = env::var_os(name) {
        PathBuf::from(path)
    } else {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or(CacheError::InvalidInput("HOME is not set"))?;
        home.join(fallback)
    };
    if !path.is_absolute() {
        return Err(CacheError::InvalidInput(
            "XDG cache and state paths must be absolute",
        ));
    }
    Ok(path)
}
