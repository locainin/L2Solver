//! Ordered source admission from the immutable Case prefix
//!
//! Only sort keys enter the private journal. The scheduler obtains the original
//! node from the Case and checks that it still agrees with the selected key

use super::case_index_memory::operational as storage;
use super::{
    Case, INDEX_RADIX_PASSES, MemoryLease, RecoveryError, RecoveryExecutionError,
    index_allocation_error, source_priority,
};
use l2_workbench::evidence::Node;
use rusqlite::{Connection, Row, params};

type Result<T> = std::result::Result<T, RecoveryExecutionError>;
const RESIDENT: usize = 1024;
const PAGE: usize = 128;
const TINY: usize = 64;

#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    priority: u16,
    digest: [u8; 32],
    id: u64,
}

impl Key {
    fn of(node: &Node) -> Result<Option<Self>> {
        let (Some(priority), Some(blob)) = (source_priority(&node.kind), &node.blob) else {
            return Ok(None);
        };
        // Binary order of the digest equals bytewise order of canonical lowercase hex
        let digest = blob
            .strip_prefix("sha256:")
            .and_then(l2_workbench::parse_sha256_digest)
            .ok_or(RecoveryError::InvariantFailure)?;
        Ok(Some(Self {
            priority: u16::from_be_bytes(priority.into()),
            digest,
            id: node.id,
        }))
    }

    fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            priority: row.get(0)?,
            digest: row.get(1)?,
            id: row.get(2)?,
        })
    }

    fn insert(self, db: &Connection) -> Result<()> {
        let written = db
            .prepare_cached("INSERT INTO roots VALUES(?1,?2,?3)")
            .and_then(|mut stmt| stmt.execute(params![self.priority, self.digest, self.id]))
            .map_err(storage)?;
        if written != 1 {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Roots {
    rows: Vec<Key>,
    db: Option<Connection>,
    count: usize,
    start: usize,
    // Dropped after the cache and the retained key buffer
    memory: Option<MemoryLease>,
}

impl Roots {
    pub(super) fn new(memory: Option<MemoryLease>) -> Self {
        Self {
            memory,
            ..Self::default()
        }
    }

    pub(super) const fn count(&self) -> usize {
        self.count
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        if let Some(lease) = &mut self.memory {
            lease.try_resize(bytes as u64).map_err(storage)?;
        }
        Ok(())
    }

    pub(super) fn add(&mut self, node: &Node) -> Result<usize> {
        let Some(key) = Key::of(node)? else {
            return Ok(0);
        };
        if self.count == RESIDENT {
            self.spill()?;
        }
        if let Some(db) = &self.db {
            key.insert(db)?;
        } else {
            if self.rows.len() == self.rows.capacity() {
                let old = self.rows.capacity();
                let target = (old * 2).clamp(4, RESIDENT);
                // Admit old and new allocations together during reallocation
                self.charge((old + target) * size_of::<Key>())?;
                self.rows
                    .try_reserve_exact(target - old)
                    .map_err(index_allocation_error)?;
                self.charge(self.rows.capacity() * size_of::<Key>())?;
            }
            self.rows.push(key);
        }
        self.count += 1;
        // Preserve the logical work for both seed enumeration and descriptor output
        Ok(2 + size_of::<u64>() + 2 * node.kind.len() + super::CONTENT_ID_BYTES)
    }

    fn spill(&mut self) -> Result<()> {
        let db = super::case_index_memory::open_index(&mut self.memory)?;
        db.execute_batch(
            "CREATE TABLE roots(priority INTEGER, digest BLOB CHECK(length(digest)=32),
             node INTEGER, PRIMARY KEY(priority,digest,node)) STRICT, WITHOUT ROWID;
             BEGIN IMMEDIATE;",
        )
        .map_err(storage)?;
        for &key in &self.rows {
            key.insert(&db)?;
        }
        // Reuse the admitted vector for keyset pages after the transaction commits
        self.rows.clear();
        self.db = Some(db);
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<usize> {
        if self.count <= TINY {
            return self.sort_tiny();
        }
        if let Some(db) = &self.db {
            db.execute_batch("COMMIT").map_err(storage)?;
        } else {
            self.rows.sort_unstable();
        }
        // The frozen work unit is the existing radix ordering cost, independent
        // of the storage backend. Canonical IDs all share the sha256 prefix
        self.count
            .checked_mul(2)
            .and_then(|n| n.checked_add(256))
            .and_then(|n| n.checked_mul(INDEX_RADIX_PASSES - "sha256:".len()))
            .ok_or_else(|| RecoveryError::InvariantFailure.into())
    }

    fn sort_tiny(&mut self) -> Result<usize> {
        // The comparison count is part of the frozen work ledger. Rust chooses
        // a different sorting path for full keys than for the original usize indices
        let mut order = std::array::from_fn::<_, TINY, _>(|id| id);
        let order = order
            .get_mut(..self.count)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mut comparisons = 0;
        order.sort_unstable_by(|a, b| {
            comparisons += 1;
            self.rows.get(*a).cmp(&self.rows.get(*b))
        });
        let mut original = [Key::default(); TINY];
        let source = original
            .get_mut(..self.count)
            .ok_or(RecoveryError::InvariantFailure)?;
        source.copy_from_slice(&self.rows);
        for (key, index) in self.rows.iter_mut().zip(order) {
            *key = *source.get(*index).ok_or(RecoveryError::InvariantFailure)?;
        }
        Ok(comparisons)
    }

    fn cached(&self, position: usize) -> Option<Key> {
        self.rows.get(position.checked_sub(self.start)?).copied()
    }

    fn previous(&self, next: usize) -> Result<Option<Key>> {
        let Some(position) = next.checked_sub(1) else {
            return Ok(None);
        };
        if let Some(key) = self.cached(position) {
            return Ok(Some(key));
        }
        // Only a rebuilt cursor starts outside the current page. Verify the
        // exact rank once before continuing with indexed tuple comparisons
        let db = self.db.as_ref().ok_or(RecoveryError::InvariantFailure)?;
        db.query_row(
            "SELECT priority,digest,node FROM roots ORDER BY priority,digest,node LIMIT 1 OFFSET ?1",
            [position], Key::decode,
        ).map(Some).map_err(storage)
    }

    pub(super) fn validate_position(
        &self,
        total: usize,
        next: usize,
        previous: Option<u64>,
    ) -> Result<()> {
        if self.count != total || next > total || self.previous(next)?.map(|key| key.id) != previous
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        Ok(())
    }

    fn load(&mut self, position: usize) -> Result<()> {
        let after = self.previous(position)?.unwrap_or(Key {
            priority: 0,
            digest: [0; 32],
            id: 0,
        });
        let db = self.db.as_ref().ok_or(RecoveryError::InvariantFailure)?;
        let mut statement = db
            .prepare_cached(
                "SELECT priority,digest,node FROM roots WHERE (priority,digest,node)>(?1,?2,?3)
             ORDER BY priority,digest,node LIMIT ?4",
            )
            .map_err(storage)?;
        let mut rows = statement
            .query(params![after.priority, after.digest, after.id, PAGE])
            .map_err(storage)?;
        self.rows.clear();
        self.start = position;
        let mut prior = after;
        while let Some(row) = rows.next().map_err(storage)? {
            let key = Key::decode(row).map_err(storage)?;
            if key <= prior {
                return Err(RecoveryError::InvariantFailure.into());
            }
            self.rows.push(key);
            prior = key;
        }
        if self.rows.len() != (self.count - position).min(PAGE) {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(())
    }

    pub(super) fn read<'a>(&mut self, case: &'a Case, position: usize) -> Result<&'a Node> {
        if position >= self.count {
            return Err(RecoveryError::InvariantFailure.into());
        }
        if self.cached(position).is_none() {
            self.load(position)?;
        }
        let key = self
            .cached(position)
            .ok_or(RecoveryError::InvariantFailure)?;
        let node = case.node(key.id).ok_or(RecoveryError::InvariantFailure)?;
        if Key::of(node)? != Some(key) {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(node)
    }
}

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_root_seeds.rs"]
mod tests;
