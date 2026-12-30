//! Keep the earliest committed node for each lookup key. This projection
//! can be rebuilt from the exact node and edge prefix on restart

use super::{
    RecoveryError, RecoveryExecutionError,
    case_index_memory::{self, operational as storage},
};
use l2_workbench::job::MemoryLease;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const RESIDENT: usize = 4096;
const BUCKETS: usize = 4096;
type Result<T> = std::result::Result<T, RecoveryExecutionError>;

#[derive(Default)]
pub(in crate::workbench) struct FirstNode<const N: usize> {
    inline: HashMap<[u8; N], u64>,
    store: Option<Store>,
}

struct Store {
    db: Connection,
    // A missing row must not silently authorize a new representative
    counts: Vec<usize>,
}

impl<const N: usize> FirstNode<N> {
    pub(in crate::workbench) fn get(&self, key: &[u8; N]) -> Result<Option<u64>> {
        self.store.as_ref().map_or_else(
            || Ok(self.inline.get(key).copied()),
            |store| store.find(key),
        )
    }

    pub(in crate::workbench) fn insert(
        &mut self,
        key: [u8; N],
        node: u64,
        memory: &mut Option<MemoryLease>,
    ) -> Result<()> {
        if self.get(&key)?.is_some() {
            return Ok(());
        }
        if self.inline.len() == RESIDENT {
            self.spill(memory)?;
        }
        if let Some(store) = &mut self.store {
            return insert(&store.db, &mut store.counts, &key, node);
        }
        case_index_memory::hash_row::<[u8; N]>(memory)?;
        self.inline.try_reserve(1).map_err(storage)?;
        self.inline.insert(key, node);
        Ok(())
    }

    fn spill(&mut self, memory: &mut Option<MemoryLease>) -> Result<()> {
        let mut db = case_index_memory::open_index(memory)?;
        let mut counts = Vec::new();
        counts.try_reserve_exact(BUCKETS).map_err(storage)?;
        counts.resize(BUCKETS, 0);
        db.execute_batch(
            "CREATE TABLE outputs(bucket INTEGER, ident BLOB, node INTEGER, digest BLOB,
             PRIMARY KEY(bucket,ident)) STRICT, WITHOUT ROWID;",
        )
        .map_err(storage)?;
        let tx = db.transaction().map_err(storage)?;
        for (key, &node) in &self.inline {
            insert(&tx, &mut counts, key, node)?;
        }
        tx.commit().map_err(storage)?;
        // Keep the old lookup table authoritative until the transaction commits
        self.store = Some(Store { db, counts });
        self.inline = HashMap::new();
        case_index_memory::release_hash_rows::<[u8; N]>(memory, RESIDENT)
    }
}

fn bucket(key: &[u8]) -> usize {
    let [first, second, ..]: [u8; 32] = Sha256::digest(key).into();
    usize::from(u16::from_le_bytes([first, second])) % BUCKETS
}

fn checksum(key: &[u8], node: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(key)
        .chain_update(node.to_le_bytes())
        .finalize()
        .into()
}

fn insert(db: &Connection, counts: &mut [usize], key: &[u8], node: u64) -> Result<()> {
    let number = bucket(key);
    let count = counts
        .get_mut(number)
        .ok_or(RecoveryError::InvariantFailure)?;
    let next = count
        .checked_add(1)
        .ok_or(RecoveryError::InvariantFailure)?;
    db.prepare_cached("INSERT INTO outputs VALUES(?1,?2,?3,?4)")
        .map_err(storage)?
        .execute(params![number, key, node, checksum(key, node)])
        .map_err(storage)?;
    *count = next;
    Ok(())
}

impl Store {
    fn find(&self, key: &[u8]) -> Result<Option<u64>> {
        let number = bucket(key);
        let found = self
            .db
            .prepare_cached("SELECT node,digest FROM outputs WHERE bucket=?1 AND ident=?2")
            .map_err(storage)?
            .query_row(params![number, key], |row| {
                Ok((row.get::<_, u64>(0)?, row.get::<_, [u8; 32]>(1)?))
            })
            .optional()
            .map_err(storage)?;
        if let Some((id, digest)) = found {
            if checksum(key, id) != digest {
                return Err(RecoveryError::InvariantFailure.into());
            }
            return Ok(Some(id));
        }
        // Check just the relevant partition on a miss. A full COUNT for
        // every novel output would be quadratic on large investigations
        let actual = self
            .db
            .prepare_cached("SELECT count(*) FROM outputs WHERE bucket=?1")
            .map_err(storage)?
            .query_row([number], |row| row.get::<_, usize>(0))
            .map_err(storage)?;
        if self.counts.get(number) != Some(&actual) {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_first_node.rs"]
mod tests;
