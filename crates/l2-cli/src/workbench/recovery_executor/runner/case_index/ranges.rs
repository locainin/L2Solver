//! Ordered, distinct validated origins for recursive expansion
//! Checkpoint restoration rebuilds this index from the committed edge prefix

use super::{
    MemoryLease, RecoveryError, RecoveryExecutionError,
    case_index_memory::{self, operational as storage},
    index_allocation_error,
};
use rusqlite::{Connection, params};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Bound,
};

type Result<T> = std::result::Result<T, RecoveryExecutionError>;
const RESIDENT: usize = 4096;
const PAGE: usize = 1024;

#[derive(Default)]
pub(super) struct Ranges {
    by_receipt: HashMap<u64, Inputs>,
    pairs: usize,
    store: Option<Connection>,
}

#[derive(Default)]
struct Inputs {
    // Keep cardinality across the spill to detect lost rows while paging
    count: usize,
    inline: BTreeSet<u64>,
}

impl Ranges {
    pub(super) fn insert(
        &mut self,
        receipt: u64,
        input: u64,
        memory: &mut Option<MemoryLease>,
    ) -> Result<usize> {
        let prior = self.by_receipt.get(&receipt);
        if self.store.is_none() && prior.is_some_and(|bucket| bucket.inline.contains(&input)) {
            return Ok(0);
        }
        let new = prior.is_none();
        if self.store.is_none() && self.pairs == RESIDENT {
            self.spill(memory)?;
        }
        case_index_memory::validated_range::<Inputs>(memory, new, self.store.is_none())?;
        if new {
            self.by_receipt
                .try_reserve(1)
                .map_err(index_allocation_error)?;
        }
        if let Some(db) = &self.store
            && !write(db, receipt, input)?
        {
            return Ok(0);
        }
        let bucket = self.by_receipt.entry(receipt).or_default();
        if self.store.is_none() {
            bucket.inline.insert(input);
        }
        bucket.count += 1;
        self.pairs += 1;
        // Charge every unique pair identically on either side of the spill
        Ok(if new {
            2 * size_of::<u64>()
        } else {
            size_of::<u64>()
        })
    }

    fn spill(&mut self, memory: &mut Option<MemoryLease>) -> Result<()> {
        let mut db = case_index_memory::open_index(memory)?;
        db.execute_batch(
            "CREATE TABLE inputs(receipt INTEGER, input INTEGER, checksum BLOB,
            PRIMARY KEY(receipt,input)) STRICT, WITHOUT ROWID;",
        )
        .map_err(storage)?;
        let tx = db.transaction().map_err(storage)?;
        for (&receipt, bucket) in &self.by_receipt {
            for &id in &bucket.inline {
                if !write(&tx, receipt, id)? {
                    return Err(RecoveryError::InvariantFailure.into());
                }
            }
        }
        tx.commit().map_err(storage)?;
        for bucket in self.by_receipt.values_mut() {
            bucket.inline.clear();
        }
        self.store = Some(db);
        case_index_memory::end_range_spill(memory, self.pairs)
    }
    pub(super) fn page(&self, receipt: u64, after: u64, seen: usize) -> Result<Vec<u64>> {
        let Some(bucket) = self.by_receipt.get(&receipt) else {
            return Ok(Vec::new());
        };
        let expected = bucket
            .count
            .checked_sub(seen)
            .ok_or(RecoveryError::InvariantFailure)?
            .min(PAGE);
        let mut page = Vec::new();
        page.try_reserve_exact(expected)
            .map_err(index_allocation_error)?;
        if let Some(db) = &self.store {
            let mut stmt = db.prepare_cached(
                "SELECT input,checksum FROM inputs WHERE receipt=?1 AND input>?2 ORDER BY input LIMIT ?3"
            ).map_err(storage)?;
            let mut rows = stmt.query(params![receipt, after, PAGE]).map_err(storage)?;
            while let Some(row) = rows.next().map_err(storage)? {
                let id = row.get::<_, u64>(0).map_err(storage)?;
                let digest = row
                    .get_ref(1)
                    .map_err(storage)?
                    .as_blob()
                    .map_err(|_| RecoveryError::InvariantFailure)?;
                if digest != checksum(receipt, id) || page.len() >= expected {
                    return Err(RecoveryError::InvariantFailure.into());
                }
                page.push(id);
            }
        } else {
            page.extend(
                bucket
                    .inline
                    .range((Bound::Excluded(after), Bound::Unbounded))
                    .take(PAGE)
                    .copied(),
            );
        }
        if page.len() != expected {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(page)
    }
}

fn checksum(receipt: u64, input: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(receipt.to_le_bytes())
        .chain_update(input.to_le_bytes())
        .finalize()
        .into()
}

fn write(db: &Connection, receipt: u64, input: u64) -> Result<bool> {
    db.prepare_cached("INSERT INTO inputs VALUES(?1,?2,?3) ON CONFLICT(receipt,input) DO NOTHING")
        .map_err(storage)?
        .execute(params![receipt, input, checksum(receipt, input)])
        .map(|count| count == 1)
        .map_err(storage)
}

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_validated_ranges.rs"]
mod tests;
