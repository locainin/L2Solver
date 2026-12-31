//! One private writer for active frame ranges. The existing durable Case checkpoint
//! serializes the ordered rows, so recovery never trusts a scratch database path

use super::{FrameQueue, Partition, RecoveryExecutionError, RecoveryOmission};
use crate::workbench::recovery_executor::RecoveryStage;
use rusqlite::{Connection, Row, Transaction, params};
use serde::{
    Serialize, Serializer,
    ser::{Error as _, SerializeSeq},
};
use sha2::{Digest, Sha256};
use std::{error::Error, path::Path};

pub(super) struct Store {
    db: Connection,
    // Independent of SQLite so a lost row cannot look like a drained queue
    committed: usize,
    // Close SQLite before removing its files
    _directory: tempfile::TempDir,
}

type Result<T> = std::result::Result<T, RecoveryExecutionError>;

fn storage(error: impl Error + 'static) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::MaterializeFraming,
        source: Box::new(error),
    }
}

impl Store {
    fn open(parent: &Path) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix("frames-")
            .tempdir_in(parent)
            .map_err(storage)?;
        let db = Connection::open(directory.path().join("ranges.sqlite")).map_err(storage)?;
        // The job checkpoint is the crash boundary. The transient journal needs
        // atomic rollback within a process, without a disk sync on every 4 KiB
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
            PRAGMA cache_size=-256;
            PRAGMA journal_mode=MEMORY;
            PRAGMA synchronous=OFF;
            PRAGMA locking_mode=EXCLUSIVE;
            PRAGMA max_page_count=16384;
            CREATE TABLE ranges(
                turn INTEGER PRIMARY KEY,
                receipt INTEGER NOT NULL UNIQUE,
                cursor INTEGER NOT NULL,
                state BLOB NOT NULL CHECK(length(state)<=1024),
                digest BLOB NOT NULL CHECK(length(digest)=32)
            ) STRICT;",
        )
        .map_err(storage)?;
        Ok(Self {
            db,
            committed: 0,
            _directory: directory,
        })
    }

    fn append(tx: &Transaction<'_>, part: &Partition) -> Result<()> {
        let bytes = serde_json::to_vec(part).map_err(storage)?;
        // Each page rotates one cursor through the same three SQL statements
        tx.prepare_cached("INSERT INTO ranges(receipt,cursor,state,digest) VALUES(?1,?2,?3,?4)")
            .map_err(storage)?
            .execute(params![
                part.receipt,
                part.next,
                bytes,
                Sha256::digest(&bytes).as_slice()
            ])
            .map_err(storage)?;
        Ok(())
    }

    fn decode(row: &Row<'_>) -> Result<Partition> {
        let receipt: u64 = row.get(0).map_err(storage)?;
        let cursor: usize = row.get(1).map_err(storage)?;
        let bytes = row
            .get_ref(2)
            .map_err(storage)?
            .as_blob()
            .map_err(storage)?;
        let digest: [u8; 32] = row.get(3).map_err(storage)?;
        let part: Partition = serde_json::from_slice(bytes).map_err(storage)?;
        if part.receipt != receipt
            || part.next != cursor
            || Sha256::digest(bytes).as_slice() != digest
        {
            return Err(super::RecoveryError::InvalidCheckpoint.into());
        }
        Ok(part)
    }

    // Validate rows on every exit path, including checkpoint serialization and
    // interruption reports. Read only the head for an ordinary scheduling turn
    fn visit<E>(
        &self,
        limit: usize,
        map: impl Fn(RecoveryExecutionError) -> E,
        mut visit: impl FnMut(Partition) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let sql_error = |error| map(storage(error));
        let mut statement = self
            .db
            .prepare_cached("SELECT receipt,cursor,state,digest FROM ranges ORDER BY turn LIMIT ?1")
            .map_err(sql_error)?;
        let mut rows = statement.query([limit]).map_err(sql_error)?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(sql_error)? {
            visit(Self::decode(row).map_err(&map)?)?;
            count += 1;
        }
        if count != self.committed.min(limit) {
            return Err(map(super::RecoveryError::InvalidCheckpoint.into()));
        }
        Ok(())
    }

    fn first(&self) -> Result<Option<Partition>> {
        let mut head = None;
        self.visit(1, std::convert::identity, |part| {
            head = Some(part);
            Ok(())
        })?;
        Ok(head)
    }
}

impl FrameQueue {
    pub(in crate::workbench::recovery_executor) fn active_count(&self) -> usize {
        self.pending.len() + self.active.as_ref().map_or(0, |store| store.committed)
    }

    pub(super) fn first(&mut self, parent: &Path) -> Result<Option<Partition>> {
        if self.active.is_none() && !self.pending.is_empty() {
            self.active = Some(Store::open(parent)?);
        }
        let Some(store) = self.active.as_mut() else {
            return Ok(None);
        };
        if !self.pending.is_empty() {
            let tx = store.db.transaction().map_err(storage)?;
            for part in &self.pending {
                Store::append(&tx, part)?;
            }
            tx.commit().map_err(storage)?;
            store.committed += self.pending.len();
            self.pending.clear();
        }
        store.first()
    }

    pub(super) fn advance(&mut self, part: &Partition, prior: usize, keep: bool) -> Result<()> {
        let store = self
            .active
            .as_mut()
            .ok_or(super::RecoveryError::InvariantFailure)?;
        let tx = store.db.transaction().map_err(storage)?;
        // Compare the old ordinal as well as the identity. A stale page cannot
        // retire a newer cursor or charge the same interval a second time
        if tx
            .prepare_cached("DELETE FROM ranges WHERE receipt=?1 AND cursor=?2")
            .map_err(storage)?
            .execute(params![part.receipt, prior])
            .map_err(storage)?
            != 1
        {
            return Err(super::RecoveryError::InvariantFailure.into());
        }
        if keep {
            Store::append(&tx, part)?;
        }
        tx.commit().map_err(storage)?;
        if !keep {
            store.committed = store
                .committed
                .checked_sub(1)
                .ok_or(super::RecoveryError::InvariantFailure)?;
            if store.committed == 0 && store.first()?.is_none() {
                self.active = None;
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn report_remaining(
        &mut self,
        case: &l2_workbench::evidence::Case,
        records: bool,
        omissions: &mut Vec<RecoveryOmission>,
    ) -> Result<()> {
        if let Some(store) = &self.active {
            store.visit(store.committed + 1, std::convert::identity, |part| {
                part.report_remaining(case, records, omissions);
                Ok(())
            })?;
        }
        self.active = None;
        for part in self.pending.drain(..) {
            part.report_remaining(case, records, omissions);
        }
        Ok(())
    }
}

impl Serialize for FrameQueue {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(None)?;
        if let Some(store) = &self.active {
            store.visit(store.committed + 1, S::Error::custom, |part| {
                sequence.serialize_element(&part)
            })?;
        }
        for part in &self.pending {
            sequence.serialize_element(part)?;
        }
        sequence.end()
    }
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/frame_queue/store.rs"]
mod tests;
