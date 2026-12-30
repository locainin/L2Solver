//! SQLite connection lifecycle and atomic graph updates

use super::{GraphBatch, GraphMetadata, Seal, schema};
use rusqlite::Connection;
use std::{
    error::Error,
    io::{self, Result},
    path::Path,
};

pub(super) fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

pub(super) trait Io<T> {
    fn io(self) -> Result<T>;
}

impl<T, E: Error + Send + Sync + 'static> Io<T> for std::result::Result<T, E> {
    fn io(self) -> Result<T> {
        self.map_err(io::Error::other)
    }
}

/// One writer or a pinned read snapshot of a disk-backed evidence graph
///
/// Nodes, origins and relationships keep their original one-based identities
///
/// The workspace digest establishes consistency. Acquisition and source
/// identity are checked separately by the caller
#[derive(Debug)]
pub struct DiskGraph {
    pub(super) db: Connection,
}

impl DiskGraph {
    /// Create an empty graph at a fresh regular file path
    ///
    /// # Errors
    /// Fails if the path exists or the storage engine cannot initialize the graph
    pub fn create(path: &Path) -> Result<Self> {
        let mut db = schema::create(path)?;
        let tx = db.transaction().io()?;
        Seal::default().save(&tx)?;
        tx.commit().io()?;
        Ok(Self { db })
    }

    /// Open an existing graph for read-only queries on a consistent snapshot
    ///
    /// # Errors
    /// Returns an error for wrong versions, missing files or malformed metadata
    pub fn open(path: &Path) -> Result<Self> {
        let db = schema::open(path)?;
        Seal::load(&db)?;
        Ok(Self { db })
    }

    /// Read the recorded graph identity without materializing the graph
    ///
    /// # Errors
    /// Returns an error for unreadable or inconsistent metadata. Use
    /// [`Self::verify`] to independently check the contents
    pub fn metadata(&self) -> Result<GraphMetadata> {
        Seal::load(&self.db)?.metadata()
    }

    /// Append a batch atomically, including its canonical identity and counters
    ///
    /// # Errors
    /// Any failed operation aborts the batch, including an error caught by the caller
    pub fn transaction<T>(
        &mut self,
        update: impl FnOnce(&mut GraphBatch<'_>) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .io()?;
        let mut batch = GraphBatch::new(&tx)?;
        let result = update(&mut batch)?;
        batch.finish()?;
        tx.commit().io()?;
        Ok(result)
    }
}
