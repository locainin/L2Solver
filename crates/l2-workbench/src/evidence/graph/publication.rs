//! Indexed lookups for a single verified publication snapshot

use super::{DiskGraph, Io, Seal, invalid};
use std::io::Result;

impl DiskGraph {
    pub(in crate::evidence) fn verified_snapshot<T>(
        &self,
        emit: impl FnOnce(Option<usize>) -> Result<T>,
    ) -> Result<T> {
        // A writer needs a read transaction spanning both the identity and output passes
        // A reopened reader already owns its snapshot
        let tx = self
            .db
            .is_autocommit()
            .then(|| self.db.unchecked_transaction())
            .transpose()
            .io()?;
        self.verify()?;
        let result = emit(Seal::load(&self.db)?.blob_limit)?;
        if let Some(tx) = tx {
            tx.commit().io()?;
        }
        Ok(result)
    }

    pub(in crate::evidence) fn blob_descriptor(&self, index: usize) -> Result<(String, usize)> {
        self.db
            .prepare_cached("SELECT id,size FROM blobs WHERE ordinal=?1")
            .io()?
            .query_row([index + 1], |row| Ok((row.get(0)?, row.get(1)?)))
            .io()
    }

    pub(in crate::evidence) fn blob_position(&self, id: &str) -> Result<usize> {
        self.position("SELECT ordinal FROM blobs WHERE id=?1", id)
    }

    pub(in crate::evidence) fn source_position(&self, id: &str) -> Result<usize> {
        self.position("SELECT ordinal FROM sources WHERE id=?1", id)
    }

    fn position(&self, sql: &str, id: &str) -> Result<usize> {
        let ordinal: usize = self
            .db
            .prepare_cached(sql)
            .io()?
            .query_row([id], |row| row.get(0))
            .io()?;
        ordinal
            .checked_sub(1)
            .ok_or_else(|| invalid("invalid graph ordinal"))
    }
}
