//! Scratch indexes for the gap between published nodes and their ordered links

use super::invalid;
use rusqlite::{Connection, Row, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io};

const RESIDENT_ROWS: usize = 4096;

// Each published node is inserted once. Missing or duplicated references must
// still fail even when the relevant node and edge are many pages apart
pub(super) struct Index<T> {
    resident: HashMap<u64, T>,
    spill: Option<Spill>,
}

impl<T> Default for Index<T> {
    fn default() -> Self {
        Self {
            resident: HashMap::new(),
            spill: None,
        }
    }
}

impl<T: Serialize + DeserializeOwned> Index<T> {
    pub(super) fn insert(&mut self, key: u64, value: T) -> io::Result<()> {
        // Once disk storage is active, keep all new keys there even after
        // removals. A duplicate must conflict in one of the two stores
        if self.resident.contains_key(&key) {
            return Err(invalid("repeated frame index node"));
        }
        if self.spill.is_none() && self.resident.len() < RESIDENT_ROWS {
            self.resident.try_reserve(1).map_err(io::Error::other)?;
            self.resident.insert(key, value);
            return Ok(());
        }
        if self.spill.is_none() {
            self.spill = Some(Spill::open()?);
        }
        self.spill
            .as_mut()
            .ok_or_else(|| invalid("missing scratch index"))?
            .put(key, &value)
    }

    pub(super) fn remove(&mut self, key: u64) -> io::Result<Option<T>> {
        if let Some(value) = self.resident.remove(&key) {
            return Ok(Some(value));
        }
        let Some(db) = &mut self.spill else {
            return Ok(None);
        };
        let value = db.query(
            "DELETE FROM entries WHERE id=?1 RETURNING id,body,digest",
            key,
        )?;
        if value.is_some() {
            db.rows = db
                .rows
                .checked_sub(1)
                .ok_or_else(|| invalid("frame index underflow"))?;
        }
        Ok(value)
    }

    pub(super) fn matches(&self, key: u64, check: impl FnOnce(&T) -> bool) -> io::Result<bool> {
        if let Some(value) = self.resident.get(&key) {
            return Ok(check(value));
        }
        let Some(db) = &self.spill else {
            return Ok(false);
        };
        let value = db.query("SELECT id,body,digest FROM entries WHERE id=?1", key)?;
        Ok(value.as_ref().is_some_and(check))
    }

    pub(super) fn update(
        &mut self,
        key: u64,
        apply: impl FnOnce(&mut T) -> io::Result<()>,
    ) -> io::Result<bool> {
        if let Some(value) = self.resident.get_mut(&key) {
            apply(value)?;
        } else if let Some(mut value) = self.remove(key)? {
            apply(&mut value)?;
            self.insert(key, value)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.resident.is_empty() && self.spill.as_ref().is_none_or(|db| db.rows == 0)
    }

    pub(super) fn finish(self, mut check: impl FnMut(T) -> io::Result<()>) -> io::Result<()> {
        for value in self.resident.into_values() {
            check(value)?;
        }
        if let Some(spill) = self.spill {
            let mut stmt = spill
                .db
                .prepare("SELECT id,body,digest FROM entries")
                .map_err(io::Error::other)?;
            let mut rows = stmt.query([]).map_err(io::Error::other)?;
            let mut seen = 0;
            while let Some(row) = rows.next().map_err(io::Error::other)? {
                check(decode(row)?)?;
                seen += 1;
            }
            if seen != spill.rows {
                return Err(invalid("lost frame index row"));
            }
        }
        Ok(())
    }
}

struct Spill {
    db: Connection,
    rows: usize,
    _directory: tempfile::TempDir,
}

impl Spill {
    fn open() -> io::Result<Self> {
        // The system temporary directory can be shared with other users
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir()?;
        let db =
            Connection::open(directory.path().join("index.sqlite")).map_err(io::Error::other)?;
        // Only the original package has evidentiary value. Discard the scratch
        // transaction on any I/O error and rebuild it on the next verification
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-512;
             PRAGMA journal_mode=OFF;
             PRAGMA synchronous=OFF;
             CREATE TABLE entries(id INTEGER PRIMARY KEY, body BLOB NOT NULL, digest BLOB NOT NULL) STRICT;
             BEGIN;"
        ).map_err(io::Error::other)?;
        Ok(Self {
            db,
            rows: 0,
            _directory: directory,
        })
    }

    fn put(&mut self, key: u64, value: &impl Serialize) -> io::Result<()> {
        let body = serde_json::to_vec(value)?;
        let digest = checksum(key, &body);
        self.db
            .prepare_cached("INSERT INTO entries VALUES (?1,?2,?3)")
            .and_then(|mut statement| statement.execute(params![key, body, digest]))
            .map_err(io::Error::other)?;
        self.rows += 1;
        Ok(())
    }

    fn query<T: DeserializeOwned>(&self, sql: &str, key: u64) -> io::Result<Option<T>> {
        let mut stmt = self.db.prepare_cached(sql).map_err(io::Error::other)?;
        let mut rows = stmt.query([key]).map_err(io::Error::other)?;
        rows.next()
            .map_err(io::Error::other)?
            .map(decode)
            .transpose()
    }
}

fn checksum(key: u64, body: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(key.to_be_bytes())
        .chain_update(body)
        .finalize()
        .into()
}

fn decode<T: DeserializeOwned>(row: &Row<'_>) -> io::Result<T> {
    let key = row.get(0).map_err(io::Error::other)?;
    // Decode before advancing the cursor to avoid an extra owned row buffer
    let body = row
        .get_ref(1)
        .map_err(io::Error::other)?
        .as_blob()
        .map_err(io::Error::other)?;
    let digest: [u8; 32] = row.get(2).map_err(io::Error::other)?;
    if checksum(key, body) != digest {
        return Err(invalid("damaged frame index row"));
    }
    Ok(serde_json::from_slice(body)?)
}

#[cfg(test)]
#[path = "../../../../../tests/result_directory/manifest/verify/frames/index.rs"]
mod tests;
