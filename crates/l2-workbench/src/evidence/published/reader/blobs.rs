//! Verify blob identity, length and reachability without trusting declared counts

use super::stream::invalid;
use crate::evidence::published::{
    blob_index,
    format::{BlobReference, INDEX_VERSION},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::HashMap, io, rc::Rc};

pub(super) enum Blobs {
    Memory {
        entries: HashMap<Rc<str>, usize>,
        ordered: Vec<(Rc<str>, usize, bool)>,
    },
    Disk(Connection),
}

impl Blobs {
    pub(super) fn new(count: usize) -> io::Result<Self> {
        // Counts only select a backend. Every entry follows a validated record
        if count <= blob_index::RESIDENT {
            return Ok(Self::Memory {
                entries: HashMap::new(),
                ordered: Vec::new(),
            });
        }
        // Length is an unsigned wire value and may exceed SQLite's signed integer range
        blob_index::open(
            "CREATE TABLE blobs(
               ordinal INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, size BLOB NOT NULL,
               seen INTEGER NOT NULL DEFAULT 0
             ) STRICT;",
        )
        .map(Self::Disk)
    }

    pub(super) fn insert(&mut self, index: usize, id: &str, length: usize) -> io::Result<()> {
        let inserted = match self {
            Self::Memory { entries, ordered } => {
                entries.try_reserve(1).map_err(io::Error::other)?;
                ordered.try_reserve(1).map_err(io::Error::other)?;
                let id = Rc::<str>::from(id);
                let fresh = entries.insert(Rc::clone(&id), index).is_none();
                ordered.push((id, length, false));
                fresh
            }
            Self::Disk(db) => db.prepare_cached(
                "INSERT INTO blobs(ordinal,id,size) VALUES(?1,?2,?3) ON CONFLICT(id) DO NOTHING",
            ).map_err(io::Error::other)?
                .execute(params![index, id, length.to_le_bytes()])
                .map_err(io::Error::other)? == 1,
        };
        if !inserted {
            return Err(invalid("duplicate evidence blob"));
        }
        Ok(())
    }

    pub(super) fn source_length(&mut self, id: &str) -> io::Result<usize> {
        self.mark(&BlobReference::Id(id.to_owned()))?
            .map(|(_, size)| size)
            .ok_or_else(|| invalid("missing source blob"))
    }

    pub(super) fn resolve_reference(
        &mut self,
        reference: Option<BlobReference>,
        version: u32,
    ) -> io::Result<(Option<String>, Option<usize>)> {
        let Some(reference) = reference else {
            return Ok((None, None));
        };
        if version < INDEX_VERSION && matches!(reference, BlobReference::Index(_)) {
            return Err(invalid("node blob reference requires version five"));
        }
        let (id, size) = self.mark(&reference)?.ok_or_else(|| {
            invalid(match reference {
                BlobReference::Id(_) => "missing node blob",
                BlobReference::Index(_) => "missing node blob reference",
            })
        })?;
        Ok((Some(id), Some(size)))
    }

    fn mark(&mut self, key: &BlobReference) -> io::Result<Option<(String, usize)>> {
        match self {
            Self::Memory { entries, ordered } => {
                let index = match key {
                    BlobReference::Id(id) => entries.get(id.as_str()).copied(),
                    BlobReference::Index(index) => Some(*index),
                };
                Ok(index
                    .and_then(|i| ordered.get_mut(i))
                    .map(|(id, size, seen)| {
                        *seen = true;
                        (id.to_string(), *size)
                    }))
            }
            Self::Disk(db) => match key {
                BlobReference::Id(id) => lookup(
                    db,
                    "UPDATE blobs SET seen=1 WHERE id=?1 RETURNING id,size",
                    id,
                ),
                BlobReference::Index(index) => lookup(
                    db,
                    "UPDATE blobs SET seen=1 WHERE ordinal=?1 RETURNING id,size",
                    index,
                ),
            },
        }
    }

    pub(super) fn has_orphan(&self) -> io::Result<bool> {
        match self {
            Self::Memory { ordered, .. } => Ok(ordered.iter().any(|(_, _, seen)| !seen)),
            Self::Disk(db) => db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM blobs WHERE seen=0)",
                    [],
                    |row| row.get(0),
                )
                .map_err(io::Error::other),
        }
    }
}

fn lookup(
    db: &Connection,
    sql: &str,
    key: &impl rusqlite::ToSql,
) -> io::Result<Option<(String, usize)>> {
    db.prepare_cached(sql)
        .map_err(io::Error::other)?
        .query_row([key], |row| {
            Ok((row.get(0)?, usize::from_le_bytes(row.get(1)?)))
        })
        .optional()
        .map_err(io::Error::other)
}
