//! Private bounded scratch space for publication reference indexes

use super::{format::PAGE, receipts::Receipt, scratch::Scratch};
use rusqlite::{Connection, OptionalExtension, limits::Limit, params};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io,
};

pub(super) fn open(schema: &str) -> io::Result<Connection> {
    // Only derived indices live here. SQLite deletes the anonymous file when
    // its owner drops, including on interrupted reads or publication failures
    let db = Connection::open("").map_err(io::Error::other)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8192)
        .map_err(io::Error::other)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(io::Error::other)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA cache_size=-512;
         PRAGMA temp_store=FILE;
         PRAGMA mmap_size=0;
         PRAGMA journal_mode=OFF;
         PRAGMA synchronous=OFF;",
    )
    .map_err(io::Error::other)?;
    db.execute_batch(schema).map_err(io::Error::other)?;
    db.execute_batch("BEGIN").map_err(io::Error::other)?;
    Ok(db)
}

pub(super) const RESIDENT: usize = 8192;
// Bound in-memory flag and report caches inside Data::Disk so moderate Cases
// avoid tens of thousands of SQLite lookups while keeping scratch memory bounded
const MAX_CACHED_FLAGS: usize = 131_072;
const MAX_CACHED_REPORTS: usize = 8192;
const CACHED_REPORT_BYTES: u64 = 320;

pub(super) struct BlobIndex {
    count: usize,
    data: Data,
}

enum Data {
    Memory {
        flags: Vec<Option<bool>>,
        stored: HashMap<String, Receipt>,
        originals: HashSet<String>,
    },
    Disk {
        db: Connection,
        // Resident fast-path caches backed by SQLite when budgets or counts exceed bounds
        flags: Option<Vec<Option<bool>>>,
        cached_stored: HashMap<String, Receipt>,
        cached_originals: HashSet<String>,
        spilled_reports: bool,
    },
}

impl BlobIndex {
    pub(super) fn new(count: usize, scratch: &Scratch) -> io::Result<Self> {
        let data = if count <= RESIDENT {
            scratch.grow(count as u64)?;
            let mut flags = Vec::new();
            flags.try_reserve_exact(count).map_err(io::Error::other)?;
            flags.resize(count, None);
            Data::Memory {
                flags,
                stored: HashMap::new(),
                originals: HashSet::new(),
            }
        } else {
            // A single SQLite cache covers both sparse flags and packed report IDs
            scratch.grow(1024 * 1024)?;
            let flags = if count <= MAX_CACHED_FLAGS && scratch.grow(count as u64).is_ok() {
                let mut vec = Vec::new();
                if vec.try_reserve_exact(count).is_ok() {
                    vec.resize(count, None);
                    Some(vec)
                } else {
                    None
                }
            } else {
                None
            };
            Data::Disk {
                db: open(
                    "CREATE TABLE flags(ordinal INTEGER PRIMARY KEY, schema_json INTEGER NOT NULL) STRICT;
                     CREATE TABLE reports(
                         stored TEXT PRIMARY KEY, original TEXT UNIQUE NOT NULL, bytes INTEGER NOT NULL
                     ) STRICT, WITHOUT ROWID;",
                )?,
                flags,
                cached_stored: HashMap::new(),
                cached_originals: HashSet::new(),
                spilled_reports: false,
            }
        };
        Ok(Self { count, data })
    }

    pub(super) const fn len(&self) -> usize {
        self.count
    }

    pub(super) fn mark_inline(&mut self, index: usize, schema: bool) -> io::Result<()> {
        if index >= self.count {
            return Err(io::Error::other("missing node blob"));
        }
        match &mut self.data {
            Data::Memory { flags, .. }
            | Data::Disk {
                flags: Some(flags), ..
            } => {
                let flag = flags
                    .get_mut(index)
                    .ok_or_else(|| io::Error::other("missing node blob"))?;
                *flag.get_or_insert(false) |= schema;
            }
            Data::Disk { db, .. } => {
                db.prepare_cached(
                    "INSERT INTO flags VALUES (?1, ?2) ON CONFLICT(ordinal)
                     DO UPDATE SET schema_json=max(schema_json,excluded.schema_json)",
                )
                .map_err(io::Error::other)?
                .execute(params![index, schema])
                .map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    // Both publication passes traverse the sparse flags in canonical ordinal order
    pub(super) fn flags(&self) -> impl Iterator<Item = io::Result<(usize, Option<bool>)>> {
        let mut tile = [None; PAGE];
        (0..self.count).map(move |index| {
            let flags = match &self.data {
                Data::Memory { flags, .. }
                | Data::Disk {
                    flags: Some(flags), ..
                } => flags.get(index),
                Data::Disk { db, .. } => {
                    if index.is_multiple_of(PAGE) {
                        tile.fill(None);
                        read_tile(db, index, &mut tile)?;
                    }
                    tile.get(index % PAGE)
                }
            };
            Ok((
                index,
                *flags.ok_or_else(|| io::Error::other("invalid blob ordinal"))?,
            ))
        })
    }

    pub(super) fn add_report(
        &mut self,
        id: &str,
        receipt: Receipt,
        scratch: &Scratch,
    ) -> io::Result<()> {
        match &mut self.data {
            Data::Memory {
                stored, originals, ..
            } => {
                scratch.grow(640)?;
                stored.try_reserve(1).map_err(io::Error::other)?;
                originals.try_reserve(1).map_err(io::Error::other)?;
                if !originals.insert(receipt.id.clone()) {
                    return Err(io::Error::other("duplicate recovery receipt blob"));
                }
                stored.insert(id.to_owned(), receipt);
            }
            Data::Disk {
                db,
                cached_stored,
                cached_originals,
                spilled_reports,
                ..
            } => {
                if cached_originals.contains(&receipt.id) || cached_stored.contains_key(id) {
                    return Err(io::Error::other("duplicate recovery receipt blob"));
                }
                if !*spilled_reports
                    && cached_stored.len() < MAX_CACHED_REPORTS
                    && scratch.grow(CACHED_REPORT_BYTES).is_ok()
                    && cached_stored.try_reserve(1).is_ok()
                    && cached_originals.try_reserve(1).is_ok()
                {
                    cached_originals.insert(receipt.id.clone());
                    cached_stored.insert(id.to_owned(), receipt);
                    return Ok(());
                }
                db.prepare_cached("INSERT INTO reports VALUES(?1,?2,?3)")
                    .map_err(io::Error::other)?
                    .execute(params![id, receipt.id, receipt.length])
                    .map_err(io::Error::other)?;
                *spilled_reports = true;
            }
        }
        Ok(())
    }

    pub(super) fn report(&self, id: Option<&str>) -> io::Result<Option<Cow<'_, Receipt>>> {
        let Some(id) = id else {
            return Ok(None);
        };
        match &self.data {
            Data::Memory { stored, .. } => Ok(stored.get(id).map(Cow::Borrowed)),
            Data::Disk {
                cached_stored,
                spilled_reports,
                db,
                ..
            } => {
                if let Some(receipt) = cached_stored.get(id) {
                    return Ok(Some(Cow::Borrowed(receipt)));
                }
                if !*spilled_reports {
                    return Ok(None);
                }
                db.prepare_cached("SELECT original,bytes FROM reports WHERE stored=?1")
                    .map_err(io::Error::other)?
                    .query_row([id], |row| {
                        Ok(Cow::Owned(Receipt {
                            id: row.get(0)?,
                            length: row.get(1)?,
                        }))
                    })
                    .optional()
                    .map_err(io::Error::other)
            }
        }
    }

    pub(super) fn is_original(&self, id: &str) -> io::Result<bool> {
        match &self.data {
            Data::Memory { originals, .. } => Ok(originals.contains(id)),
            Data::Disk {
                cached_originals,
                spilled_reports,
                db,
                ..
            } => {
                if cached_originals.contains(id) {
                    return Ok(true);
                }
                if !*spilled_reports {
                    return Ok(false);
                }
                db.prepare_cached("SELECT EXISTS(SELECT 1 FROM reports WHERE original=?1)")
                    .map_err(io::Error::other)?
                    .query_row([id], |row| row.get(0))
                    .map_err(io::Error::other)
            }
        }
    }
}

fn read_tile(db: &Connection, base: usize, tile: &mut [Option<bool>; PAGE]) -> io::Result<()> {
    let mut statement = db
        .prepare_cached("SELECT ordinal-?1,schema_json FROM flags WHERE ordinal>=?1 AND ordinal<?2")
        .map_err(io::Error::other)?;
    let mut rows = statement
        .query(params![base, base.saturating_add(PAGE)])
        .map_err(io::Error::other)?;
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        let pos: usize = row.get(0).map_err(io::Error::other)?;
        let slot = tile
            .get_mut(pos)
            .ok_or_else(|| io::Error::other("invalid blob tile"))?;
        *slot = Some(row.get(1).map_err(io::Error::other)?);
    }
    Ok(())
}
