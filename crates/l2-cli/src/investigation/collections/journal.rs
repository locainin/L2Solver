//! Commit the next cursor with every row it accounts for. All evidence tables
//! are append-only so restart can verify each committed interval exactly once

mod scratch;

use super::{Result, parts, transfers};
use crate::export::workspace_files as files;
use rusqlite::{Connection, OpenFlags, params, types::ValueRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

const TABLES: [&str; 7] = [
    "parts",
    "events",
    "transfer_requests",
    "transfer_payloads",
    "pool",
    "resources",
    "outputs",
];

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Cursor {
    pub flow: i64,
    pub visited: u64,
    pub phase: Phase,
}

#[derive(Serialize, Deserialize, Default)]
pub(super) enum Phase {
    #[default]
    Flows,
    Transfers((i64, i64)),
    Groups(String, String),
    Journals(String, String),
    Databases(String, String, usize),
    Ready,
}

pub(super) struct Workspace {
    path: PathBuf,
    lock: File,
}

const PLAN: &str = "collection-plan.json";

fn plan(capture: &Path, output: &Path, hash: &str) -> Result<Vec<u8>> {
    let capture = files::destination(capture)?;
    let output = files::destination(output)?;
    let record = serde_json::json!({
        "format":"l2solver_collection_job_v5", "source_sha256":hash,
        "capture":capture.to_str().ok_or("non-UTF8 capture path")?,
        "output":output.to_str().ok_or("non-UTF8 output path")?,
    });
    Ok(serde_json::to_vec(&record)?)
}

impl Workspace {
    pub fn check_plan(&self, capture: &Path, output: &Path, hash: &str) -> Result<()> {
        self.check()?;
        if super::read(&self.path, PLAN, 128 << 10)? != plan(capture, output, hash)? {
            return Err("collection plan, source or destination changed".into());
        }
        Ok(())
    }

    pub fn open(path: &Path, capture: &Path, output: &Path, resume: bool) -> Result<Self> {
        let path = files::destination(path)?;
        files::check_paths(
            &path,
            &files::destination(capture)?,
            &files::destination(output)?,
        )?;
        let lock = if resume {
            files::lock(&path)?
        } else {
            // Publish the initial source-bound cursor before indexing. A kill
            // can leave a private stage, never an empty job at the public name
            let hash = super::capture_hash(capture)?;
            crate::publish::create_directory(&path, |stage| {
                let held = files::lock(&stage.canonicalize()?)?;
                // Bind the named inputs before publishing the resumable job
                File::create_new(stage.join(PLAN))?.write_all(&plan(capture, output, &hash)?)?;
                let (db, _) = open(stage, None, &format!("sha256:{hash}"), output)?;
                db.close().map_err(|(_, error)| error)?;
                Ok(held)
            })?
        };
        files::verify_directory(&path, &lock)?;
        Ok(Self { path, lock })
    }

    pub fn check(&self) -> Result<()> {
        files::verify_directory(&self.path, &self.lock)
    }
}

type Bounds = [i64; TABLES.len()];

pub(super) struct Journal {
    pub cursor: Cursor,
    bounds: Bounds,
    previous: String,
}

pub(super) fn open(
    stage: &Path,
    workspace: Option<&Workspace>,
    source: &str,
    output: &Path,
) -> Result<(Connection, Journal)> {
    // The publisher addresses its private stage via a held /proc descriptor.
    // Resolve that directory only, keeping SQLite NOFOLLOW for the database
    let scratch;
    let root = if let Some(job) = workspace {
        &job.path
    } else {
        scratch = stage.canonicalize()?;
        &scratch
    };
    let path = root.join("collections.sqlite");
    let resume = workspace.is_some();
    if resume {
        let _file = crate::input::regular_no_follow(&path)?;
    } else {
        File::create_new(&path)?;
    }
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA cache_size=-2048;
        PRAGMA temp_store=FILE; PRAGMA max_page_count=1048576;",
    )?;
    let mut identity = Sha256::new();
    identity.update(b"l2solver-collections-job-v5");
    identity.update(source.as_bytes());
    identity.update(files::destination(output)?.as_os_str().as_encoded_bytes());
    let mut journal = Journal {
        cursor: Cursor::default(),
        bounds: Bounds::default(),
        previous: l2_core::hex::encode_hex(&identity.finalize()),
    };
    if resume {
        journal.restore(&db)?;
    } else {
        let tx = db.transaction()?;
        parts::prepare(&tx)?;
        transfers::prepare(&tx)?;
        tx.execute_batch("CREATE TABLE outputs(digest TEXT NOT NULL, ext TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(digest,ext)) STRICT;
            CREATE TABLE commits(id INTEGER PRIMARY KEY, cursor TEXT NOT NULL, bounds TEXT NOT NULL, digest TEXT NOT NULL) STRICT;")?;
        journal.save(&tx)?;
        tx.commit()?;
        File::open(root)?.sync_all()?;
    }
    Ok((db, journal))
}

// Status is a read-only observation. Only restore validates the full commit chain
pub(in crate::investigation) fn last_commit(path: &Path) -> Result<serde_json::Value> {
    let file = path.join("collections.sqlite");
    let _held = crate::input::regular_no_follow(&file)?;
    let db = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_millis(150))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cache_size=-512;")?;
    let (page, encoded) = db.query_row(
        "SELECT id, cursor FROM commits WHERE length(CAST(cursor AS BLOB)) <= 65536
         AND id = (SELECT max(id) FROM commits)",
        [],
        |row| Ok((row.get::<_, u64>(0)?, row.get::<_, String>(1)?)),
    )?;
    let cursor: Cursor = serde_json::from_str(&encoded)?;
    Ok(serde_json::json!({"committed_page":page, "cursor":cursor}))
}

impl Journal {
    fn restore(&mut self, db: &Connection) -> Result<()> {
        if db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok" {
            return Err("collection workspace integrity check failed".into());
        }
        let mut query = db.prepare("SELECT id,cursor,bounds,digest FROM commits ORDER BY id")?;
        let mut rows = query.query([])?;
        let mut count = 0i64;
        while let Some(row) = rows.next()? {
            count += 1;
            let cursor = row.get_ref(1)?.as_str()?;
            let bounds: Bounds = serde_json::from_str(row.get_ref(2)?.as_str()?)?;
            let digest = self.seal(db, cursor, bounds)?;
            if row.get::<_, i64>(0)? != count || digest != row.get_ref(3)?.as_str()? {
                return Err("collection plan, source or committed evidence changed".into());
            }
            self.previous = digest;
            self.bounds = bounds;
            self.cursor = serde_json::from_str(cursor)?;
        }
        if count == 0 || self.bounds != high_water(db)? {
            return Err("collection workspace contains unaccounted rows".into());
        }
        Ok(())
    }

    pub fn save(&mut self, db: &Connection) -> Result<()> {
        let cursor = serde_json::to_string(&self.cursor)?;
        let bounds = high_water(db)?;
        let digest = self.seal(db, &cursor, bounds)?;
        db.execute(
            "INSERT INTO commits(cursor,bounds,digest) VALUES(?1,?2,?3)",
            params![cursor, serde_json::to_string(&bounds)?, digest],
        )?;
        self.previous = digest;
        self.bounds = bounds;
        Ok(())
    }

    fn seal(&self, db: &Connection, cursor: &str, bounds: Bounds) -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(self.previous.as_bytes());
        hash.update(cursor.as_bytes());
        for ((table, start), end) in TABLES.into_iter().zip(self.bounds).zip(bounds) {
            if end < start {
                return Err("collection evidence cursor regressed".into());
            }
            hash.update(end.to_be_bytes());
            if end == start {
                continue;
            }
            let mut query = db.prepare_cached(&format!(
                "SELECT rowid,* FROM {table} WHERE rowid>?1 AND rowid<=?2 ORDER BY rowid"
            ))?;
            let columns = query.column_count();
            let mut rows = query.query(params![start, end])?;
            while let Some(row) = rows.next()? {
                for i in 0..columns {
                    hash_cell(&mut hash, row.get_ref(i)?)?;
                }
            }
        }
        Ok(l2_core::hex::encode_hex(&hash.finalize()))
    }
}

// Publication and interrupted-publication recovery use the same byte order
// and newline convention. The verifier hashes the actual file independently
pub(super) fn visit_receipts(
    db: &Connection,
    mut visit: impl FnMut(&str) -> Result<()>,
) -> Result<String> {
    let mut digest = Sha256::new();
    let mut statement = db.prepare("SELECT body FROM events ORDER BY id")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let line = row.get_ref(0)?.as_str()?;
        visit(line)?;
        digest.update(line.as_bytes());
        digest.update(b"\n");
    }
    Ok(l2_core::hex::encode_hex(&digest.finalize()))
}

fn high_water(db: &Connection) -> Result<Bounds> {
    let mut bounds = Bounds::default();
    for (table, last) in TABLES.into_iter().zip(&mut bounds) {
        *last = db.query_row(
            &format!("SELECT COALESCE(MAX(rowid),0) FROM {table}"),
            [],
            |row| row.get(0),
        )?;
    }
    Ok(bounds)
}

fn hash_cell(hash: &mut Sha256, cell: ValueRef<'_>) -> Result<()> {
    // Encode types and lengths explicitly to preserve column boundaries
    match cell {
        ValueRef::Integer(value) => {
            hash.update([0]);
            hash.update(value.to_be_bytes());
        }
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            hash.update([if matches!(cell, ValueRef::Text(_)) {
                1
            } else {
                2
            }]);
            hash.update(u64::try_from(bytes.len())?.to_be_bytes());
            hash.update(bytes);
        }
        _ => return Err("unexpected column type in collection evidence".into()),
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/journal.rs"]
mod tests;
