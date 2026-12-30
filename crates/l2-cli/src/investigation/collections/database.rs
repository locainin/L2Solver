//! Read-only SQLite snapshots at validated WAL commit boundaries

use super::{MAX_BYTES, Result};
use l2_workbench::{
    evidence::{MAX_CASE_JSON_BYTES, MAX_NODE_RANGES, MAX_NODES},
    sha256,
};
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit, params};
use serde_json::{Value, json};
use std::fs;

// A small database with many tiny transactions must not amplify replay without bound
const MAX_COMMITS: usize = 128;
const MAX_REPLAY_BYTES: usize = 512 * 1024 * 1024;
const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;

#[derive(Clone, Copy)]
struct Snapshot {
    commit: usize,
    wal_end: usize,
    pages: usize,
}

type Checked<T> = std::result::Result<T, Failure>;

enum Failure {
    Blocked(&'static str),
    Fatal(Box<dyn std::error::Error>),
}

impl From<&'static str> for Failure {
    fn from(reason: &'static str) -> Self {
        Self::Blocked(reason)
    }
}

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        use rusqlite::{Error, ErrorCode};
        // Only data, schema and explicit query limits are input findings
        // Storage, allocation and internal errors must abort the operation
        match &error {
            Error::SqliteFailure(e, _) | Error::SqlInputError { error: e, .. }
                if matches!(
                    e.code,
                    ErrorCode::DatabaseCorrupt
                        | ErrorCode::NotADatabase
                        | ErrorCode::TypeMismatch
                        | ErrorCode::TooBig
                        | ErrorCode::ConstraintViolation
                        | ErrorCode::OperationInterrupted
                        | ErrorCode::Unknown
                ) =>
            {
                Self::Blocked("invalid SQLite snapshot or query budget exhausted")
            }
            Error::FromSqlConversionFailure(..)
            | Error::IntegralValueOutOfRange(..)
            | Error::InvalidColumnType(..)
            | Error::Utf8Error(..)
            | Error::BlobSizeError => Self::Blocked("invalid SQLite data column"),
            _ => Self::Fatal(Box::new(error)),
        }
    }
}

impl From<rusqlite::types::FromSqlError> for Failure {
    fn from(_: rusqlite::types::FromSqlError) -> Self {
        Self::Blocked("invalid SQLite column encoding")
    }
}

impl From<Box<dyn std::error::Error>> for Failure {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        Self::Fatal(error)
    }
}

fn blocked(
    failure: Failure,
    state: Option<Snapshot>,
    object: Option<i64>,
    emit: &mut impl FnMut(&[u8], Value) -> Result<()>,
) -> Result<()> {
    match failure {
        Failure::Fatal(error) => Err(error),
        Failure::Blocked(reason) => emit(
            &[],
            json!({
                "status":"blocked", "reason":reason, "object_id":object,
                "commit":state.map(|s|s.commit),"wal_end":state.map(|s|s.wal_end)
            }),
        ),
    }
}

pub(super) fn replay(
    base: &[u8],
    wal: Option<&[u8]>,
    revision: usize,
    lookup: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>>,
    emit: &mut impl FnMut(&[u8], Value) -> Result<()>,
) -> Result<Option<usize>> {
    // Only validated boundaries enter the schedule. An invalid suffix cannot
    // erase earlier commits or become an apparent successful fallback
    let mut states = Vec::new();
    let validation = snapshots(base, wal, &mut states);
    let wal = wal.unwrap_or_default();
    // Recompute the schedule from the pinned bytes on each page. A resumed
    // cursor can never point inside a journal transaction
    if let Some(&state) = states.get(revision) {
        // SQLite can create a shared-memory index even for read-only queries
        // Never reuse the index or any sidecar across commit boundaries
        let directory = super::replay_directory()?;
        let path = directory.path().join("snapshot");
        fs::write(&path, base)?;
        if state.wal_end != 0 {
            fs::write(
                directory.path().join("snapshot-wal"),
                wal.get(..state.wal_end).ok_or("missing WAL prefix")?,
            )?;
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let result = validate(&mut db, state).and_then(|()| read_objects(&db, state, lookup, emit));
        if let Err(error) = result {
            blocked(error, Some(state), None, emit)?;
        }
        if revision + 1 < states.len() {
            return Ok(Some(revision + 1));
        }
    } else if revision != 0 {
        return Err("database cursor exceeds the verified WAL schedule".into());
    }
    if let Err(reason) = validation {
        blocked(Failure::Blocked(reason), None, None, emit)?;
    }
    Ok(None)
}

type Layout<T> = std::result::Result<T, &'static str>;
fn word(bytes: &[u8], at: usize) -> Layout<u32> {
    Ok(u32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or("truncated SQLite word")?
            .try_into()
            .map_err(|_| "invalid SQLite field width")?,
    ))
}

// SQLite file format §4.2. The two accumulators span all frames, including
// transaction boundaries. The stored checksum is always big-endian
fn checksum(sum: &mut [u32; 2], bytes: &[u8], big: bool) {
    let decode = if big {
        u32::from_be_bytes
    } else {
        u32::from_le_bytes
    };
    let [a, b] = sum;
    for &[a0, a1, a2, a3, b0, b1, b2, b3] in bytes.as_chunks::<8>().0 {
        *a = a.wrapping_add(decode([a0, a1, a2, a3])).wrapping_add(*b);
        *b = b.wrapping_add(decode([b0, b1, b2, b3])).wrapping_add(*a);
    }
}

fn base_page_size(base: &[u8]) -> Layout<usize> {
    if !base.starts_with(b"SQLite format 3\0") || base.len() > MAX_CASE_JSON_BYTES {
        return Err("invalid or oversized SQLite database");
    }
    let size = u16::from_be_bytes(
        base.get(16..18)
            .ok_or("missing SQLite page size")?
            .try_into()
            .map_err(|_| "invalid SQLite field width")?,
    );
    let page_size = if size == 1 { 65536 } else { usize::from(size) };
    if !page_size.is_power_of_two() || page_size < 512 || !base.len().is_multiple_of(page_size) {
        return Err("invalid SQLite page alignment");
    }
    Ok(page_size)
}

fn snapshots(base: &[u8], wal: Option<&[u8]>, states: &mut Vec<Snapshot>) -> Layout<()> {
    let page_size = base_page_size(base)?;
    states.push(Snapshot {
        commit: 0,
        wal_end: 0,
        pages: base.len() / page_size,
    });
    let Some(wal) = wal else { return Ok(()) };
    let (header, frames) = wal
        .split_at_checked(WAL_HEADER)
        .ok_or("missing SQLite WAL header")?;
    let big = match word(header, 0)? {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Err("unknown SQLite WAL encoding"),
    };
    let width = FRAME_HEADER + page_size;
    if wal.len() > MAX_CASE_JSON_BYTES
        || base.get(18..20) != Some(&[2, 2])
        || word(header, 4)? != 3_007_000
        || word(header, 8)? as usize != page_size
    {
        return Err("SQLite WAL does not match database page layout");
    }
    let mut sum = [0; 2];
    checksum(
        &mut sum,
        header
            .first_chunk::<24>()
            .ok_or("missing WAL checksum input")?,
        big,
    );
    if sum != [word(header, 24)?, word(header, 28)?] {
        return Err("invalid SQLite WAL header checksum");
    }
    let mut remaining = MAX_REPLAY_BYTES - base.len();
    let max_pages = MAX_CASE_JSON_BYTES / page_size;
    for (idx, frame) in frames.chunks_exact(width).enumerate() {
        let (fields, page) = frame.split_at(FRAME_HEADER);
        let id = word(fields, 0)? as usize;
        let pages = word(fields, 4)? as usize;
        if !(1..=max_pages).contains(&id)
            || pages > max_pages
            || fields.get(8..16) != header.get(16..24)
        {
            return Err("invalid SQLite WAL page or salt");
        }
        checksum(
            &mut sum,
            fields.first_chunk::<8>().ok_or("short WAL frame")?,
            big,
        );
        checksum(&mut sum, page, big);
        if sum != [word(fields, 16)?, word(fields, 20)?] {
            return Err("invalid SQLite WAL frame checksum");
        }
        // A zero database size describes an uncommitted frame
        if pages != 0 {
            if states.len() > MAX_COMMITS {
                return Err("too many SQLite WAL commits");
            }
            let wal_end = WAL_HEADER + (idx + 1) * width;
            remaining = remaining
                .checked_sub(base.len() + wal_end + pages * page_size)
                .ok_or("SQLite replay byte budget exceeded")?;
            states.push(Snapshot {
                commit: states.len(),
                wal_end,
                pages,
            });
        }
    }
    if !frames.len().is_multiple_of(width) {
        return Err("truncated SQLite WAL frame");
    }
    Ok(())
}

fn validate(db: &mut Connection, state: Snapshot) -> Checked<()> {
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    db.set_limit(
        Limit::SQLITE_LIMIT_LENGTH,
        i32::try_from(MAX_BYTES + 4096).map_err(|_| "SQLite read bound exceeds native range")?,
    )?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024)?;
    // Keep malformed schemas and expensive integrity checks within a fixed work budget
    let mut calls = 0_u32;
    db.progress_handler(
        10_000,
        Some(move || {
            calls += 1;
            calls > 10_000
        }),
    )?;
    db.execute_batch(
        "PRAGMA query_only=ON; PRAGMA cache_size=-512; PRAGMA mmap_size=0; PRAGMA temp_store=FILE;",
    )?;
    let pages: usize = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    if pages != state.pages {
        return Err("SQLite snapshot size differs from its commit".into());
    }
    let integrity: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    if integrity != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("SQLite snapshot failed integrity checks".into());
    }
    Ok(())
}

// Object identifiers and row ordering come from the database. All SQL names
// below are fixed, including when an input contains other tables or views
fn read_objects(
    db: &Connection,
    state: Snapshot,
    lookup: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>>,
    emit: &mut impl FnMut(&[u8], Value) -> Result<()>,
) -> Checked<()> {
    let mut tables = db.prepare("PRAGMA main.table_list")?;
    let mut names = tables.query([])?;
    let (mut assets, mut objects, mut blocks, mut revision) = (false, false, false, false);
    while let Some(row) = names.next()? {
        let name = row.get_ref(1)?.as_str()?;
        if row.get_ref(2)?.as_str()? != "table" {
            return Err("collection database must contain ordinary tables".into());
        }
        match name {
            "assets" => assets = true,
            "objects" => objects = true,
            "blocks" => blocks = true,
            "revision" => revision = true,
            _ => {}
        }
    }
    let sql = match (assets, objects, blocks) {
        (true, false, false) => {
            check_columns(db, "PRAGMA main.table_xinfo(assets)")?;
            "SELECT id,CASE WHEN typeof(body)='blob' THEN length(body) END,NULL,rowid FROM assets ORDER BY id"
        }
        (false, true, true) => {
            check_columns(db, "PRAGMA main.table_xinfo(objects)")?;
            "SELECT id,length,sha256,rowid FROM objects ORDER BY id"
        }
        _ => return Err("unsupported SQLite collection schema".into()),
    };
    let revision: Option<i64> = if revision {
        db.query_row("SELECT max(number) FROM revision", [], |r| r.get(0))?
    } else {
        None
    };
    let mut parts = if assets { None } else { Some(block_query(db)?) };
    let mut rows = db.prepare(sql)?;
    let mut input = rows.query([])?;
    let mut remaining = MAX_CASE_JSON_BYTES;
    let mut count = 0;
    while let Some(row) = input.next()? {
        count += 1;
        if count > MAX_NODES {
            return Err("SQLite object count exceeds the collection budget".into());
        }
        let object_id: i64 = row.get(0)?;
        let result = read_object(db, row, &mut parts, object_id, &mut remaining, lookup);
        let object = match result {
            Ok(object) => object,
            Err(fault) => {
                blocked(fault, Some(state), Some(object_id), emit)?;
                continue;
            }
        };
        // The parent validates each archive and its members before publication
        let (status, reason, body) = if object.missing {
            ("blocked", Some("missing_remote"), &[][..])
        } else if super::zip_signature(&object.bytes) {
            ("completed", None, object.bytes.as_slice())
        } else {
            ("negative", Some("no_zip_header"), &[][..])
        };
        emit(
            body,
            json!({
                "status":status, "reason":reason, "commit":state.commit, "wal_end":state.wal_end,
                "revision":revision, "table":if assets {"assets"} else {"objects"},
                "object_id":object_id, "length":object.bytes.len(),
                "sha256":object.hash, "blocks":object.blocks,
            }),
        )?;
    }
    Ok(())
}

struct Object {
    bytes: Vec<u8>,
    hash: String,
    blocks: Vec<Value>,
    missing: bool,
}

fn read_object(
    db: &Connection,
    row: &rusqlite::Row<'_>,
    parts: &mut Option<rusqlite::Statement<'_>>,
    id: i64,
    remaining: &mut usize,
    lookup: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>>,
) -> Checked<Object> {
    if row.get::<_, i64>(3)? != id {
        return Err("SQLite object identifier differs from its rowid".into());
    }
    let length: usize = row.get(1)?;
    if length > MAX_BYTES {
        return Err("SQLite object exceeds the collection budget".into());
    }
    *remaining = remaining
        .checked_sub(length)
        .ok_or("SQLite state exceeds the collection budget")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|e| Failure::Fatal(Box::new(e)))?;
    bytes.resize(length, 0);
    let (hash, blocks, missing) = if let Some(parts) = parts {
        let expected = digest(row.get_ref(2)?.as_str()?)?;
        let (origins, missing) = assemble(parts, id, db, &mut bytes, lookup)?;
        if !missing && sha256(&bytes) != expected {
            return Err("SQLite object digest mismatch".into());
        }
        (expected.to_owned(), origins, missing)
    } else {
        read_body(db, "assets", id, &mut bytes)?;
        (sha256(&bytes), Vec::new(), false)
    };
    Ok(Object {
        bytes,
        hash,
        blocks,
        missing,
    })
}

fn digest(value: &str) -> Checked<&str> {
    if !super::valid_digest(value) {
        return Err("invalid SQLite object or block SHA-256".into());
    }
    Ok(value)
}

fn read_body(db: &Connection, table: &str, id: i64, out: &mut [u8]) -> Checked<()> {
    const WINDOW: usize = 64 * 1024;
    let blob = db.blob_open("main", table, "body", id, true)?;
    if blob.len() != out.len() {
        return Err("SQLite body length differs from its interval".into());
    }
    for (part, page) in out.chunks_mut(WINDOW).enumerate() {
        blob.read_at_exact(page, part * WINDOW)?;
    }
    Ok(())
}

// Incremental blob access uses SQLite's internal rowid. Reject generated or
// shadowing columns that could describe different bytes from those opened
fn check_columns(db: &Connection, sql: &str) -> Checked<bool> {
    let mut info = db.prepare(sql)?;
    let mut columns = info.query([])?;
    let mut remote = false;
    let mut primary_key = false;
    while let Some(column) = columns.next()? {
        let name = column.get_ref(1)?.as_str()?;
        if name.eq_ignore_ascii_case("rowid") || column.get::<_, i64>(6)? != 0 {
            return Err("unsupported SQLite computed or shadow column".into());
        }
        if column.get::<_, i64>(5)? != 0 {
            if name != "id" || !column.get_ref(2)?.as_str()?.eq_ignore_ascii_case("INTEGER") {
                return Err("unsupported SQLite primary key".into());
            }
            primary_key = true;
        }
        remote |= name == "remote_sha256";
    }
    if !primary_key {
        return Err("missing SQLite integer primary key".into());
    }
    Ok(remote)
}

fn block_query(db: &Connection) -> Checked<rusqlite::Statement<'_>> {
    let remote = check_columns(db, "PRAGMA main.table_xinfo(blocks)")?;
    // Derive the exact required length even when the next block is unavailable
    let sql = if remote {
        "SELECT id,start,lead(start,1,?2) OVER (ORDER BY start),typeof(body),remote_sha256,rowid
         FROM blocks WHERE object_id=?1 ORDER BY start"
    } else {
        "SELECT id,start,lead(start,1,?2) OVER (ORDER BY start),typeof(body),NULL,rowid
         FROM blocks WHERE object_id=?1 ORDER BY start"
    };
    Ok(db.prepare(sql)?)
}

fn assemble(
    parts: &mut rusqlite::Statement<'_>,
    object_id: i64,
    db: &Connection,
    bytes: &mut [u8],
    lookup: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>>,
) -> Checked<(Vec<Value>, bool)> {
    let mut rows = parts.query(params![object_id, bytes.len()])?;
    let mut origins = Vec::new();
    let mut missing = false;
    let mut cursor = 0;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        if row.get::<_, i64>(5)? != id {
            return Err("SQLite block identifier differs from its rowid".into());
        }
        let start: usize = row.get(1)?;
        let end: usize = row.get(2)?;
        if start != cursor || start >= end || origins.len() >= MAX_NODE_RANGES {
            return Err("invalid or excessive SQLite object intervals".into());
        }
        let out = bytes
            .get_mut(start..end)
            .ok_or("SQLite block exceeds object length")?;
        let remote = row.get_ref(4)?.as_str_or_null()?.map(digest).transpose()?;
        let hash = match (row.get_ref(3)?.as_str()?, remote) {
            ("blob", None) => {
                read_body(db, "blocks", id, out)?;
                Some(sha256(out))
            }
            ("null", Some(expected)) => {
                if let Some(found) = lookup(expected)? {
                    if found.len() != out.len() || sha256(&found) != expected {
                        return Err("remote SQLite block length or digest mismatch".into());
                    }
                    out.copy_from_slice(&found);
                    Some(expected.to_owned())
                } else {
                    // Keep the gap in the receipt, never publish a zero-filled object
                    missing = true;
                    None
                }
            }
            _ => return Err("SQLite block must have exactly one source".into()),
        };
        origins.push(
            json!({"id":id,"offset":start,"length":out.len(),"sha256":hash,"remote_sha256":remote}),
        );
        cursor = end;
    }
    if cursor != bytes.len() {
        return Err("incomplete SQLite block coverage".into());
    }
    Ok((origins, missing))
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/database.rs"]
mod tests;
