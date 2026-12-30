//! Versioned, private graph storage. Each row and cache has an independent bound

use super::{Io, invalid};
use rusqlite::{Connection, OpenFlags, limits::Limit};
use std::{fs, io::Result, path::Path};

const APPLICATION: i32 = i32::from_be_bytes(*b"L2EG");
const VERSION: i32 = 1;

fn configure(db: &Connection) -> Result<()> {
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 2 * 1024 * 1024)
        .io()?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024)
        .io()?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0).io()?;
    db.set_prepared_statement_cache_capacity(32);
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
        PRAGMA foreign_keys=ON;
        PRAGMA cache_size=-512;
        PRAGMA temp_store=FILE;
        PRAGMA mmap_size=0;",
    )
    .io()
}

pub(super) fn create(path: &Path) -> Result<Connection> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .io()?;
    configure(&db)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")
        .io()?;
    let tx = db.transaction().io()?;
    tx.pragma_update(None, "application_id", APPLICATION).io()?;
    tx.pragma_update(None, "user_version", VERSION).io()?;
    tx.execute_batch(include_str!("schema.sql")).io()?;
    tx.commit().io()?;
    file.sync_all()?;
    Ok(db)
}

pub(super) fn open(path: &Path) -> Result<Connection> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("evidence graph must be a regular file"));
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .io()?;
    configure(&db)?;
    // Keep verification and subsequent queries on the same generation
    db.execute_batch("PRAGMA query_only=ON; BEGIN").io()?;
    let app: i32 = db
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .io()?;
    let version: i32 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .io()?;
    if app != APPLICATION || version != VERSION {
        return Err(invalid("incompatible evidence graph"));
    }
    Ok(db)
}

// Older snapshots may omit side tables introduced for large receipts and nodes
pub(super) fn contains(db: &Connection, table: &str) -> Result<bool> {
    db.prepare("SELECT 1 FROM sqlite_schema WHERE name=?1")
        .io()?
        .exists([table])
        .io()
}
