//! A separate, disposable SQLite snapshot for repeated offline searches

use super::{Result, ancestry, digest, member_bytes, member_name, valid_digest, visit, walk};
use crate::{
    input::regular_no_follow,
    output::{BoundedWriter, write_json_line},
};
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit, params};
use serde_json::{Value, json};
use std::{collections::HashSet, fs::File, io::Write, path::Path};

const VERSION: i64 = 1;
const APPLICATION: i64 = 0x4c32_5343;

pub(in crate::investigation) fn index(
    directory: &Path,
    destination: &Path,
    out: &mut impl Write,
) -> Result<bool> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("cannot resolve index parent '{}': {e}", parent.display()))?;
    if parent.starts_with(directory.canonicalize()?) {
        return Err("place the search index outside the evidence directory".into());
    }
    crate::publish::check_new_directory_destination(destination)
        .map_err(|e| format!("invalid index destination '{}': {e}", destination.display()))?;
    // Build privately on the output volume. Close SQLite before publishing so
    // the immutable snapshot never requires a journal alongside the index
    let stage = tempfile::Builder::new()
        .prefix(".l2solver-search-")
        .tempfile_in(&parent)?;
    let mut db = Connection::open_with_flags(
        stage.path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    build(&mut db, directory, Mode::Full)?;
    let (rows, contents): (u64, u64) = db.query_row(
        "SELECT (SELECT count(*) FROM records),(SELECT count(*) FROM contents)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    db.close().map_err(|(_, error)| error)?;
    stage.as_file().sync_all()?;
    let file = stage.persist_noclobber(destination)?;
    File::open(parent)?.sync_all()?;
    write_json_line(
        &json!({"index":destination,"records":rows,"unique_member_contents":contents,"bytes":file.metadata()?.len(),"contains_member_bytes":true}),
        out,
    )?;
    Ok(true)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Full,
    Provenance,
    Unresolved,
}

fn build(db: &mut Connection, directory: &Path, mode: Mode) -> Result<()> {
    // No pre-existing database is ever mutated. A failed build drops the entire stage
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cache_size=-4096; PRAGMA temp_store=FILE; PRAGMA journal_mode=OFF; PRAGMA max_page_count=4194304;")?;
    let tx = db.transaction()?;
    tx.pragma_update(None, "application_id", APPLICATION)?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.execute_batch(include_str!("schema.sql"))?;
    let mut captures = HashSet::new();
    let branches = walk(directory, |dir, expected| {
        let mut cached = HashSet::new();
        let mut bytes = 0;
        let report = visit(dir, expected, |capture, row| {
            if mode == Mode::Full
                && let Some(ext) = super::member_extension(&row)
            {
                let hash = digest(&row, "sha256")?;
                if !cached.contains(hash) {
                    let member = member_bytes(dir, &row, hash, ext, cached.len(), &mut bytes)?;
                    tx.prepare_cached("INSERT OR IGNORE INTO contents VALUES(?1,?2)")?
                        .execute(params![hash, member])?;
                    cached.insert(hash.to_owned());
                }
            }
            insert(&tx, capture, &row, mode)
        })?;
        let capture = super::source_digest(&report)?;
        captures.insert(capture.to_owned());
        if let Some(count) = report
            .pointer("/source/unsupported_transport_packets")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
        {
            insert(
                &tx,
                capture,
                &json!({"stage":"transport","status":"excluded","reason":"unsupported_transport_packets","count":count}),
                mode,
            )?;
        }
        let status = if report.get("complete") == Some(&Value::Bool(true)) {
            "completed"
        } else {
            "partial"
        };
        insert(
            &tx,
            capture,
            &json!({"stage":"capture","status":status,"sha256":capture,"report":report}),
            mode,
        )?;
        Ok(())
    })?;
    for mut branch in branches {
        let capture = digest(&branch, "parent")?.to_owned();
        if !captures.contains(&capture)
            || (branch.get("status").and_then(Value::as_str) == Some("completed")
                && !captures.contains(digest(&branch, "sha256")?))
        {
            return Err("unknown investigation branch endpoint".into());
        }
        branch
            .as_object_mut()
            .ok_or("invalid branch")?
            .insert("stage".into(), json!("branch"));
        insert(&tx, &capture, &branch, mode)?;
    }
    tx.commit()?;
    Ok(())
}

fn insert(db: &Connection, capture: &str, row: &Value, mode: Mode) -> Result<()> {
    let stage = text(row, "stage").ok_or("missing receipt stage")?;
    let status = text(row, "status").ok_or("missing receipt status")?;
    let detail = row.get("detail").unwrap_or(row);
    let hash = text(detail, "sha256").or_else(|| {
        row.pointer("/receipt/output_sha256")
            .and_then(Value::as_str)
    });
    let unresolved = super::limitations::include(stage, status);
    if mode == Mode::Unresolved && !unresolved {
        return Ok(());
    }
    let name = member_name(detail)?.or_else(|| {
        text(detail, "name")
            .or_else(|| detail.pointer("/member/name").and_then(Value::as_str))
            .map(str::to_owned)
    });
    let mut statement=db.prepare_cached("INSERT INTO records
        (capture,stage,status,sha256,archive,name,reason,metadata,unresolved) VALUES(?,?,?,?,?,?,?,?,?)")?;
    let number = statement.insert(params![
        capture,
        stage,
        status,
        hash,
        text(detail, "archive"),
        name,
        text(detail, "reason").or_else(|| detail.pointer("/reason/kind").and_then(Value::as_str)),
        row.to_string(),
        unresolved
    ])?;
    if mode != Mode::Unresolved {
        ancestry::record(db, number, capture, stage, status, detail, hash)?;
    }
    Ok(())
}

pub(super) fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

fn open(path: &Path) -> Result<Connection> {
    let _regular = regular_no_follow(path)?;
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 40 << 20)?;
    let mut steps = 0u32;
    db.progress_handler(
        10_000,
        Some(move || {
            steps += 1;
            steps > 100_000
        }),
    )?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-4096; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; BEGIN")?;
    let read = |pragma| db.pragma_query_value(None, pragma, |r| r.get::<_, i64>(0));
    if read("application_id")? != APPLICATION || read("user_version")? != VERSION {
        return Err("unsupported collection search index".into());
    }
    Ok(db)
}

pub(in crate::investigation) fn provenance(
    directory: &Path,
    hash: &str,
    out: &mut impl Write,
) -> Result<bool> {
    if !valid_digest(hash) {
        return Err("expected a lowercase SHA-256 digest".into());
    }
    let db = for_receipts(directory, false)?;
    ancestry::trace(&db, hash, &mut writer(out))?;
    Ok(true)
}

pub(super) fn for_receipts(directory: &Path, unresolved: bool) -> Result<Connection> {
    if !directory.symlink_metadata()?.is_dir() {
        return open(directory);
    }
    // SQLite removes the transient database on close. Sorting limitations
    // retains only unresolved receipts and never copies recovered content
    let mut temp = Connection::open("")?;
    build(
        &mut temp,
        directory,
        if unresolved {
            Mode::Unresolved
        } else {
            Mode::Provenance
        },
    )?;
    Ok(temp)
}

pub(super) fn writer(out: &mut impl Write) -> impl Write {
    BoundedWriter::named(
        out,
        usize::try_from(super::MAX_LOG).unwrap_or(usize::MAX),
        "collection query",
    )
}

pub(in crate::investigation) fn query(
    path: &Path,
    query: Option<&str>,
    unresolved: bool,
    out: &mut impl Write,
) -> Result<bool> {
    let db = open(path)?;
    super::filters::run(&db, query, unresolved, &mut writer(out))?;
    Ok(true)
}
