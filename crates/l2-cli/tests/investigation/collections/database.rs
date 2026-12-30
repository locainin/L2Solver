//! Synthetic database and WAL snapshots generated with SQLite

use super::{Result, replay};
use l2_workbench::sha256;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::fs;

type Records = Vec<(Vec<u8>, Value)>;

fn collect(base: &[u8], wal: Option<&[u8]>, remote: Option<&[u8]>) -> Result<Records> {
    let mut rows = Vec::new();
    let mut cursor = Some(0);
    while let Some(revision) = cursor {
        cursor = replay(
            base,
            wal,
            revision,
            &mut |_| Ok(remote.map(<[u8]>::to_vec)),
            &mut |bytes, receipt| {
                rows.push((bytes.to_vec(), receipt));
                Ok(())
            },
        )?;
        if let Some(next) = cursor {
            assert_eq!(next, revision + 1);
        }
    }
    Ok(rows)
}

fn snapshot(sql: &str) -> Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("base");
    let db = Connection::open(&path)?;
    db.execute_batch(sql)?;
    db.close().map_err(|(_, err)| err)?;
    Ok(fs::read(path)?)
}

fn assert_blocked(records: &[(Vec<u8>, Value)]) -> Result<()> {
    let [(bytes, note)] = records else {
        return Err("expected one blocked receipt".into());
    };
    assert_eq!(bytes.as_slice(), b"");
    assert_eq!(note.get("status"), Some(&json!("blocked")));
    assert!(note.get("reason").is_some());
    Ok(())
}

#[test]
fn assets_preserve_row_ids_and_negatives() -> Result<()> {
    let db = snapshot(
        "CREATE TABLE assets(id INTEGER PRIMARY KEY, body BLOB);
        INSERT INTO assets VALUES (7, x'504b030401'), (8, x'0102');",
    )?;
    let entries = collect(&db, None, None)?;
    let [(first, origin), (second, negative)] = entries.as_slice() else {
        return Err("expected both asset dispositions".into());
    };
    assert_eq!(first, b"PK\x03\x04\x01");
    assert_eq!(origin.get("object_id"), Some(&json!(7)));
    assert_eq!(origin.get("commit"), Some(&json!(0)));
    assert_eq!(origin.get("wal_end"), Some(&json!(0)));
    assert_eq!(second.as_slice(), b"");
    assert_eq!(negative.get("status"), Some(&json!("negative")));
    Ok(())
}

#[test]
fn each_commit_keeps_its_own_revision_and_remote_origin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("base");
    let wal_path = dir.path().join("base-wal");
    let db = Connection::open(&path)?;
    db.execute_batch("PRAGMA page_size=1024;
        PRAGMA journal_mode=WAL;
        PRAGMA wal_autocheckpoint=0;
        CREATE TABLE objects(id INTEGER PRIMARY KEY, length INTEGER, sha256 TEXT);
        CREATE TABLE blocks(id INTEGER PRIMARY KEY, object_id INTEGER, start INTEGER, body BLOB, remote_sha256 TEXT, UNIQUE(object_id,start));
        CREATE TABLE revision(number INTEGER PRIMARY KEY);")?;
    let remote = b"end";
    let mut states = Vec::new();
    for version in 0..3_u8 {
        let prefix = [b'P', b'K', 3, 4, version];
        let bytes = [&prefix[..], &remote[..]].concat();
        db.execute_batch("BEGIN;")?;
        db.execute("INSERT INTO revision VALUES(?1)", [version])?;
        db.execute(
            "REPLACE INTO objects VALUES(13, ?1, ?2)",
            params![bytes.len(), sha256(&bytes)],
        )?;
        // Deliberately place the last block first in row order
        db.execute(
            "REPLACE INTO blocks VALUES(1,13,5,NULL,?1)",
            [sha256(remote)],
        )?;
        db.execute("REPLACE INTO blocks VALUES(2,13,0,?1,NULL)", [&prefix[..]])?;
        db.execute_batch("COMMIT;")?;
        if version == 0 {
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }
        states.push((bytes, fs::metadata(&wal_path)?.len()));
    }
    let base = fs::read(&path)?;
    let mut wal = fs::read(&wal_path)?;
    let records = collect(&base, Some(&wal), Some(remote))?;
    assert_eq!(records.len(), states.len());
    verify_resume(&base, &wal, remote, &records)?;
    for (index, ((actual, note), (expected, end))) in records.iter().zip(states).enumerate() {
        assert_eq!(actual, &expected);
        assert_eq!(note.get("commit"), Some(&json!(index)));
        assert_eq!(note.get("revision"), Some(&json!(index)));
        assert_eq!(note.get("wal_end"), Some(&json!(end)));
        assert_eq!(note.pointer("/blocks/1/offset"), Some(&json!(5)));
        assert_eq!(
            note.pointer("/blocks/1/remote_sha256"),
            Some(&json!(sha256(remote)))
        );
    }
    assert_eq!(fs::read(path)?, base);
    assert_eq!(fs::read(wal_path)?, wal);
    assert_blocked(&collect(&base, None, None)?)?;
    assert_blocked(&collect(&base, None, Some(b"bad"))?)?;
    let failed_lookup = replay(
        &base,
        None,
        0,
        &mut |_| Err("pool unavailable".into()),
        &mut |_, _| Ok(()),
    );
    assert_eq!(
        failed_lookup
            .err()
            .ok_or("failed lookup was hidden")?
            .to_string(),
        "pool unavailable"
    );
    // Only states protected by the valid prefix are eligible after a late failure
    *wal.last_mut().ok_or("empty WAL")? ^= 1;
    let (_, truncated) = wal.split_last().ok_or("missing WAL")?;
    for damaged in [truncated, wal.as_slice()] {
        let result = collect(&base, Some(damaged), Some(remote))?;
        assert_eq!(result.get(..2), records.get(..2));
        assert_blocked(result.get(2..).ok_or("missing blocked WAL")?)?;
    }
    Ok(())
}

#[test]
fn plain_blocks_require_gapless_hash_checked_bytes() -> Result<()> {
    let expected = b"PK\x03\x04abc";
    let sql = format!(
        "CREATE TABLE objects(id INTEGER PRIMARY KEY, length INTEGER, sha256 TEXT);
        CREATE TABLE blocks(id INTEGER PRIMARY KEY, object_id INTEGER, start INTEGER, body BLOB);
        INSERT INTO objects VALUES(1,7,'{}');
        INSERT INTO blocks VALUES(1,1,4,x'616263'),(2,1,0,x'504b0304');",
        sha256(expected)
    );
    let rows = collect(&snapshot(&sql)?, None, None)?;
    assert_eq!(rows.first().ok_or("missing row")?.0, expected);
    for change in [
        "UPDATE blocks SET start=5 WHERE id=1",
        "UPDATE blocks SET start=3 WHERE id=1",
        "UPDATE blocks SET body=x'616264' WHERE id=1",
        "UPDATE objects SET length=8",
        "UPDATE objects SET length=-1",
        "DELETE FROM blocks WHERE id=1",
    ] {
        assert_blocked(&collect(&snapshot(&format!("{sql}{change}"))?, None, None)?)?;
    }
    Ok(())
}

#[test]
fn malformed_data_is_isolated_but_callback_errors_propagate() -> Result<()> {
    let base = snapshot(
        "CREATE TABLE assets(id INTEGER PRIMARY KEY, body BLOB);
        INSERT INTO assets VALUES(1,NULL),(2,x'504b0304');",
    )?;
    let rows = collect(&base, None, None)?;
    assert_blocked(rows.get(..1).ok_or("missing blocked asset")?)?;
    assert_eq!(rows.get(1).ok_or("missing second asset")?.0, b"PK\x03\x04");
    let error = replay(&base, None, 0, &mut |_| Ok(None), &mut |_, _| {
        Err("publication failed".into())
    });
    assert_eq!(
        error.err().ok_or("hidden failure")?.to_string(),
        "publication failed"
    );
    assert_blocked(&collect(b"SQLite format 3\0", None, None)?)?;
    assert_blocked(&collect(
        &snapshot("CREATE TABLE assets(missing TEXT)")?,
        None,
        None,
    )?)?;
    Ok(())
}

#[test]
fn blob_reads_cannot_substitute_another_row_or_text() -> Result<()> {
    for sql in [
        "CREATE TABLE assets(id INTEGER, body BLOB);
         INSERT INTO assets VALUES(2,x'504b030401'),(1,x'504b030402');",
        "CREATE TABLE assets(id INTEGER PRIMARY KEY, body BLOB);
         INSERT INTO assets VALUES(1,CAST(x'504b030401' AS TEXT));",
    ] {
        let records = collect(&snapshot(sql)?, None, None)?;
        assert_blocked(&records)?;
    }
    Ok(())
}

// Starting at a saved commit must not emit any earlier or later revision
fn verify_resume(
    base: &[u8],
    wal: &[u8],
    remote: &[u8],
    records: &[(Vec<u8>, Value)],
) -> Result<()> {
    let mut one = Vec::new();
    let next = replay(
        base,
        Some(wal),
        1,
        &mut |_| Ok(Some(remote.to_vec())),
        &mut |bytes, note| {
            one.push((bytes.to_vec(), note));
            Ok(())
        },
    )?;
    assert_eq!(next, Some(2));
    assert_eq!(
        one.as_slice(),
        records.get(1..2).ok_or("middle commit missing")?
    );
    assert!(replay(base, Some(wal), 3, &mut |_| Ok(None), &mut |_, _| Ok(())).is_err());
    Ok(())
}
