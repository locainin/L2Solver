//! Packages built independently of the collector

use super::{Result, verify};
use l2_workbench::sha256;
use serde_json::{Value, json};
use std::{fs, path::Path};

#[path = "../../support/archive.rs"]
mod archive;

fn fixture(root: &Path, archive: &[u8], offset: usize) -> Result<Vec<Value>> {
    let digest = sha256(archive);
    let member = sha256(b"body");
    let database = sha256(b"database");
    fs::write(root.join(format!("{digest}.zip")), archive)?;
    fs::write(root.join(format!("{member}.bin")), b"body")?;
    Ok(vec![
        json!({"stage":"resource","status":"completed","role":"database","sha256":database,"name":"base"}),
        json!({"stage":"zip","status":"completed","sha256":digest,"length":archive.len(),
            "entries":1,"source":{"name":"base","database_sha256":database,"wal_sha256":null,
                "object":{"status":"completed","object_id":1,"table":"objects","commit":0,
                "wal_end":0,"length":archive.len(),"sha256":digest,"blocks":[
                    {"id":1,"offset":offset,"length":archive.len(),"remote_sha256":null,"sha256":digest}]}}}),
        json!({"stage":"zip_member","status":"completed","archive":digest,"member":0,
            "sha256":member,"name_bytes":b"note","length":4}),
    ])
}

fn seal(root: &Path, rows: &[Value], bytes: usize, blocked: usize) -> Result<()> {
    use std::collections::BTreeMap;
    let mut stages = BTreeMap::from([("flow", BTreeMap::from([("completed", 1u64)]))]);
    let mut log = br#"{"stage":"flow","flow":1,"packets":1,"status":"completed"}
"#
    .to_vec();
    for row in rows {
        let stage = row
            .get("stage")
            .and_then(Value::as_str)
            .ok_or("missing stage")?;
        let status = row
            .get("status")
            .and_then(Value::as_str)
            .ok_or("missing status")?;
        *stages.entry(stage).or_default().entry(status).or_default() += 1;
        serde_json::to_writer(&mut log, row)?;
        log.push(b'\n');
    }
    let source = l2_workbench::store::IngestReceipt {
        source_id: format!("sha256:{}", sha256(b"capture")),
        bytes: 7,
        packets: 1,
        transport_packets: 1,
        unsupported_transport_packets: 0,
        collection_summary: l2_pcap::CollectionSummary::default(),
    };
    fs::write(root.join("receipts.jsonl"), &log)?;
    let report = json!({"format":"l2solver_collections_v1","source":source,"flows":1,
        "stages":stages,"receipt_count":rows.len()+1,"receipts_sha256":sha256(&log),"blocked":blocked,
        "complete":blocked==0,"retained_bytes":bytes,"distinct_archives":1,"distinct_members":1});
    fs::write(root.join("report.json"), report.to_string())?;
    Ok(())
}

#[test]
fn repeated_origins_count_unique_files_and_all_issues() -> Result<()> {
    let root = tempfile::tempdir()?;
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let mut events = fixture(root.path(), &zip, 0)?;
    events.extend_from_within(1..);
    events.push(json!({"stage":"zip","status":"blocked","detail":{"reason":"unavailable"}}));
    seal(root.path(), &events, zip.len() + 4, 1)?;
    verify(root.path())?;
    seal(root.path(), &events, zip.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "false completion");
    seal(root.path(), &events, zip.len() + 8, 1)?;
    assert!(verify(root.path()).is_err(), "duplicate byte accounting");
    Ok(())
}

#[test]
fn resealed_tampering_fails_member_and_origin_checks() -> Result<()> {
    let root = tempfile::tempdir()?;
    let zip = archive::stored_zip_bytes(&[(b"note", b"body")])?;
    let mut events = fixture(root.path(), &zip, 1)?;
    seal(root.path(), &events, zip.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "gap in object blocks");
    events = fixture(root.path(), &zip, 0)?;
    events.remove(0);
    seal(root.path(), &events, zip.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "missing database provenance");
    events = fixture(root.path(), &zip, 0)?;
    events.pop();
    seal(root.path(), &events, zip.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "missing member receipt");
    let other = archive::stored_zip(&[("else", b"body")])?;
    let events = fixture(root.path(), &other, 0)?;
    fs::remove_file(root.path().join(format!("{}.zip", sha256(&zip))))?;
    seal(root.path(), &events, other.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "forged member name");
    Ok(())
}

#[test]
fn reject_unlisted_missing_changed_or_oversize_payloads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let events = fixture(root, &zip, 0)?;
    seal(root, &events, zip.len() + 4, 0)?;
    let extra = root.join("extra");
    fs::write(&extra, b"hidden")?;
    assert!(verify(root).is_err(), "unexpected file");
    fs::remove_file(extra)?;
    let member = root.join(format!("{}.bin", sha256(b"body")));
    fs::write(&member, b"fake")?;
    assert!(verify(root).is_err(), "incorrect member bytes");
    fs::remove_file(&member)?;
    assert!(verify(root).is_err(), "missing member file");
    fs::write(&member, b"body")?;
    let file = root.join(format!("{}.zip", sha256(&zip)));
    fs::File::create(file)?.set_len(1 << 32)?;
    assert!(verify(root).is_err(), "oversized archive");
    Ok(())
}

#[test]
fn a_response_needs_assembly_and_a_matching_decode() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let mut events = fixture(root, &zip, 0)?;
    let compressed = sha256(b"response");
    let digest = sha256(&zip);
    let member = events.pop().ok_or("missing member")?;
    let mut direct = vec![
        json!({"stage":"assembly","kind":"http","key":"flow","sha256":compressed,"status":"completed"}),
        json!({"stage":"decode","status":"completed","receipt":{"input_sha256":compressed,"output_sha256":digest}}),
        json!({"stage":"zip","status":"completed","sha256":digest,"length":zip.len(),
            "entries":1,"source":{"key":"flow","sha256":compressed}}),
        member,
    ];
    seal(root, &direct, zip.len() + 4, 0)?;
    verify(root)?;
    direct.remove(1);
    seal(root, &direct, zip.len() + 4, 0)?;
    assert!(verify(root).is_err(), "archive hash unrelated to source");
    Ok(())
}

#[test]
fn archive_crc_is_checked_after_resealing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut zip = archive::stored_zip(&[("note", b"body")])?;
    // Corrupt the stored CRC in both headers without changing the actual member
    for (sig, offset) in [(b"PK\x03\x04", 14), (b"PK\x01\x02", 16)] {
        let at = zip
            .windows(4)
            .position(|window| window == sig)
            .ok_or("missing header")?;
        *zip.get_mut(at + offset).ok_or("short header")? ^= 1;
    }
    let events = fixture(root.path(), &zip, 0)?;
    seal(root.path(), &events, zip.len() + 4, 0)?;
    assert!(verify(root.path()).is_err(), "invalid checksums");
    Ok(())
}

#[test]
fn log_requires_exact_hash_and_final_newline() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let rows = fixture(root, &zip, 0)?;
    seal(root, &rows, zip.len() + 4, 0)?;
    let log = root.join("receipts.jsonl");
    let mut raw = fs::read(&log)?;
    raw.pop();
    fs::write(&log, &raw)?;
    let summary = root.join("report.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&summary)?)?;
    *report.get_mut("receipts_sha256").ok_or("missing digest")? = json!(sha256(&raw));
    fs::write(summary, report.to_string())?;
    assert!(verify(root).is_err(), "unterminated final receipt");
    raw.push(b'\n');
    fs::write(log, raw)?;
    assert!(verify(root).is_err(), "wrong ledger digest");
    Ok(())
}

#[test]
fn reject_repeated_flow_after_resealing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let mut rows = fixture(dir.path(), &zip, 0)?;
    rows.push(json!({"stage":"flow","flow":1,"packets":1,"status":"negative"}));
    seal(dir.path(), &rows, zip.len() + 4, 0)?;
    assert!(verify(dir.path()).is_err());
    Ok(())
}

#[test]
fn completed_totals_cannot_hide_pending_work_or_unknown_stages() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let mut rows = fixture(root, &zip, 0)?;
    seal(root, &rows, zip.len() + 4, 0)?;
    verify(root)?;
    let path = root.join("report.json");
    let mut summary: Value = serde_json::from_slice(&fs::read(&path)?)?;
    *summary
        .pointer_mut("/stages/flow/completed")
        .ok_or("flow summary")? = json!(0);
    fs::write(path, summary.to_string())?;
    assert!(verify(root).is_err(), "modified stage count");
    for extra in [
        json!({"stage":"assembly","status":"running"}),
        json!({"stage":"unregistered","status":"completed"}),
        json!({"stage":"decode","status":"blocked"}),
        json!({"stage":"zip_member","status":"negative"}),
        json!({"stage":"database","status":"inconclusive"}),
    ] {
        rows.push(extra);
        seal(root, &rows, zip.len() + 4, 0)?;
        assert!(verify(root).is_err(), "unaccounted operation");
        rows.pop();
    }
    Ok(())
}

#[test]
fn a_journal_requires_exactly_one_unambiguous_disposition() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let zip = archive::stored_zip(&[("note", b"body")])?;
    let mut rows = fixture(root, &zip, 0)?;
    let digest = sha256(b"journal");
    let base = sha256(b"database");
    rows.push(
        json!({"stage":"resource","status":"completed","name":"base","role":"wal","sha256":digest}),
    );
    seal(root, &rows, zip.len() + 4, 0)?;
    assert!(verify(root).is_err(), "journal missing a disposition");
    let pair = json!({"stage":"wal","status":"completed","name":"base","wal_sha256":digest,"database_sha256":base});
    rows.push(pair.clone());
    seal(root, &rows, zip.len() + 4, 0)?;
    verify(root)?;
    rows.push(pair);
    seal(root, &rows, zip.len() + 4, 0)?;
    assert!(verify(root).is_err(), "duplicate disposition");
    rows.pop();
    rows.insert(1, json!({"stage":"resource","status":"completed","name":"base","role":"database","sha256":sha256(b"other")}));
    seal(root, &rows, zip.len() + 4, 0)?;
    assert!(verify(root).is_err(), "ambiguous base");
    Ok(())
}

#[test]
fn blocked_zip_keeps_exact_body_and_only_verified_members() -> Result<()> {
    use crate::investigation::collections::{output::Package, parts::event};
    let db = rusqlite::Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE outputs(digest TEXT, ext TEXT, body BLOB);
                      CREATE TABLE events(id INTEGER PRIMARY KEY, body TEXT);",
    )?;
    let mut zip = archive::stored_zip(&[("good", b"known"), ("bad", b"broken")])?;
    let at = zip
        .windows(6)
        .position(|w| w == b"broken")
        .ok_or("member bytes")?;
    *zip.get_mut(at).ok_or("payload")? ^= 1;
    let hash = sha256(&zip);
    event(
        &db,
        &json!({"stage":"flow","status":"completed","flow":1,"packets":1}),
    )?;
    event(
        &db,
        &json!({"stage":"assembly","kind":"http","status":"completed","key":"flow","sha256":hash}),
    )?;
    let mut package = Package::open(&db)?;
    package.zip(&db, &zip, &json!({"key":"flow","sha256":hash}))?;
    let root = tempfile::tempdir()?;
    let source = l2_workbench::store::IngestReceipt {
        source_id: format!("sha256:{}", sha256(b"capture")),
        bytes: 7,
        packets: 1,
        transport_packets: 1,
        unsupported_transport_packets: 0,
        collection_summary: l2_pcap::CollectionSummary::default(),
    };
    let report = package.finish(&db, root.path(), &source, 1)?;
    assert_eq!(report.get("distinct_unverified_bodies"), Some(&json!(1)));
    assert_eq!(report.get("distinct_members"), Some(&json!(1)));
    assert_eq!(report.get("distinct_archives"), Some(&json!(0)));
    let path = root.path().join(format!("{hash}.body"));
    assert_eq!(fs::read(&path)?, zip);
    let log = fs::read_to_string(root.path().join("receipts.jsonl"))?;
    assert!(log.contains("crc_mismatch"));
    verify(root.path())?;
    fs::write(&path, b"changed")?;
    assert!(verify(root.path()).is_err());
    Ok(())
}

#[test]
fn archive_expansion_limit_survives_reopening() -> Result<()> {
    use crate::investigation::collections::{journal, output::Package, parts::event};
    let root = tempfile::tempdir()?;
    let (db, _) = journal::open(root.path(), None, "capture", &root.path().join("out"))?;
    // Model previous work, including repeated archive origins with one stored payload
    event(
        &db,
        &json!({"stage":"zip","length":10,"expanded_work_bytes":(2_u64<<30)-3}),
    )?;
    let zip = archive::stored_zip(&[("name", b"body")])?;
    Package::open(&db)?.zip(&db, &zip, &json!({}))?;
    let blocked: String = db.query_row(
        "SELECT body FROM events ORDER BY id DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(blocked.contains("operation_expanded_byte_limit"));
    Ok(())
}

#[test]
fn duplicate_names_and_downloads_keep_independent_origins() -> Result<()> {
    use crate::investigation::collections::{journal, output::Package, parts::event};
    let storage = tempfile::tempdir()?;
    let root = tempfile::tempdir()?;
    let (db, _) = journal::open(storage.path(), None, "capture", root.path())?;
    // The writer rejects duplicate names. Rename both the local and central records
    let mut zip = archive::stored_zip(&[("aaa", b"first"), ("bbb", b"second")])?;
    while let Some(pos) = zip.windows(3).position(|w| w == b"bbb") {
        zip.get_mut(pos..pos + 3)
            .ok_or("short name")?
            .copy_from_slice(b"aaa");
    }
    let hash = sha256(&zip);
    let download = b"reconstructed file";
    let file_hash = sha256(download);
    event(
        &db,
        &json!({"stage":"flow","status":"completed","flow":1,"packets":1}),
    )?;
    let mut package = Package::open(&db)?;
    for (key, digest) in [
        ("outer", &hash),
        ("child", &file_hash),
        ("other", &file_hash),
    ] {
        event(
            &db,
            &json!({"stage":"assembly","kind":"http","status":"completed","key":key,"sha256":digest}),
        )?;
        let source = json!({"key":key,"sha256":digest});
        if key == "outer" {
            package.zip(&db, &zip, &source)?;
        } else {
            package.download(&db, download, &source)?;
        }
    }
    let source = l2_workbench::store::IngestReceipt {
        source_id: format!("sha256:{}", sha256(b"capture")),
        bytes: 7,
        packets: 1,
        transport_packets: 1,
        unsupported_transport_packets: 0,
        collection_summary: l2_pcap::CollectionSummary::default(),
    };
    let report = Package::open(&db)?.finish(&db, root.path(), &source, 1)?;
    assert_eq!(report.get("distinct_members"), Some(&json!(2)));
    assert_eq!(report.get("distinct_archives"), Some(&json!(1)));
    assert_eq!(report.get("distinct_downloads"), Some(&json!(1)));
    let text = fs::read_to_string(root.path().join("receipts.jsonl"))?;
    let rows = text
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<serde_json::Result<Vec<_>>>()?;
    let members = rows
        .iter()
        .filter(|r| r.get("stage") == Some(&json!("zip_member")))
        .collect::<Vec<_>>();
    assert_eq!(members.len(), 2);
    for (index, row) in members.iter().enumerate() {
        assert_eq!(row.get("member"), Some(&json!(index)));
        assert_eq!(row.get("name_bytes"), Some(&json!(b"aaa")));
    }
    verify(root.path())?;
    fs::write(
        root.path().join(format!("{file_hash}.download")),
        b"changed",
    )?;
    assert!(verify(root.path()).is_err());
    Ok(())
}
