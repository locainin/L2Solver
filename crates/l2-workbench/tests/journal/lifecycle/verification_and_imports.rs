use super::helpers::{check, event, model, tshark_report};
use crate::support::TestResult;
use l2_workbench::{
    evidence::Case,
    journal::{Journal, JournalOptions},
    sha256,
};
use rusqlite::Connection;
use serde_json::{Value, json};
#[cfg(unix)]
use std::fs;
use std::io::Cursor;

#[test]
fn check_evidence_identity_hash() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    let hypothesis = journal.record(&model())?;
    journal.record_check(&hypothesis, &check(), b"evidence bytes")?;
    let recorded = journal
        .entry(&hypothesis)?
        .checks
        .into_iter()
        .next()
        .ok_or("missing recorded check")?;

    for reference in [
        "1",
        recorded.identity.as_str(),
        recorded.evidence_sha256.as_str(),
    ] {
        let mut output = Cursor::new(Vec::new());
        assert_eq!(
            journal.write_evidence(reference, &mut output)?,
            u64::try_from(b"evidence bytes".len())?
        );
        assert_eq!(output.into_inner(), b"evidence bytes");
    }
    Ok(())
}

#[test]
fn writable_restores_identity_lookup_index() -> TestResult {
    let directory = tempfile::tempdir()?;
    let journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    drop(journal);
    let database = directory.path().join("journal.sqlite");

    let connection = Connection::open(&database)?;
    let created: u64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name='checks_identity_order'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(created, 1, "new journals need the identity lookup index");
    connection.execute_batch("DROP INDEX checks_identity_order")?;
    drop(connection);

    let journal = Journal::open(directory.path(), JournalOptions::default())?;
    drop(journal);
    let connection = Connection::open(database)?;
    let restored: u64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name='checks_identity_order'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        restored, 1,
        "writable open must repair a compatible journal created before this index existed"
    );

    let detail: String = connection.query_row(
        "EXPLAIN QUERY PLAN SELECT id FROM checks WHERE identity=?1 ORDER BY id LIMIT 1",
        ["0".repeat(64)],
        |row| row.get(3),
    )?;
    assert!(
        detail.contains("checks_identity_order"),
        "identity lookup should use its index: {detail}"
    );
    Ok(())
}

#[cfg(unix)]
struct RestorePermissions {
    dir: std::path::PathBuf,
    db: std::path::PathBuf,
}

#[cfg(unix)]
impl Drop for RestorePermissions {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&self.db, fs::Permissions::from_mode(0o600));
    }
}

#[test]
fn read_only_journal_verification() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    let hypothesis = journal.record(&model())?;
    journal.record_check(&hypothesis, &check(), b"evidence")?;
    journal.verify()?;
    drop(journal);

    #[cfg(unix)]
    let _guard = {
        use std::os::unix::fs::PermissionsExt;
        let dir = directory.path().to_path_buf();
        let db = dir.join("journal.sqlite");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))?;
        RestorePermissions { dir, db }
    };
    let mut journal = Journal::open_readonly(directory.path(), JournalOptions::default())?;
    journal.verify()?;
    assert_eq!(journal.entry(&hypothesis)?.checks.len(), 1);
    journal.visit_review(None, |_| Ok(()))?;
    let mut exported = Cursor::new(Vec::new());
    journal.write_evidence("1", &mut exported)?;
    assert_eq!(exported.into_inner(), b"evidence");
    assert!(journal.record_event(&event(1)).is_err());
    Ok(())
}

#[test]
fn evidence_hash_bytes_reach_writer() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    let hypothesis = journal.record(&model())?;
    journal.record_check(&hypothesis, &check(), b"original evidence")?;
    let evidence_hash = journal
        .entry(&hypothesis)?
        .checks
        .first()
        .ok_or("missing recorded check")?
        .evidence_sha256
        .clone();
    drop(journal);

    let connection = Connection::open(directory.path().join("journal.sqlite"))?;
    connection.execute(
        "UPDATE objects SET bytes=?1 WHERE sha256=?2",
        rusqlite::params![b"tampered evidence".as_slice(), evidence_hash],
    )?;
    drop(connection);

    let journal = Journal::open_readonly(directory.path(), JournalOptions::default())?;
    let mut output = Cursor::new(Vec::new());
    assert!(journal.write_evidence(&evidence_hash, &mut output).is_err());
    assert_eq!(output.into_inner().len(), 0);
    Ok(())
}

#[test]
fn tshark_import_exact_source_raw() -> TestResult {
    let directory = tempfile::tempdir()?;
    let capture = b"capture";
    let capture_hash = sha256(capture);
    let report = tshark_report(&capture_hash, &[1, 2])?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;

    let receipt_hash = journal.import_tshark_report(&report, &capture_hash, 7)?;
    let mut events = Vec::new();
    journal.visit_events(0, None, |event| {
        events.push(event);
        Ok(())
    })?;
    assert_eq!(events.len(), 2);
    let first_event = events.first().ok_or("missing first TShark event")?;
    assert_eq!(first_event.kind, "tshark_frame");
    assert_eq!(first_event.source, format!("sha256:{capture_hash}"));
    assert_eq!(first_event.ranges.len(), 0);
    assert_eq!(
        first_event
            .fields
            .get("receipt_sha256")
            .and_then(Value::as_str),
        Some(receipt_hash.as_str())
    );
    let reassembled_fields = first_event
        .fields
        .get("reassembled_fields")
        .and_then(Value::as_array)
        .ok_or("missing TShark reassembled fields")?;
    assert_eq!(reassembled_fields.len(), 1);
    assert_eq!(
        reassembled_fields.first().and_then(Value::as_str),
        Some("tcp.payload")
    );
    assert_eq!(journal.visit_tool_receipts(None, None, |_| Ok(()))?, 1);
    journal.verify()?;
    Ok(())
}

#[test]
fn tool_receipt_over_configured_budget() -> TestResult {
    let directory = tempfile::tempdir()?;
    let source_hash = sha256(b"capture");
    let mut report = tshark_report(&source_hash, &[1])?;
    report.resize(1024 * 1024, b' ');

    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    journal.import_tshark_report(&report, &source_hash, 7)?;
    drop(journal);

    let journal = Journal::open_readonly(
        directory.path(),
        JournalOptions {
            max_tool_report_bytes: 1024,
            ..JournalOptions::default()
        },
    )?;
    assert!(journal.visit_tool_receipts(None, None, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn tshark_import_frames_without_partial() -> TestResult {
    let directory = tempfile::tempdir()?;
    let capture_hash = sha256(b"capture");
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    let valid = tshark_report(&capture_hash, &[1])?;
    assert!(
        journal
            .import_tshark_report(&valid, &sha256(b"other capture"), 7)
            .is_err()
    );
    let duplicated = tshark_report(&capture_hash, &[1, 1])?;
    assert!(
        journal
            .import_tshark_report(&duplicated, &capture_hash, 7)
            .is_err()
    );
    let mut mismatched = serde_json::from_slice::<Value>(&valid)?;
    *mismatched
        .pointer_mut("/packets/0/fields/frame/frame.number")
        .ok_or("missing packet frame number")? = json!(2);
    let mismatched = serde_json::to_vec(&mismatched)?;
    assert!(
        journal
            .import_tshark_report(&mismatched, &capture_hash, 7)
            .is_err()
    );
    assert_eq!(journal.overview()?.events, 0);
    assert_eq!(journal.visit_tool_receipts(None, None, |_| Ok(()))?, 0);
    Ok(())
}

#[test]
fn tool_receipt_event_index_columns() -> TestResult {
    let directory = tempfile::tempdir()?;
    let source_hash = sha256(b"capture");
    let report = tshark_report(&source_hash, &[1])?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    journal.import_tshark_report(&report, &source_hash, 7)?;
    drop(journal);

    let connection = Connection::open(directory.path().join("journal.sqlite"))?;
    connection.execute("UPDATE events SET packet=2", [])?;
    drop(connection);

    let journal = Journal::open_readonly(directory.path(), JournalOptions::default())?;
    assert!(journal.visit_tool_receipts(None, None, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn journal_event_canonical_keyset_limits() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    journal.record_event(&event(3))?;
    journal.record_event(&event(1))?;
    journal.record_event(&event(2))?;
    let mut packets = Vec::new();
    let emitted = journal.visit_events(1, Some(1), |event| {
        packets.push(event.packet);
        Ok(())
    })?;
    assert_eq!(emitted, 1);
    assert_eq!(packets, [1]);
    Ok(())
}

#[test]
fn nested_snapshots_same_journal_transaction() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut journal = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    journal.record_event(&event(1))?;

    journal.read_snapshot(|snapshot| {
        assert_eq!(snapshot.overview()?.events, 1);
        snapshot.read_snapshot(|nested| {
            nested.verify()?;
            let mut events = 0_u64;
            nested.visit_events(0, None, |_| {
                events += 1;
                Ok(())
            })?;
            nested.visit_review(None, |_| Ok(()))?;
            assert_eq!(events, 1);
            Ok(())
        })
    })?;
    assert_eq!(journal.overview()?.events, 1);
    Ok(())
}
