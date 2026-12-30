//! Roll back a real failed write between two checksummed evidence pages

use super::{Phase, Result, Workspace, open};
use crate::investigation::collections::parts;
use serde_json::json;
use std::fs;

#[test]
fn disk_full_rolls_back_evidence_with_cursor() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let stage = temp.path();
    let capture = stage.join("capture");
    let output = stage.join("out");
    let root = stage.join("job");
    fs::write(&capture, b"capture")?;
    let source = format!("sha256:{}", l2_workbench::sha256(b"capture"));
    let workspace = Workspace::open(&root, &capture, &output, false)?;
    assert!(Workspace::open(&root, &capture, &output, true).is_err());
    let (mut db, mut journal) = open(stage, Some(&workspace), &source, &output)?;
    let tx = db.transaction()?;
    parts::event(&tx, &json!({"stage":"flow","flow":1}))?;
    journal.cursor.flow = 1;
    journal.cursor.visited = 1;
    journal.save(&tx)?;
    tx.commit()?;
    // Limit this one connection to the file's current physical page count
    db.execute_batch("PRAGMA max_page_count=1;")?;
    let tx = db.transaction()?;
    parts::event(&tx, &json!({"stage":"flow","flow":2}))?;
    journal.cursor.flow = 2;
    journal.cursor.visited = 2;
    journal.save(&tx)?;
    let err = tx
        .execute("INSERT INTO pool VALUES('overflow',zeroblob(1048576))", [])
        .err()
        .ok_or("missing disk cap")?;
    assert_eq!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull));
    drop((tx, journal));
    drop((db, workspace));
    let locked = Workspace::open(&root, &capture, &output, true)?;
    assert!(open(stage, Some(&locked), &source, &stage.join("wrong")).is_err());
    let (db, journal) = open(stage, Some(&locked), &source, &output)?;
    assert_eq!(journal.cursor.flow, 1);
    assert_eq!(journal.cursor.visited, 1);
    assert!(matches!(journal.cursor.phase, Phase::Flows));
    assert_eq!(
        db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, usize>(0))?,
        1
    );
    db.execute("UPDATE commits SET cursor='{}' WHERE id=2", [])?;
    drop(db);
    assert!(open(stage, Some(&locked), &source, &output).is_err());
    assert!(!output.exists());
    Ok(())
}

#[test]
fn missing_job_does_not_reinitialize_on_resume() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let stage = temp.path();
    let capture = stage.join("capture");
    let output = stage.join("out");
    let root = stage.join("job");
    crate::publish::create_directory(&root, |_| Ok(()))?;
    let workspace = Workspace::open(&root, &capture, &output, true)?;
    assert!(open(stage, Some(&workspace), "capture", &output).is_err());
    assert_eq!(fs::read_dir(&root)?.count(), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn visible_job_already_binds_source_before_indexing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let stage = dir.path();
    let capture = stage.join("capture");
    let output = stage.join("out");
    let root = stage.join("job");
    // No database or retryable directory should appear for an unreadable source
    assert!(Workspace::open(&root, &capture, &output, false).is_err());
    assert!(!root.exists());
    fs::write(&capture, b"capture")?;
    drop(Workspace::open(&root, &capture, &output, false)?);
    let job = Workspace::open(&root, &capture, &output, true)?;
    let source = format!("sha256:{}", l2_workbench::sha256(b"capture"));
    assert!(open(stage, Some(&job), "different", &output).is_err());
    let (_db, journal) = open(stage, Some(&job), &source, &output)?;
    assert_eq!((journal.cursor.flow, journal.cursor.visited), (0, 0));
    assert!(matches!(journal.cursor.phase, Phase::Flows));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_is_bound_to_one_workspace_and_attempt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("job");
    let capture = dir.path().join("input");
    let output = dir.path().join("output");
    fs::write(&capture, b"input")?;
    let other = dir.path().join(".l2solver-stage-unrelated");
    fs::create_dir(&other)?;
    let job = Workspace::open(&root, &capture, &output, false)?;
    let attempt = job.start_scratch()?;
    fs::write(attempt.join("copy"), b"input")?;
    drop(job);
    // Inspection and a mismatched source must leave bytes alone
    let manage = |clean| {
        let mut out = Vec::new();
        crate::investigation::collections::scratch_inventory(
            &capture, &output, &root, clean, &mut out,
        )?;
        Ok::<_, Box<dyn std::error::Error>>(serde_json::from_slice::<serde_json::Value>(&out)?)
    };
    assert_eq!(manage(false)?.get("bytes"), Some(&json!(5)));
    fs::write(&capture, b"changed")?;
    assert!(manage(true).is_err());
    fs::write(&capture, b"input")?;
    // Even a private replacement with a copied receipt is not ours
    let moved = root.join("moved");
    fs::rename(&attempt, &moved)?;
    fs::create_dir(&attempt)?;
    fs::set_permissions(
        &attempt,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    for item in fs::read_dir(&moved)? {
        let item = item?;
        fs::copy(item.path(), attempt.join(item.file_name()))?;
    }
    assert!(manage(true).is_err());
    assert_eq!(fs::read(attempt.join("copy"))?, b"input");
    fs::remove_dir_all(&attempt)?;
    fs::rename(&moved, &attempt)?;
    assert_eq!(manage(true)?.get("removed"), Some(&json!(true)));
    assert_eq!(manage(false)?.get("present"), Some(&json!(false)));
    assert!(!attempt.exists());
    assert!(other.is_dir());
    assert!(root.join("collections.sqlite").is_file());
    Ok(())
}
