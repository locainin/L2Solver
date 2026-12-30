//! Every journal must have a reported disposition, even when there is no database

use super::{Phase, Result, step, store};
use crate::investigation::collections::{journal, output::Package};
use serde_json::{Value, json};

#[test]
fn unpaired_journals_survive_paging_and_ambiguous_labels() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (db, _) = journal::open(dir.path(), None, "capture", &dir.path().join("out"))?;
    let mut package = Package::open(&db)?;
    for n in 0..17 {
        store(&db, &format!("orphan-{n}"), "wal", b"journal", &json!({}))?;
    }
    store(&db, "ambiguous", "wal", b"first", &json!({}))?;
    store(&db, "ambiguous", "wal", b"second", &json!({}))?;
    store(&db, "ambiguous", "database", b"base", &json!({}))?;
    store(&db, "paired", "wal", b"only", &json!({}))?;
    store(&db, "paired", "database", b"matching", &json!({}))?;
    let mut phase = Phase::Groups(String::new(), String::new());
    for _ in 0..10 {
        phase = step(&db, &mut package, &phase)?;
        if matches!(phase, Phase::Databases(..)) {
            break;
        }
    }
    assert!(matches!(phase, Phase::Databases(..)));
    let mut checks = [0u64; 3];
    let mut query = db.prepare("SELECT body FROM events ORDER BY id")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let event: Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
        if event.get("stage") != Some(&json!("wal")) {
            continue;
        }
        match (
            event.get("status").and_then(Value::as_str),
            event.pointer("/detail/reason").and_then(Value::as_str),
        ) {
            (Some("completed"), None) => checks[0] += 1,
            (Some("blocked"), Some("missing_database")) => checks[1] += 1,
            (Some("blocked"), Some("ambiguous_association")) => checks[2] += 1,
            _ => return Err("unexpected journal outcome".into()),
        }
    }
    assert_eq!(checks, [1, 17, 2]);
    Ok(())
}
