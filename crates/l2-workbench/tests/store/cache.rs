use super::{TestResult, frames, ingest_frames, open_db, temp_store, vlan};
use l2_workbench::store::{Options, Store};
use rusqlite::Connection;

fn attempts(conn: &Connection, table: &str) -> Result<u64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM insert_attempts WHERE table_name=?1",
        [table],
        |row| row.get(0),
    )
}

#[test]
fn alternating_scope_bounded_cache_entries() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let conn = open_db(tmp.path())?;
    conn.execute_batch(
        "CREATE TABLE insert_attempts(table_name TEXT NOT NULL);
        CREATE TRIGGER count_scope_inserts BEFORE INSERT ON scopes
        BEGIN INSERT INTO insert_attempts VALUES('scopes'); END;
        CREATE TRIGGER count_flow_inserts BEFORE INSERT ON flows
        BEGIN INSERT INTO insert_attempts VALUES('flows'); END;",
    )?;
    let frame = frames::tcp(false, 100, 2, b"")?;
    ingest_frames(
        &mut store,
        "alternating-scopes",
        &[vlan(&frame, 7)?, vlan(&frame, 8)?, vlan(&frame, 7)?],
    )?;

    assert_eq!(store.inventory()?.flows, 2);
    assert_eq!(
        (attempts(&conn, "scopes")?, attempts(&conn, "flows")?),
        (2, 2)
    );
    store.verify_sources()?;
    Ok(())
}

#[test]
fn operator_cache_without_allocating_memory() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = Store::create(dir.path(), Options { cache_mib: 65_537 })?;
    assert_eq!(store.inventory()?.packets, 0);
    store.verify_sources()?;
    Ok(())
}
