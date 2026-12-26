use super::{TestResult, frames, ingest_frames, open_db, temp_store, vlan};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, TimestampResolution,
    TimestampSource,
};
use l2_pcap::{InterfaceConfig, PcapNgWriter};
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
fn alternating_directions_reuse_distinct_contexts() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let conn = open_db(tmp.path())?;
    conn.execute_batch(
        "CREATE TABLE insert_attempts(table_name TEXT NOT NULL);
        CREATE TRIGGER count_context_inserts BEFORE INSERT ON contexts
        BEGIN INSERT INTO insert_attempts VALUES('contexts'); END;",
    )?;
    let packet = frames::tcp(false, 100, 2, b"")?;
    let interface = packet.metadata().interface();
    let resolution = TimestampResolution::MICROSECOND;
    let mut writer = PcapNgWriter::new(Vec::new(), 4096)?;
    writer.add_interface(
        interface,
        InterfaceConfig::new(65535, resolution, 0, FcsStatus::Unknown)?,
    )?;
    let directions = [Direction::Inbound, Direction::Outbound, Direction::Inbound];
    for (index, direction) in directions.into_iter().enumerate() {
        let time = CaptureTimestamp::new(
            u64::try_from(index)?,
            resolution,
            0,
            TimestampSource::CaptureFile,
        );
        let metadata = CaptureMetadata::new(
            interface,
            packet.metadata().original_len(),
            None,
            Some(time),
            direction,
            None,
            FcsStatus::Unknown,
        );
        writer.write_frame(&CapturedFrame::new(packet.bytes().to_vec(), metadata)?)?;
    }
    writer.finish()?;
    let data = writer.into_inner();
    store.ingest("directions", data.as_slice())?;
    assert_eq!(attempts(&conn, "contexts")?, 2);
    let mut actual = Vec::new();
    store.visit_frames(|_, frame| {
        actual.push(frame.metadata().direction());
        Ok(())
    })?;
    assert_eq!(actual, directions);
    store.verify_sources()?;
    Ok(())
}

#[test]
fn verification_checks_both_new_and_cached_flow_ids() -> TestResult {
    for change in [
        "UPDATE flows SET a=zeroblob(4) WHERE ap=40000 OR bp=40000",
        "UPDATE packets SET flow=(SELECT flow FROM packets WHERE number=1) WHERE number=2",
    ] {
        let (tmp, mut store) = temp_store()?;
        ingest_frames(
            &mut store,
            "pairs",
            &[
                frames::tcp(false, 1, 2, b"")?,
                frames::tcp_ports(false, (40001, 9000), 1, 2, b"")?,
            ],
        )?;
        let conn = open_db(tmp.path())?;
        assert_eq!(conn.execute(change, [])?, 1);
        let error = store
            .verify_sources()
            .err()
            .ok_or("accepted the wrong flow")?;
        assert!(error.to_string().contains("indexed flow disagrees"));
    }
    Ok(())
}

#[test]
fn flow_cache_rollover_preserves_ids_and_reuses_entries() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let conn = open_db(tmp.path())?;
    conn.execute_batch(
        "CREATE TABLE insert_attempts(table_name TEXT NOT NULL);
         CREATE TRIGGER count_flow_inserts BEFORE INSERT ON flows
         BEGIN INSERT INTO insert_attempts VALUES('flows'); END;",
    )?;
    // Fill the cache, revisit the original set after overflow and mix in a new flow
    let packets = (1..=8193)
        .chain(1..=8192)
        .chain([8194, 1])
        .map(|port| frames::tcp_ports(false, (port, 9000), 1, 2, b""))
        .collect::<Result<Vec<_>, _>>()?;
    let source = ingest_frames(&mut store, "rollover", &packets)?;
    let id = |number| super::flow_id(&store, &source.source_id, number);
    assert_eq!(store.inventory()?.flows, 8194);
    let first = id(1)?;
    assert_eq!(id(8194)?, first);
    assert_ne!(id(16386)?, first);
    assert_eq!(id(16387)?, first);
    // A full flush forces every repeated flow back through SQLite
    let inserts = attempts(&conn, "flows")?;
    assert!(
        inserts > 8194 && inserts < 16386,
        "{inserts} insert attempts"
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
