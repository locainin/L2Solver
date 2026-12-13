#[path = "ingest_disk.rs"]
mod disk;
#[path = "../reconstruction/tcp.rs"]
mod frames;
#[path = "../reconstruction/ipv4.rs"]
mod ipv4;
#[path = "support.rs"]
mod support;

use super::super::Store;
use crate::{sha256, store::Options};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    io::{self, Cursor},
    path::PathBuf,
};

type TestResult = Result<(), Box<dyn Error>>;

struct OrphanedSource {
    temporary: tempfile::TempDir,
    store: Store,
    bytes: Vec<u8>,
    path: PathBuf,
}

fn orphaned_source() -> Result<OrphanedSource, Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let bytes = support::capture(&[frames::tcp(false, 1, 0x18, b"payload")?])?;
    let path = temporary
        .path()
        .join("sources")
        .join(format!("{}.pcap", sha256(&bytes)));
    let err = store
        .ingest_with_source_sync("sync-failure.pcap", Cursor::new(&bytes), |_| {
            Err(io::Error::other("controlled directory sync failure").into())
        })
        .err()
        .ok_or("expected controlled directory sync failure")?;
    assert!(
        err.to_string()
            .contains("controlled directory sync failure")
    );
    assert_eq!(store.inventory()?.sources, 0);
    assert_eq!(std::fs::read(&path)?, bytes);
    {
        let verifier = Store::open(temporary.path(), Options::default())?;
        assert_eq!(verifier.inventory()?.sources, 0);
        verifier.verify_sources()?;
    }
    Ok(OrphanedSource {
        temporary,
        store,
        bytes,
        path,
    })
}

#[test]
fn orphan_reuse_and_corrupt_path_rejection() -> TestResult {
    // Reuse valid orphan after post-publication failure
    let mut reuse = orphaned_source()?;
    let receipt = reuse
        .store
        .ingest("retry-source.pcap", Cursor::new(&reuse.bytes))?;
    assert_eq!(
        receipt.source_id,
        format!("sha256:{}", sha256(&reuse.bytes))
    );
    assert_eq!(reuse.store.inventory()?.sources, 1);
    assert!(reuse.store.packet(&receipt.source_id, 1)?.flow.is_some());
    assert_eq!(
        reuse.store.frame(&receipt.source_id, 1)?.bytes(),
        frames::tcp(false, 1, 0x18, b"payload")?.bytes()
    );
    assert_eq!(std::fs::read(&reuse.path)?, reuse.bytes);
    reuse.store.verify_sources()?;

    // Corrupt occupied orphan path fails without overwriting
    let mut bad = orphaned_source()?;
    let mut corrupt = bad.bytes.clone();
    *corrupt.get_mut(0).ok_or("empty source fixture")? ^= 0xff;
    std::fs::write(&bad.path, &corrupt)?;
    assert!(
        bad.store
            .ingest("retry-source.pcap", Cursor::new(&bad.bytes))
            .is_err()
    );
    assert_eq!(std::fs::read(&bad.path)?, corrupt);
    assert_eq!(bad.store.inventory()?.sources, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn retry_symlink_without_touching_target() -> TestResult {
    let mut fixture = orphaned_source()?;
    let protected = fixture.temporary.path().join("protected-evidence.bin");
    std::fs::write(&protected, b"protected evidence")?;
    std::fs::remove_file(&fixture.path)?;
    std::os::unix::fs::symlink(&protected, &fixture.path)?;

    assert!(
        fixture
            .store
            .ingest("retry-source.pcap", Cursor::new(&fixture.bytes))
            .is_err()
    );
    assert!(
        std::fs::symlink_metadata(&fixture.path)?
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&protected)?, b"protected evidence");
    assert_eq!(fixture.store.inventory()?.sources, 0);
    Ok(())
}

#[test]
fn deep_verification_packet_index_mismatch() -> TestResult {
    let bytes = support::capture(&[
        frames::tcp(false, 1, 0x18, b"payload")?,
        frames::tcp_ports(false, (41_000, 8_000), 1, 0x18, b"other")?,
    ])?;
    for statement in [
        "UPDATE packets SET offset=offset+1 WHERE number=1",
        "UPDATE packets SET length=length-1 WHERE number=1",
        "UPDATE packets SET original_length=original_length+1 WHERE number=1",
        "UPDATE packets SET ticks=X'0000000000000001' WHERE number=1",
        "UPDATE packets SET framing_offset=framing_offset+1 WHERE number=1",
        "UPDATE packets SET format=format+1 WHERE number=1",
        "UPDATE packets SET sha256=zeroblob(32) WHERE number=1",
        "UPDATE packets SET flow=NULL WHERE number=1",
        "UPDATE packets SET payload_length=payload_length+1 WHERE number=1",
        "UPDATE packets SET direction=1-direction WHERE number=1",
        "UPDATE packets SET flow=(SELECT MAX(id) FROM flows) WHERE number=1",
    ] {
        let tmp = tempfile::tempdir()?;
        let mut store = Store::create(tmp.path(), Options::default())?;
        store.ingest("packet-metadata.pcap", Cursor::new(&bytes))?;
        let conn = Connection::open(tmp.path().join("index.sqlite"))?;
        assert_eq!(conn.execute(statement, [])?, 1);
        assert!(store.verify_sources().is_err(), "accepted: {statement}");
    }

    // Tampered context JSON fails verification
    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    store.ingest("context-metadata.pcap", Cursor::new(&bytes))?;
    let conn = Connection::open(tmp.path().join("index.sqlite"))?;
    let (id, text): (i64, String) =
        conn.query_row("SELECT id,value FROM contexts LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let mut ctx: serde_json::Value = serde_json::from_str(&text)?;
    *ctx.get_mut("direction")
        .ok_or("indexed context lacks direction")? = serde_json::Value::from(2);
    conn.execute(
        "UPDATE contexts SET value=?1 WHERE id=?2",
        params![ctx.to_string(), id],
    )?;
    assert!(store.verify_sources().is_err());
    Ok(())
}

#[test]
fn deep_verification_packet_indexes_rehashed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    let frame = frames::tcp(false, 1, 0x18, b"payload")?;
    let mut bytes = support::capture(std::slice::from_ref(&frame))?;
    let source_hash = sha256(&bytes);
    store.ingest("source-hash.pcap", Cursor::new(bytes.as_slice()))?;

    let mut reader = l2_pcap::CaptureSource::new(Cursor::new(bytes.as_slice()))?;
    let indexed = reader.next_packet()?.ok_or("capture frame missing")?;
    let data_offset = match indexed
        .metadata()
        .locator()
        .ok_or("capture locator missing")?
    {
        l2_capture::CaptureLocator::ClassicPcap { data_offset, .. }
        | l2_capture::CaptureLocator::PcapNg { data_offset, .. } => data_offset,
    };
    let start = usize::try_from(data_offset)?;
    let end = start
        .checked_add(frame.bytes().len())
        .ok_or("capture range overflow")?;
    let slice = bytes
        .get_mut(start..end)
        .ok_or("capture frame range missing")?;
    *slice.last_mut().ok_or("capture frame is empty")? ^= 1;
    let digest: [u8; 32] = Sha256::digest(&*slice).into();

    std::fs::write(
        tmp.path()
            .join("sources")
            .join(format!("{source_hash}.pcap")),
        &bytes,
    )?;
    let conn = Connection::open(tmp.path().join("index.sqlite"))?;
    assert_eq!(
        conn.execute(
            "UPDATE packets SET sha256=?1 WHERE number=1",
            [digest.as_slice()]
        )?,
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE shared_facts SET fact_key=?1 WHERE kind='packet_bytes' AND packet=1",
            [digest.as_slice()],
        )?,
        1
    );
    assert!(store.verify_sources().is_err());
    Ok(())
}
