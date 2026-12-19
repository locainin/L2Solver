use super::{Store, TestResult};
use crate::store::Options;
use std::{
    cell::Cell,
    fs,
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
    rc::Rc,
};

const WORKSPACE_LIMIT: u64 = 4 * 1024 * 1024;

fn ingest_budget(
    store: &mut Store,
    reader: impl Read,
    source_limit: u64,
    workspace_limit: u64,
) -> crate::store::Result<crate::store::IngestReceipt> {
    store.ingest_with_workspace_limit(
        "budget.pcap",
        reader,
        source_limit,
        super::super::Directory::sync,
        Some(workspace_limit),
    )
}

struct ObservedReader<'a> {
    bytes: Cursor<&'a [u8]>,
    directory: PathBuf,
    peak: Rc<Cell<u64>>,
    read: Rc<Cell<u64>>,
}

impl<'a> ObservedReader<'a> {
    fn new(directory: &Path, bytes: &'a [u8], peak: &Rc<Cell<u64>>, read: &Rc<Cell<u64>>) -> Self {
        Self {
            bytes: Cursor::new(bytes),
            directory: directory.to_path_buf(),
            peak: Rc::clone(peak),
            read: Rc::clone(read),
        }
    }
}

impl Read for ObservedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut total = 0_u64;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_file() {
                total += entry.metadata()?.len();
            } else if kind.is_dir() {
                for child in fs::read_dir(entry.path())? {
                    total += child?.metadata()?.len();
                }
            }
        }
        // Named file samples are a lower bound on the live workspace
        self.peak.set(self.peak.get().max(total));
        let len = buffer.len().min(4096);
        let amount = self.bytes.read(buffer.split_at_mut(len).0)?;
        self.read
            .set(self.read.get() + u64::try_from(amount).map_err(io::Error::other)?);
        Ok(amount)
    }
}

fn capture_with_payload(count: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&65_535_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    for number in 0..count {
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&number.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(payload);
    }
    bytes
}

fn capture(count: u32) -> Vec<u8> {
    capture_with_payload(count, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0xff, 0xff])
}

#[test]
fn index_and_source_growth_rollback() -> TestResult {
    // Index growth rolls back and subsequent small ingest still succeeds
    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    let original = store.ingest("original.pcap", Cursor::new(capture(1)))?;
    let big_index = capture(40_000);
    let (peak, read) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let err = ingest_budget(
        &mut store,
        ObservedReader::new(tmp.path(), &big_index, &peak, &read),
        u64::try_from(big_index.len())?,
        WORKSPACE_LIMIT,
    )
    .err()
    .ok_or("oversized index succeeded")?;
    assert!(err.to_string().contains("full"), "unexpected error: {err}");
    assert!(read.get() > 4096 && peak.get() <= WORKSPACE_LIMIT);
    assert_eq!(
        (store.inventory()?.sources, store.inventory()?.packets),
        (1, 1)
    );
    assert_eq!(fs::read_dir(tmp.path().join("sources"))?.count(), 1);
    assert_eq!(store.frame(&original.source_id, 1)?.bytes().len(), 14);
    store.verify_sources()?;
    assert!(!tmp.path().join("index.sqlite-journal").exists());

    let short = capture(2);
    let receipt = ingest_budget(
        &mut store,
        Cursor::new(&short),
        u64::try_from(short.len())?,
        WORKSPACE_LIMIT,
    )?;
    assert_eq!((receipt.packets, store.inventory()?.sources), (2, 2));
    store.verify_sources()?;

    // Source growth rolls back cleanly
    let tmp2 = tempfile::tempdir()?;
    let mut s2 = Store::create(tmp2.path(), Options::default())?;
    let wide = capture_with_payload(64, &vec![0xff; 65_535]);
    let (peak2, read2) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let err2 = ingest_budget(
        &mut s2,
        ObservedReader::new(tmp2.path(), &wide, &peak2, &read2),
        u64::try_from(wide.len())?,
        WORKSPACE_LIMIT,
    )
    .err()
    .ok_or("oversized source succeeded")?;
    assert!(
        err2.to_string().contains("workspace"),
        "unexpected error: {err2}"
    );
    assert!(read2.get() > 4096 && peak2.get() <= WORKSPACE_LIMIT);
    assert_eq!(s2.inventory()?.sources, 0);
    assert_eq!(fs::read_dir(tmp2.path().join("sources"))?.count(), 0);
    assert!(!tmp2.path().join("index.sqlite-journal").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn existing_index_headroom() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    store.ingest("original.pcap", Cursor::new(capture(3_000)))?;
    let short = capture(1);
    let receipt = ingest_budget(
        &mut store,
        Cursor::new(&short),
        u64::try_from(short.len())?,
        WORKSPACE_LIMIT,
    )?;
    assert_eq!((receipt.packets, store.inventory()?.sources), (1, 2));
    store.verify_sources()?;
    Ok(())
}

#[test]
fn orphan_headroom_and_wal_rejection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    let orphan = tmp.path().join("sources").join("orphan.pcap");
    // Absolute ceilings charge logical length even when the orphan is sparse
    fs::File::create_new(&orphan)?.set_len(4_100_000)?;
    let short = capture(1);
    assert!(ingest_budget(&mut store, short.as_slice(), u64::MAX, 1).is_err());
    let err = ingest_budget(
        &mut store,
        Cursor::new(&short),
        u64::try_from(short.len())?,
        WORKSPACE_LIMIT,
    )
    .err()
    .ok_or("existing orphan exceeded workspace budget")?;
    assert!(
        err.to_string().contains("workspace"),
        "unexpected error: {err}"
    );
    assert_eq!(
        (fs::metadata(orphan)?.len(), store.inventory()?.sources),
        (4_100_000, 0)
    );

    // Rejects WAL journal mode
    let tmp2 = tempfile::tempdir()?;
    let mut s2 = Store::create(tmp2.path(), Options::default())?;
    let mode: String = s2
        .connection
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    assert_eq!(mode, "wal");
    let err = s2
        .ingest("wal.pcap", Cursor::new(capture(1)))
        .err()
        .ok_or("WAL ingest succeeded")?;
    assert!(
        err.to_string().contains("journal"),
        "unexpected error: {err}"
    );
    assert_eq!(s2.inventory()?.sources, 0);
    assert_eq!(fs::read_dir(tmp2.path().join("sources"))?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn uncapped_ingest_skips_source_listing() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(tmp.path(), Options::default())?;
    store.ingest("first.pcap", Cursor::new(capture(1)))?;

    // Allow publication by name while denying directory enumeration
    let sources = tmp.path().join("sources");
    let permissions = fs::metadata(&sources)?.permissions();
    fs::set_permissions(&sources, fs::Permissions::from_mode(0o300))?;
    let second = store.ingest("second.pcap", Cursor::new(capture(2)));
    fs::set_permissions(&sources, permissions)?;
    assert_eq!(second?.packets, 2);
    assert_eq!(store.inventory()?.sources, 2);
    store.verify_sources()?;
    Ok(())
}

#[test]
fn workspace_capacity_extremes() -> TestResult {
    use super::super::Workspace;

    let tmp = tempfile::tempdir()?;
    let store = Store::create(tmp.path(), Options::default())?;
    let connection = &store.connection;
    // Without free space even the current database cannot reserve its journals
    assert!(Workspace::new(connection, 0, u64::MAX).is_err());
    Workspace::new(connection, u64::MAX, u64::MAX)?;
    // A nearly exhausted absolute limit must still constrain abundant free space
    assert!(Workspace::new(connection, u64::MAX, 1).is_err());
    Ok(())
}
