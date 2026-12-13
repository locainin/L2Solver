use super::{TestResult, frames, pcapng_single, source_pcap_path, temp_store};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, TimestampResolution, TimestampSource,
};
use l2_workbench::{sha256, storage::SparseWriter};
use std::{
    error::Error,
    fs,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
};

struct ShortReads<R>(R);

impl<R: Read> Read for ShortReads<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let len = bytes.len().min(8192);
        self.0.read(bytes.split_at_mut(len).0)
    }
}

fn padded_capture() -> Result<Vec<u8>, Box<dyn Error>> {
    let base = frames::tcp(false, 100, 2, b"sparse capture")?;
    let meta = base.metadata();
    let ts = CaptureTimestamp::new(
        1,
        TimestampResolution::MICROSECOND,
        0,
        TimestampSource::Unknown,
    );
    let packet = CapturedFrame::new(
        base.bytes().to_vec(),
        CaptureMetadata::new(
            meta.interface(),
            meta.original_len(),
            None,
            Some(ts),
            meta.direction(),
            meta.vlan(),
            meta.fcs(),
        )
        .with_link_type(meta.link_type()),
    )?;
    let mut bytes = pcapng_single(&packet, None)?;
    let block_len = 512 * 1024_u32;
    let body_len = usize::try_from(block_len)? - 12;
    for _ in 0..8 {
        bytes.extend_from_slice(&0x4000_0bad_u32.to_le_bytes());
        bytes.extend_from_slice(&block_len.to_le_bytes());
        bytes.resize(bytes.len() + body_len, 0);
        bytes.extend_from_slice(&block_len.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(unix)]
fn assert_sparse_if_supported(path: &std::path::Path) -> TestResult {
    use std::os::unix::fs::MetadataExt;
    let mut probe = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent")?)?;
    let len = fs::metadata(path)?.len();
    probe.seek(SeekFrom::Start(len - 1))?;
    probe.write_all(&[1])?;
    if probe.as_file().metadata()?.blocks() * 512 < len / 2 {
        assert!(
            fs::metadata(path)?.blocks() * 512 < len / 2,
            "retained file was not sparse"
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn assert_sparse_if_supported(_path: &std::path::Path) -> TestResult {
    Ok(())
}

#[test]
fn sparse_writer_mixed_dense_and_limits() -> TestResult {
    // Mixed and trailing zeroes
    let mut f1 = tempfile::NamedTempFile::new()?;
    let mut mixed = vec![0; 2 * 1024 * 1024];
    *mixed.first_mut().ok_or("missing first byte")? = 17;
    *mixed.last_mut().ok_or("missing last byte")? = 29;
    let trailing = vec![0; 128 * 1024];
    let mut expected = mixed.clone();
    expected.extend_from_slice(&trailing);
    let mut w1 = SparseWriter::new(f1.as_file_mut(), u64::try_from(expected.len())?)?;
    w1.write_all(&mixed)?;
    w1.write_all(&trailing)?;
    assert_eq!(w1.finish()?, u64::try_from(expected.len())?);
    assert_eq!(
        fs::metadata(f1.path())?.len(),
        u64::try_from(expected.len())?
    );
    assert_eq!(fs::read(f1.path())?, expected);
    assert_sparse_if_supported(f1.path())?;

    // Dense bytes
    let mut f2 = tempfile::NamedTempFile::new()?;
    let dense = vec![0x5a; 256 * 1024];
    let mut w2 = SparseWriter::new(f2.as_file_mut(), u64::try_from(dense.len())?)?;
    w2.write_all(&dense)?;
    assert_eq!(w2.finish()?, u64::try_from(dense.len())?);
    assert_eq!(fs::read(f2.path())?, dense);

    // Byte limit before write and zero limit
    let mut f3 = tempfile::NamedTempFile::new()?;
    let p3 = f3.path().to_owned();
    let mut w3 = SparseWriter::new(f3.as_file_mut(), 5)?;
    w3.write_all(b"abc")?;
    let err = w3
        .write_all(b"def")
        .err()
        .ok_or("oversized dense chunk accepted")?;
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(w3.write_all(&[0; 3]).is_err());
    assert_eq!(fs::read(&p3)?, b"abc");
    w3.write_all(b"de")?;
    assert_eq!(w3.finish()?, 5);
    assert_eq!(fs::read(p3)?, b"abcde");

    let mut f4 = tempfile::NamedTempFile::new()?;
    let mut w4 = SparseWriter::new(f4.as_file_mut(), 0)?;
    w4.write_all(&[])?;
    assert!(w4.write_all(&[0]).is_err());
    assert_eq!(w4.finish()?, 0);
    assert_eq!(fs::metadata(f4.path())?.len(), 0);
    Ok(())
}

#[test]
fn sparse_writer_rejects_existing_offset_and_append() -> TestResult {
    let mut existing = tempfile::NamedTempFile::new()?;
    existing.write_all(b"evidence")?;
    existing.rewind()?;
    assert!(SparseWriter::new(existing.as_file_mut(), 100).is_err());
    assert_eq!(fs::read(existing.path())?, b"evidence");

    let mut shifted = tempfile::NamedTempFile::new()?;
    shifted.seek(SeekFrom::Start(1))?;
    assert!(SparseWriter::new(shifted.as_file_mut(), 100).is_err());
    assert_eq!(fs::metadata(shifted.path())?.len(), 0);

    #[cfg(unix)]
    {
        let tmp = tempfile::NamedTempFile::new()?;
        let mut append = fs::OpenOptions::new().append(true).open(tmp.path())?;
        assert!(SparseWriter::new(&mut append, 100).is_err());
    }
    Ok(())
}

#[test]
fn sparse_capture_retention_and_limit_rollback() -> TestResult {
    let bytes = padded_capture()?;
    let len = u64::try_from(bytes.len())?;

    let (tmp1, mut s1) = temp_store()?;
    let receipt = s1.ingest_with_limit("sparse.pcapng", Cursor::new(&bytes), len)?;
    assert_eq!((receipt.bytes, receipt.packets), (len, 1));
    assert_eq!(receipt.source_id, format!("sha256:{}", sha256(&bytes)));
    let retained = source_pcap_path(tmp1.path(), &receipt.source_id)?;
    assert_eq!(fs::read(&retained)?, bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&retained)?.permissions().mode() & 0o077, 0);
    }
    assert_sparse_if_supported(&retained)?;
    s1.verify_sources()?;

    let (tmp2, mut s2) = temp_store()?;
    let err = s2
        .ingest_with_limit("limited.pcapng", ShortReads(Cursor::new(&bytes)), len - 1)
        .err()
        .ok_or("capture above limit accepted")?;
    assert!(err.to_string().contains("storage byte limit"), "{err}");
    assert_eq!((s2.inventory()?.sources, s2.inventory()?.packets), (0, 0));
    assert_eq!(fs::read_dir(tmp2.path().join("sources"))?.count(), 0);

    let retry = s2.ingest_with_limit("retry.pcapng", ShortReads(Cursor::new(&bytes)), len)?;
    assert_eq!((retry.bytes, s2.inventory()?.packets), (len, 1));
    s2.verify_sources()?;
    Ok(())
}
