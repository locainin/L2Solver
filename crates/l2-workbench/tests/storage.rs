use l2_workbench::storage::SparseWriter;
use std::{
    fs,
    io::{self, Seek, SeekFrom, Write},
};
use tempfile::NamedTempFile;

#[test]
fn mixed_write_rejection_preserves_pending_hole() -> io::Result<()> {
    const RUN: usize = 64 * 1024;
    for (first, last) in [(0, 7), (7, 0)] {
        let mut file = NamedTempFile::new()?;
        let path = file.path().to_owned();
        let mut expected = b"start".to_vec();
        expected.extend_from_slice(&[0; 11]);
        let limit = (expected.len() + RUN) as u64;
        let mut writer = SparseWriter::new(file.as_file_mut(), limit)?;
        writer.write_all(b"start")?;
        writer.write_all(&[0; 11])?;

        // The first run fits on its own, but the entire request is one byte over
        let mut request = vec![first; RUN];
        request.push(last);
        let error = writer.write_all(&request).map_err(|e| e.kind());
        assert_eq!(error, Err(io::ErrorKind::InvalidData));
        assert_eq!(fs::read(&path)?, b"start");

        // A distinct retry exposes cursor drift even if the rejected run was a hole
        let retry = vec![42; RUN];
        writer.write_all(&retry)?;
        expected.extend_from_slice(&retry);
        assert_eq!(writer.write(&[])?, 0);
        assert_eq!(writer.finish()?, limit);
        assert_eq!(fs::read(path)?, expected);
    }
    Ok(())
}

#[test]
fn leading_hole_preserves_unaligned_markers() -> io::Result<()> {
    const HOLE: usize = 128 * 1024;
    let mut file = NamedTempFile::new()?;
    let path = file.path().to_owned();
    let mut expected = vec![0; HOLE + 3];
    expected.extend_from_slice(b"first");
    expected.resize(expected.len() + 2 * 64 * 1024 + 1, 0);
    expected.extend_from_slice(b"second");
    let limit = expected.len() as u64 + 13;
    let mut writer = SparseWriter::new(file.as_file_mut(), limit)?;
    // Skip the aligned prefix in one seek, leaving the file empty until the first marker
    let skipped = writer.write(&expected)?;
    assert_eq!(skipped, HOLE);
    assert_eq!(fs::metadata(&path)?.len(), 0);
    writer.write_all(expected.split_at(HOLE).1)?;
    writer.flush()?;
    writer.write_all(&[0; 13])?;
    expected.extend_from_slice(&[0; 13]);
    assert_eq!(writer.finish()?, limit);
    assert_eq!(fs::read(file.path())?, expected);
    Ok(())
}

#[test]
fn offset_rejection_allows_rewind_and_retry() -> io::Result<()> {
    let mut file = NamedTempFile::new()?;
    file.seek(SeekFrom::Start(9))?;
    let error = SparseWriter::new(file.as_file_mut(), 8)
        .err()
        .map(|e| e.kind());
    assert_eq!(error, Some(io::ErrorKind::InvalidInput));
    assert_eq!(file.stream_position()?, 9);
    file.rewind()?;
    let mut writer = SparseWriter::new(file.as_file_mut(), 8)?;
    writer.write_all(&[0; 5])?;
    assert_eq!(writer.finish()?, 5);
    assert_eq!(fs::read(file.path())?, [0; 5]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_only_file_propagates_write_and_finish_errors() -> io::Result<()> {
    let file = NamedTempFile::new()?;
    let mut reader = fs::File::open(file.path())?;
    let mut dense = SparseWriter::new(&mut reader, 1)?;
    assert!(dense.write_all(b"x").is_err());

    // Seeking past EOF works on a read-only descriptor, extending the file does not
    let mut sparse = SparseWriter::new(&mut reader, 1)?;
    sparse.write_all(&[0])?;
    assert!(sparse.finish().is_err());
    assert_eq!(file.as_file().metadata()?.len(), 0);
    Ok(())
}
