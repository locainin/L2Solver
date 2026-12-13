use super::{TestResult, capture, frames, source_pcap_path, temp_store};
use std::{
    fs,
    io::{Cursor, Read, Seek, SeekFrom, Write},
};

#[test]
fn retained_descriptor_identity_and_validation() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let bytes = capture(&[frames::tcp(false, 100, 2, b"capture")?])?;
    let receipt = store.ingest("capture.pcap", Cursor::new(&bytes))?;
    let path = source_pcap_path(tmp.path(), &receipt.source_id)?;
    let moved = tmp.path().join("old-source");
    let mut held = store.open_retained_source(&receipt)?;

    // Replacement path cannot redirect an already opened descriptor
    fs::rename(&path, &moved)?;
    fs::write(&path, vec![0; bytes.len()])?;
    let mut observed = Vec::new();
    held.read_to_end(&mut observed)?;
    assert_eq!(observed, bytes);
    assert!(held.write_all(b"x").is_err());

    // Another writer can still modify the inode behind a read-only descriptor
    let mut changed = bytes.clone();
    *changed.first_mut().ok_or("empty capture")? ^= 1;
    fs::write(&moved, &changed)?;
    held.seek(SeekFrom::Start(0))?;
    observed.clear();
    held.read_to_end(&mut observed)?;
    assert_eq!(observed, changed);

    // Rejects invalid receipt and shortened file
    let mut invalid = receipt.clone();
    invalid.packets += 1;
    assert!(store.open_retained_source(&invalid).is_err());
    fs::write(&path, b"short")?;
    assert!(store.open_retained_source(&receipt).is_err());
    Ok(())
}
