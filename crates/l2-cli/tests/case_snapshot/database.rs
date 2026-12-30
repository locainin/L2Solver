//! The receipt covers exactly one database and no out-of-band payloads

use super::{
    Case, CaseSnapshotLimits, MemoryBudget, Result, read_workspace_checkpoint, write_checkpoint,
};
use crate::case_snapshot::with_cancellation;

#[cfg(target_os = "linux")]
#[test]
fn pinned_publication_directory_round_trips_database() -> Result<()> {
    use std::{fs::File, os::fd::AsRawFd, path::PathBuf};

    let staging = tempfile::tempdir()?;
    let pin = File::open(staging.path())?;
    let parent = PathBuf::from(format!("/proc/thread-self/fd/{}/.", pin.as_raw_fd()));
    let mut case = Case::new();
    case.add_bytes_node("fixture", b"verified", Vec::new(), serde_json::json!({}))?;
    let mut bytes = Vec::new();
    let limits = CaseSnapshotLimits::new(32 << 20, 32 << 20);
    let size = with_cancellation(None, |cancel| {
        write_checkpoint(&parent, &mut bytes, &case, limits, None, cancel)
    })?;
    let restored = read_workspace_checkpoint(
        &parent,
        &mut bytes.as_slice(),
        &mut std::io::empty(),
        size,
        limits,
        None,
    )?;
    assert_eq!(restored, case);
    drop(restored);
    assert_eq!(staging.path().read_dir()?.count(), 0);
    Ok(())
}

#[test]
fn exact_database_limit_and_rejected_streams() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let mut case = Case::new();
    case.add_bytes_node("fixture", b"evidence", Vec::new(), serde_json::json!({}))?;
    let budget = MemoryBudget::new(32 << 20);
    let limit = |bytes| CaseSnapshotLimits::new(bytes, 32 << 20);
    let encode = |ceiling| {
        let mut bytes = Vec::new();
        let size = with_cancellation(None, |cancel| {
            write_checkpoint(
                staging.path(),
                &mut bytes,
                &case,
                limit(ceiling),
                Some(&budget),
                cancel,
            )
        })?;
        Ok::<_, Box<dyn std::error::Error>>((size, bytes))
    };
    let (size, original) = encode(32 << 20)?;
    let (exact, bytes) = encode(size)?;
    assert_eq!(exact, size);
    assert_eq!(original, bytes);
    let reason = encode(size - 1)
        .err()
        .ok_or("oversized checkpoint was accepted")?
        .to_string();
    assert!(reason.contains(&format!("{size} bytes")));
    assert!(reason.contains(&format!("{} bytes", size - 1)));
    let read = |mut data: &[u8], mut pack: &[u8], declared, ceiling| {
        read_workspace_checkpoint(
            staging.path(),
            &mut data,
            &mut pack,
            declared,
            limit(ceiling),
            Some(&budget),
        )
    };
    assert_eq!(read(&bytes, &[], size, size)?.to_json()?, case.to_json()?);
    assert!(read(&bytes, &[], size, size - 1).is_err());
    assert!(read(&bytes, b"x", size, size).is_err());
    assert!(read(&bytes, &[], size - 1, size).is_err());
    assert!(read(&bytes, &[], size + 1, size + 1).is_err());
    assert_eq!(staging.path().read_dir()?.count(), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pinned_scratch_rejects_replaced_database() -> Result<()> {
    use std::{fs::File, os::fd::AsRawFd, path::PathBuf};

    let staging = tempfile::tempdir()?;
    let pin = File::open(staging.path())?;
    let parent = PathBuf::from(format!("/proc/thread-self/fd/{}/.", pin.as_raw_fd()));
    let scratch = super::private_directory(&parent)?;
    let original = File::create_new(scratch.path().join(super::NAME))?;
    let result = super::access_scratch(&scratch, Some(&original), |directory| {
        std::fs::rename(directory.join(super::NAME), directory.join("old.sqlite"))?;
        File::create_new(directory.join(super::NAME))?;
        Ok(())
    });
    let Err(error) = result else {
        return Err("accepted replacement database".into());
    };
    assert!(error.to_string().contains("checkpoint file changed"));
    Ok(())
}
