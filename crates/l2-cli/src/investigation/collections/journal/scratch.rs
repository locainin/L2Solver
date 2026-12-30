//! A durable job owns one disposable capture index. Never search the output
//! parent for name prefixes or use an arbitrary path supplied by a receipt

use super::{Result, Workspace, files};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

#[derive(Default, serde::Serialize)]
pub(in crate::investigation::collections) struct Inventory {
    present: bool,
    path: Option<String>,
    pub(in crate::investigation::collections) bytes: u64,
    pub(in crate::investigation::collections) removed: bool,
}

const ATTEMPT: &str = ".collection-attempt";
const MARKER: &str = "owner.json";

#[cfg(target_os = "linux")]
fn identity(job: &File, attempt: &File) -> Result<Value> {
    use std::os::unix::fs::MetadataExt;
    let parent = job.metadata()?;
    let child = attempt.metadata()?;
    if child.dev() != parent.dev() {
        return Err("collection scratch filesystem changed".into());
    }
    Ok(
        json!({"format":"collection_scratch_v1", "workspace":[parent.dev(),parent.ino()],
        "attempt":[child.dev(),child.ino()]}),
    )
}

#[cfg(not(target_os = "linux"))]
fn identity(_: &File, _: &File) -> Result<Value> {
    Err("private collection scratch requires Linux".into())
}

impl Workspace {
    pub(in crate::investigation::collections) fn start_scratch(&self) -> Result<PathBuf> {
        self.check()?;
        let path = self.path.join(ATTEMPT);
        // Install the ownership receipt before the first capture byte can land
        crate::publish::create_directory(&path, |stage| {
            let marker = identity(&self.lock, &File::open(stage)?)?;
            serde_json::to_writer(File::create_new(stage.join(MARKER))?, &marker)?;
            Ok(())
        })?;
        self.check()?;
        Ok(path)
    }

    pub(in crate::investigation::collections) fn scratch(&self, remove: bool) -> Result<Inventory> {
        self.check()?;
        let path = self.path.join(ATTEMPT);
        if let Err(error) = fs::symlink_metadata(&path) {
            if error.kind() == ErrorKind::NotFound {
                return Ok(Inventory::default());
            }
            return Err(error.into());
        }
        let held = files::lock(&path)?;
        let marker = crate::input::regular_no_follow(&path.join(MARKER))?;
        if marker.metadata()?.len() > 1024 {
            return Err("collection scratch ownership receipt is oversized".into());
        }
        let owner: Value = serde_json::from_reader(marker.take(1024))?;
        if owner != identity(&self.lock, &held)? {
            return Err("collection scratch ownership changed, retaining directory".into());
        }
        let bytes = contents(&path, 0, mount_id(&self.path)?)?;
        if remove {
            self.check()?;
            files::verify_directory(&path, &held)?;
            // Keep the receipt readable until the last byte of private data is gone
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                if entry.file_name() == MARKER {
                    continue;
                }
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
            held.sync_all()?;
            fs::remove_file(path.join(MARKER))?;
            fs::remove_dir(&path)?;
            self.lock.sync_all()?;
        }
        Ok(Inventory {
            present: true,
            path: Some(path.to_string_lossy().into_owned()),
            bytes,
            removed: remove,
        })
    }
}

#[cfg(target_os = "linux")]
fn mount_id(path: &Path) -> Result<u64> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let stat = statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err("cannot establish collection scratch mount".into());
    }
    Ok(stat.stx_mnt_id)
}

#[cfg(not(target_os = "linux"))]
fn mount_id(_: &Path) -> Result<u64> {
    Err("private collection scratch requires Linux".into())
}

fn contents(path: &Path, depth: u8, mount: u64) -> Result<u64> {
    if depth > 16 || mount_id(path)? != mount {
        return Err("unexpected collection scratch depth or mount".into());
    }
    let mut bytes = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if depth == 0 && entry.file_name() == MARKER {
            continue;
        }
        let meta = entry.metadata()?;
        let size = if meta.is_file() {
            meta.len()
        } else if meta.is_dir() {
            contents(&entry.path(), depth + 1, mount)?
        } else {
            return Err("unexpected collection scratch entry, retaining directory".into());
        };
        bytes = bytes
            .checked_add(size)
            .ok_or("scratch inventory overflow")?;
    }
    Ok(bytes)
}
