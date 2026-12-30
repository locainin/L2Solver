//! Keep resumable state private and separate from the atomically replaced result

use super::Result;
use serde::de::DeserializeOwned;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

const MAX_PLAN_BYTES: u64 = 128 * 1024;

pub fn destination(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or("workspace or output requires a directory name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

pub fn check_paths(root: &Path, capture: &Path, output: &Path) -> Result<()> {
    // A saved absolute path can later resolve somewhere else through a changed parent
    if destination(output)? != output || destination(capture)? != capture {
        return Err("workspace capture or output parent changed".into());
    }
    if !capture.is_absolute()
        || !output.is_absolute()
        || capture.starts_with(root)
        || root.starts_with(output)
        || output.starts_with(root)
        || capture.starts_with(output)
    {
        return Err("workspace, capture and output paths must be disjoint".into());
    }
    Ok(())
}

pub fn lock(path: &Path) -> Result<File> {
    #[cfg(unix)]
    let directory = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| format!("cannot open private workspace: {error}"))?,
        )
    };
    #[cfg(not(unix))]
    let directory = File::open(path)?;
    verify_directory(path, &directory)?;
    directory
        .try_lock()
        .map_err(|error| format!("workspace is already in use or cannot be locked: {error}"))?;
    Ok(directory)
}

pub fn verify_directory(path: &Path, directory: &File) -> Result<()> {
    let named = fs::symlink_metadata(path)?;
    if !named.is_dir() || !directory.metadata()?.is_dir() {
        return Err("workspace must be a directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = directory.metadata()?;
        if named.dev() != held.dev()
            || named.ino() != held.ino()
            || held.mode() & 0o077 != 0
            || held.uid() != rustix::process::geteuid().as_raw()
        {
            return Err("workspace changed identity or is not private to the current user".into());
        }
    }
    Ok(())
}

pub(super) fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let input = crate::input::regular_no_follow(path)
        .map_err(|error| format!("cannot read workspace plan or status: {error}"))?;
    let mut bytes = Vec::new();
    input.take(MAX_PLAN_BYTES + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > MAX_PLAN_BYTES {
        return Err("workspace plan or status exceeds its size limit".into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid workspace plan or status: {error}").into())
}

pub(super) fn manifest_digest(output: &Path) -> Result<String> {
    use l2_workbench::job::cache::SourceIdentity;
    if !fs::symlink_metadata(output)?.is_dir() {
        return Err("workspace output must be a directory".into());
    }
    let SourceIdentity::Sha256(digest) = SourceIdentity::sha256_file(output.join("manifest.json"))?
    else {
        return Err("workspace manifest digest unavailable".into());
    };
    Ok(digest)
}
