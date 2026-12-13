//! OpenSSL handles signing keys. Only a snapshot of the checked manifest is signed
use super::{Result, input};
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;

fn command(key: &Path) -> Result<Command> {
    // An absolute filename prevents OpenSSL from interpreting a key as a URI
    input::regular_no_follow(key)?;
    let mut command = Command::new("openssl");
    command
        .args(["pkeyutl", "-rawin", "-inkey"])
        .arg(key.canonicalize()?)
        .args(["-passin", "pass:"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

fn snapshot(bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(bytes)?;
    Ok(file)
}

pub(super) fn sign(directory: &Path, bytes: &[u8], key: &Path, signature: &Path) -> Result<()> {
    let parent = signature
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.canonicalize()? == directory.canonicalize()? {
        return Err("detached signature must be outside the bundle".into());
    }
    let manifest = snapshot(bytes)?;
    let result = command(key)?
        .args(["-sign", "-in"])
        .arg(manifest.path())
        .output()?;
    if !result.status.success() || result.stdout.is_empty() {
        return Err("OpenSSL signing failed".into());
    }
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(&result.stdout)?;
    file.persist_noclobber(signature)?;
    Ok(())
}

pub(super) fn verify(bytes: &[u8], key: &Path, signature: &Path) -> Result<()> {
    const MAX_SIGNATURE: u64 = 16384;
    let mut data = Vec::new();
    input::regular_no_follow(signature)?
        .take(MAX_SIGNATURE + 1)
        .read_to_end(&mut data)?;
    if data.is_empty() || data.len() as u64 > MAX_SIGNATURE {
        return Err("invalid signature size".into());
    }
    let detached = snapshot(&data)?;
    let manifest = snapshot(bytes)?;
    let status = command(key)?
        .args(["-verify", "-pubin", "-sigfile"])
        .arg(detached.path())
        .arg("-in")
        .arg(manifest.path())
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("OpenSSL signature verification failed".into());
    }
    Ok(())
}
