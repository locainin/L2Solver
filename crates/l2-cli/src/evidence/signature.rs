//! OpenSSL handles signing keys. Only a snapshot of the checked manifest is signed
use super::{Result, input};
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;

const MAX_KEY_BYTES: u64 = 64 * 1024;

fn command(key: &Path) -> Result<(Command, NamedTempFile)> {
    // Snapshot the key through the O_NOFOLLOW descriptor so OpenSSL never follows a raced symlink
    let mut key_bytes = Vec::new();
    input::regular_no_follow(key)?
        .take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut key_bytes)?;
    if key_bytes.is_empty() || key_bytes.len() as u64 > MAX_KEY_BYTES {
        return Err("invalid signing key size".into());
    }
    let key_file = snapshot(&key_bytes)?;
    let mut command = Command::new("openssl");
    command
        .args(["pkeyutl", "-rawin", "-inkey"])
        .arg(key_file.path())
        .args(["-passin", "pass:"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Ok((command, key_file))
}

fn snapshot(bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(bytes)?;
    Ok(file)
}

pub(super) fn sign(directory: &Path, bytes: &[u8], key: &Path, signature: &Path) -> Result<()> {
    let parent = super::external_parent(directory, signature)?;
    let manifest = snapshot(bytes)?;
    let (mut cmd, _key_file) = command(key)?;
    let result = cmd.args(["-sign", "-in"]).arg(manifest.path()).output()?;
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
    let (mut cmd, _key_file) = command(key)?;
    let status = cmd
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
