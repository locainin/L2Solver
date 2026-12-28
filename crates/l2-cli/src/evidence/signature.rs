//! OpenSSL handles signing keys. Only a snapshot of the checked manifest is signed
use super::{Result, input};
use std::{
    io::{Read, Seek, Write},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const MAX_KEY_BYTES: u64 = 64 * 1024;

fn command(key: &Path) -> Result<Command> {
    // Snapshot the key through the O_NOFOLLOW descriptor so OpenSSL never follows a raced symlink
    // Reserve the entire bounded read so growth never leaves an old allocation behind
    let mut key_bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(MAX_KEY_BYTES + 1)?));
    input::regular_no_follow(key)?
        .take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut key_bytes)?;
    if key_bytes.is_empty() || key_bytes.len() as u64 > MAX_KEY_BYTES {
        return Err("invalid signing key size".into());
    }
    // OpenSSL reads a seekable descriptor without needing a named key snapshot
    #[cfg(target_os = "linux")]
    let mut key_file = std::fs::File::from(rustix::fs::memfd_create(
        "l2solver-key",
        rustix::fs::MemfdFlags::CLOEXEC,
    )?);
    #[cfg(not(target_os = "linux"))]
    let mut key_file = tempfile::tempfile()?;
    key_file.write_all(&key_bytes)?;
    key_file.rewind()?;
    let mut command = Command::new("openssl");
    command
        .args(["pkeyutl", "-rawin", "-inkey"])
        .arg("/dev/stdin")
        .args(["-passin", "pass:"])
        .stdin(Stdio::from(key_file))
        .stderr(Stdio::null());
    Ok(command)
}

fn snapshot(bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(bytes)?;
    Ok(file)
}

pub(super) fn sign(directory: &Path, bytes: &[u8], key: &Path, signature: &Path) -> Result<()> {
    let parent = super::external_parent(directory, signature)?;
    let manifest = snapshot(bytes)?;
    let mut cmd = command(key)?;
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
    let mut cmd = command(key)?;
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
