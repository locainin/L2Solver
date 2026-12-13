//! Shared Linux helper process hardening and executable-pinning primitives

use nix::{
    dir::Dir,
    fcntl::OFlag,
    sys::{
        socket::{SockType, getsockopt, sockopt},
        stat::Mode,
    },
    unistd::{close, getegid, geteuid, getgid, getppid, getuid},
};
use rustix::{
    process,
    thread::{self, CapabilitySet, CapabilitySets},
};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

/// Verified parent peer identity on an inherited helper socket
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentPeer {
    /// Parent process identifier confirmed against `SO_PEERCRED`
    pub pid: u32,
    /// Parent real user identifier confirmed against `SO_PEERCRED`
    pub uid: u32,
}

/// Pin a helper executable inode with `O_PATH | O_NOFOLLOW` and verify ownership and permissions
///
/// Rejects symlinks, non-regular files, setuid/setgid binaries, group- or world-writable files,
/// and files owned by neither root nor the current effective user
///
/// # Errors
/// Returns an error if opening the path fails or the target fails trust checks
pub fn pin_trusted_executable(path: &Path) -> io::Result<File> {
    // Open the inode directly so a concurrent rename cannot swap the worker binary
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.mode() & 0o6022 != 0
        || (metadata.uid() != 0 && metadata.uid() != geteuid().as_raw())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted helper executable",
        ));
    }
    Ok(file)
}

/// Narrow effective and permitted capabilities to `keep` and clear inheritable capabilities
#[must_use]
pub const fn narrow_capabilities(existing: CapabilitySets, keep: CapabilitySet) -> CapabilitySets {
    CapabilitySets {
        effective: existing.effective.intersection(keep),
        permitted: existing.permitted.intersection(keep),
        inheritable: CapabilitySet::empty(),
    }
}

/// Confirm that thread capabilities match `expected` and `no_new_privs` is enabled
///
/// # Errors
/// Returns an error if querying process state fails or the security state does not match
pub fn confirm_capabilities(expected: CapabilitySets) -> io::Result<()> {
    if thread::capabilities(None)? != expected || !thread::no_new_privs()? {
        return Err(io::Error::other(
            "worker capability reduction was not confirmed",
        ));
    }
    Ok(())
}

fn apply_capability_restriction(keep: CapabilitySet) -> io::Result<CapabilitySets> {
    // No later executable may gain new authority from file capabilities
    thread::set_no_new_privs(true)?;
    let desired = narrow_capabilities(thread::capabilities(None)?, keep);
    thread::set_capabilities(None, desired)?;
    confirm_capabilities(desired)?;
    Ok(desired)
}

/// Enable `no_new_privs`, narrow thread capabilities to `keep`, and confirm the result
///
/// # Errors
/// Returns an error if setting or confirming privilege restrictions fails
pub fn restrict_capabilities(keep: CapabilitySet) -> io::Result<()> {
    apply_capability_restriction(keep)?;
    Ok(())
}

/// Restrict worker capabilities, disable core dumps, arm `PR_SET_PDEATHSIG`, and re-confirm state
///
/// # Errors
/// Returns an error if any capability reduction or process hardening step fails
pub fn restrict_worker_process(keep: CapabilitySet) -> io::Result<()> {
    let desired = apply_capability_restriction(keep)?;
    process::set_dumpable_behavior(process::DumpableBehavior::NotDumpable)?;
    // Credential changes can clear the death signal, so arm it after each reduction
    process::set_parent_process_death_signal(Some(process::Signal::KILL))?;
    confirm_capabilities(desired)
}

/// Drop all effective, permitted, and inheritable capabilities and confirm the result
///
/// # Errors
/// Returns an error if clearing or confirming capabilities fails
pub fn drop_all_capabilities() -> io::Result<()> {
    restrict_capabilities(CapabilitySet::empty())
}

/// Close every file descriptor above `stderr` except the `/proc/thread-self/fd` scan descriptor
///
/// Call only from a single-threaded helper before opening session resources
///
/// # Errors
/// Returns an error if reading `/proc/thread-self/fd` or closing a descriptor fails
pub fn close_inherited_fds() -> io::Result<()> {
    let mut directory = Dir::open(
        "/proc/thread-self/fd",
        OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let scan = directory.as_raw_fd();
    for entry in directory.iter() {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(|_| invalid_fd_entry())?;
        if matches!(name, "." | "..") {
            continue;
        }
        let fd = name.parse::<i32>().map_err(|_| invalid_fd_entry())?;
        if fd > 2 && fd != scan {
            close(fd)?;
        }
    }
    Ok(())
}

/// Verify that `socket` is connected to the current parent process with matching real UID
///
/// Optionally requires `SockType::SeqPacket` and matching real/effective UID and GID
///
/// # Errors
/// Returns an error if querying socket options fails or any identity check fails
pub fn verify_parent_peer(
    socket: &impl AsFd,
    require_seqpacket: bool,
    require_unprivileged_ids: bool,
) -> io::Result<ParentPeer> {
    let peer = getsockopt(socket, sockopt::PeerCredentials)?;
    if require_seqpacket && getsockopt(socket, sockopt::SockType)? != SockType::SeqPacket {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper socket is not seqpacket",
        ));
    }
    let parent = getppid().as_raw();
    let uid = getuid().as_raw();
    if peer.pid() <= 0 || peer.pid() != parent || peer.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper launcher identity mismatch",
        ));
    }
    if require_unprivileged_ids && (getuid() != geteuid() || getgid() != getegid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper process has mismatched real and effective identifiers",
        ));
    }
    let pid = u32::try_from(parent).map_err(io::Error::other)?;
    Ok(ParentPeer { pid, uid })
}

fn invalid_fd_entry() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid descriptor entry in /proc/thread-self/fd",
    )
}
