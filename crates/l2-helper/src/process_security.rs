//! Shared Linux helper process hardening and executable-pinning primitives

use nix::{
    dir::Dir,
    fcntl::{AT_FDCWD, OFlag, openat},
    sys::{
        socket::{SockType, getsockopt, sockopt},
        stat::Mode,
    },
    unistd::{close, geteuid, getgid, getppid, getresgid, getresuid, getuid},
};
use rustix::{
    process,
    thread::{self, CapabilitySet, CapabilitySets},
};
use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path},
};

const STICKY_BIT: u32 = 0o1000;
const GROUP_WORLD_WRITE: u32 = 0o0022;
const UNTRUSTED_EXEC_BITS: u32 = 0o6022;

/// Verified parent peer identity on an inherited helper socket
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentPeer {
    /// Parent process identifier confirmed against `SO_PEERCRED`
    pub pid: u32,
    /// Parent real user identifier confirmed against `SO_PEERCRED`
    pub uid: u32,
}

fn untrusted_executable() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted helper executable",
    )
}

fn open_path_nofollow(dir: impl AsFd, entry: &OsStr) -> io::Result<File> {
    let fd = openat(
        dir,
        entry,
        OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

fn is_trusted_ancestor(metadata: &Metadata) -> bool {
    if !metadata.is_dir() {
        return false;
    }
    let mode = metadata.mode();
    // Allow root-owned sticky system directories such as /tmp (which map to overflowuid inside userns)
    mode & GROUP_WORLD_WRITE == 0 || (mode & STICKY_BIT) != 0
}

fn is_trusted_parent(metadata: &Metadata, euid: u32) -> bool {
    metadata.is_dir()
        && metadata.mode() & GROUP_WORLD_WRITE == 0
        && (metadata.uid() == 0 || metadata.uid() == euid)
}

fn is_trusted_regular_executable(metadata: &Metadata, euid: u32) -> bool {
    metadata.is_file()
        && metadata.mode() & UNTRUSTED_EXEC_BITS == 0
        && (metadata.uid() == 0 || metadata.uid() == euid)
}

/// Pin a helper executable inode with `O_PATH | O_NOFOLLOW` and verify ownership and permissions
///
/// Walks every component without following symlinks, rejects parent traversal (`..`), untrusted
/// or writable intermediate directories, non-regular files, setuid/setgid binaries, group- or
/// world-writable files, and files owned by neither root nor the current effective user
///
/// # Errors
/// Returns an error if opening the path fails or the target or its ancestors fail trust checks
pub fn pin_trusted_executable(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::from_raw_os_error(nix::libc::ENOENT));
    }
    let euid = geteuid().as_raw();
    let mut components = path.components().peekable();
    let start = match components.peek() {
        Some(Component::RootDir) => {
            components.next();
            OsStr::new("/")
        }
        _ => OsStr::new("."),
    };
    let mut current = open_path_nofollow(AT_FDCWD, start)?;
    if !is_trusted_ancestor(&current.metadata()?) {
        return Err(untrusted_executable());
    }

    let mut segments = Vec::new();
    for component in components {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => segments.push(segment),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(untrusted_executable());
            }
        }
    }
    let Some((final_name, parents)) = segments.split_last() else {
        return Err(untrusted_executable());
    };

    for segment in parents {
        // Open each ancestor without following symlinks so intermediate swaps cannot redirect lookup
        let next = open_path_nofollow(&current, segment)?;
        if !is_trusted_ancestor(&next.metadata()?) {
            return Err(untrusted_executable());
        }
        current = next;
    }
    // Require strict ownership and non-writable permissions on the immediate containing directory
    if !is_trusted_parent(&current.metadata()?, euid) {
        return Err(untrusted_executable());
    }

    // Open the final inode directly from the verified parent directory
    let file = open_path_nofollow(&current, final_name)?;
    if !is_trusted_regular_executable(&file.metadata()?, euid) {
        return Err(untrusted_executable());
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
    let parent_before = getppid();
    let desired = apply_capability_restriction(keep)?;
    process::set_dumpable_behavior(process::DumpableBehavior::NotDumpable)?;
    // Credential changes can clear the death signal, so arm it after each reduction
    process::set_parent_process_death_signal(Some(process::Signal::KILL))?;
    // Close the standalone race where the parent exits before PR_SET_PDEATHSIG is armed
    if getppid() != parent_before {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "helper parent exited before death signal was armed",
        ));
    }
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

fn check_peer_identity(
    observed_process: i32,
    observed_user: u32,
    observed_group: u32,
    expected_process: i32,
    expected_user: u32,
    expected_group: u32,
) -> io::Result<ParentPeer> {
    if observed_process <= 0
        || observed_process != expected_process
        || observed_user != expected_user
        || observed_group != expected_group
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper launcher identity mismatch",
        ));
    }
    let pid = u32::try_from(expected_process).map_err(io::Error::other)?;
    Ok(ParentPeer {
        pid,
        uid: expected_user,
    })
}

fn check_unprivileged_ids(users: [u32; 3], groups: [u32; 3]) -> io::Result<()> {
    let [real_user, effective_user, saved_user] = users;
    let [real_group, effective_group, saved_group] = groups;
    if real_user != effective_user
        || real_user != saved_user
        || real_group != effective_group
        || real_group != saved_group
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper process has mismatched real, effective, or saved identifiers",
        ));
    }
    Ok(())
}

/// Verify that `socket` is connected to the current parent process with matching real UID and GID
///
/// Optionally requires `SockType::SeqPacket` and matching real, effective, and saved UID/GID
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
    let gid = getgid().as_raw();
    let verified = check_peer_identity(peer.pid(), peer.uid(), peer.gid(), parent, uid, gid)?;
    if require_unprivileged_ids {
        let uids = getresuid()?;
        let gids = getresgid()?;
        check_unprivileged_ids(
            [
                uids.real.as_raw(),
                uids.effective.as_raw(),
                uids.saved.as_raw(),
            ],
            [
                gids.real.as_raw(),
                gids.effective.as_raw(),
                gids.saved.as_raw(),
            ],
        )?;
    }
    Ok(verified)
}

fn invalid_fd_entry() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid descriptor entry in /proc/thread-self/fd",
    )
}

#[cfg(test)]
#[path = "../tests/process_security/cases.rs"]
mod tests;
