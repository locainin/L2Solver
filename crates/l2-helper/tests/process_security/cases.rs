use super::{
    check_peer_identity, check_unprivileged_ids, confirm_capabilities, drop_all_capabilities,
    narrow_capabilities, pin_trusted_executable, restrict_capabilities, restrict_worker_process,
    verify_parent_peer,
};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use rustix::thread::{self, CapabilitySet, CapabilitySets};
use std::{
    fs::{self, Permissions},
    io,
    os::unix::fs::{PermissionsExt, symlink},
    process::{Command, Stdio},
};

const PEER_CHILD_ENV: &str = "L2_HELPER_SECURITY_PEER_CHILD";
const CAPS_CHILD_ENV: &str = "L2_HELPER_SECURITY_CAPS_CHILD";
const WORKER_CHILD_ENV: &str = "L2_HELPER_SECURITY_WORKER_CHILD";

fn current_test_name() -> io::Result<String> {
    std::thread::current()
        .name()
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("test thread has no name"))
}

#[test]
fn narrow_capabilities_keeps_requested_bits_and_clears_inheritable() {
    let existing = CapabilitySets {
        effective: CapabilitySet::NET_RAW | CapabilitySet::NET_ADMIN,
        permitted: CapabilitySet::NET_RAW | CapabilitySet::NET_ADMIN,
        inheritable: CapabilitySet::NET_ADMIN,
    };
    let narrowed = narrow_capabilities(existing, CapabilitySet::NET_RAW);
    assert_eq!(narrowed.effective, CapabilitySet::NET_RAW);
    assert_eq!(narrowed.permitted, CapabilitySet::NET_RAW);
    assert_eq!(narrowed.inheritable, CapabilitySet::empty());

    // Never promote a permitted capability that is not already effective
    let permitted_only = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::NET_RAW,
        inheritable: CapabilitySet::NET_RAW,
    };
    let narrowed_permitted = narrow_capabilities(permitted_only, CapabilitySet::NET_RAW);
    assert_eq!(narrowed_permitted.effective, CapabilitySet::empty());
    assert_eq!(narrowed_permitted.permitted, CapabilitySet::NET_RAW);
    assert_eq!(narrowed_permitted.inheritable, CapabilitySet::empty());

    let cleared = narrow_capabilities(existing, CapabilitySet::empty());
    assert_eq!(cleared.effective, CapabilitySet::empty());
    assert_eq!(cleared.permitted, CapabilitySet::empty());
    assert_eq!(cleared.inheritable, CapabilitySet::empty());
}

#[test]
fn pin_trusted_executable_rejects_untrusted_targets_and_pins_owned_file() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let file = root.path().join("helper");
    let alias = root.path().join("helper-link");

    // Reject directories
    assert_eq!(
        pin_trusted_executable(root.path())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    fs::write(&file, b"original")?;
    fs::set_permissions(&file, Permissions::from_mode(0o755))?;
    symlink(&file, &alias)?;

    // Reject symlinks even when the target itself is trusted
    assert_eq!(
        pin_trusted_executable(&alias)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    // Accept an owned non-writable regular file and keep the original inode pinned
    let pinned = pin_trusted_executable(&file)?;

    // Reject group-writable, world-writable, setuid, and setgid modes
    for mode in [0o775, 0o757, 0o777, 0o4755, 0o2755] {
        fs::set_permissions(&file, Permissions::from_mode(mode))?;
        assert_eq!(
            pin_trusted_executable(&file)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied),
            "mode {mode:#o} should be rejected"
        );
    }

    // Replacing the path must not alter the pinned inode
    fs::remove_file(&file)?;
    fs::write(&file, b"replacement-contents")?;
    assert_eq!(pinned.metadata()?.len(), 8);
    Ok(())
}

#[test]
fn pin_trusted_executable_rejects_untrusted_ancestors_and_traversal() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let real_dir = root.path().join("bin");
    fs::create_dir(&real_dir)?;
    fs::set_permissions(&real_dir, Permissions::from_mode(0o755))?;
    let file = real_dir.join("helper");
    fs::write(&file, b"trusted")?;
    fs::set_permissions(&file, Permissions::from_mode(0o755))?;

    // Baseline in trusted parent succeeds
    let _pinned = pin_trusted_executable(&file)?;

    // Reject parent traversal components
    let traversal = real_dir.join("..").join("bin").join("helper");
    assert_eq!(
        pin_trusted_executable(&traversal)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    // Reject intermediate symlink directories even when both link target and file are trusted
    let dir_link = root.path().join("bin-link");
    symlink(&real_dir, &dir_link)?;
    assert_eq!(
        pin_trusted_executable(&dir_link.join("helper"))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    // Reject non-root group-writable or world-writable parent directories (even with sticky bit)
    for mode in [0o775, 0o757, 0o777, 0o1777] {
        fs::set_permissions(&real_dir, Permissions::from_mode(mode))?;
        assert_eq!(
            pin_trusted_executable(&file)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied),
            "parent dir mode {mode:#o} should be rejected"
        );
    }
    fs::set_permissions(&real_dir, Permissions::from_mode(0o755))?;

    // Missing components still report NotFound
    assert_eq!(
        pin_trusted_executable(&real_dir.join("missing"))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::NotFound)
    );
    Ok(())
}

#[test]
fn check_peer_identity_and_saved_ids_reject_mismatches() {
    assert!(check_peer_identity(42, 1000, 1000, 42, 1000, 1000).is_ok());
    // Reject non-positive PID, mismatched PID, UID, or GID
    for (pid, uid, gid) in [
        (0, 1000, 1000),
        (-1, 1000, 1000),
        (99, 1000, 1000),
        (42, 1001, 1000),
        (42, 1000, 1001),
    ] {
        assert_eq!(
            check_peer_identity(pid, uid, gid, 42, 1000, 1000)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }

    assert!(check_unprivileged_ids([1000, 1000, 1000], [1000, 1000, 1000]).is_ok());
    // Reject any mismatch among real, effective, or saved UID/GID
    for (uids, gids) in [
        ([1000, 0, 1000], [1000, 1000, 1000]),
        ([1000, 1000, 0], [1000, 1000, 1000]),
        ([1000, 1000, 1000], [1000, 0, 1000]),
        ([1000, 1000, 1000], [1000, 1000, 0]),
    ] {
        assert_eq!(
            check_unprivileged_ids(uids, gids)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }
}

#[test]
fn verify_parent_peer_rejects_non_socket_and_mismatched_peer() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let regular = fs::File::create(root.path().join("not-a-socket"))?;
    assert_eq!(
        verify_parent_peer(&regular, true, false)
            .err()
            .and_then(|error| error.raw_os_error()),
        Some(nix::libc::ENOTSOCK)
    );

    // A socketpair created in this process reports our own PID, not our parent's PID
    let (local, _remote) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    assert_eq!(
        verify_parent_peer(&local, true, false)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        verify_parent_peer(&local, false, false)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    // A stream socket must be rejected when seqpacket is required
    let (stream_local, _stream_remote) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    assert_eq!(
        verify_parent_peer(&stream_local, true, false)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn verify_parent_peer_accepts_inherited_parent_seqpacket_socket() -> io::Result<()> {
    if std::env::var_os(PEER_CHILD_ENV).is_some() {
        let peer = verify_parent_peer(&io::stdin(), true, true)?;
        let expected_pid =
            u32::try_from(nix::unistd::getppid().as_raw()).map_err(io::Error::other)?;
        assert_eq!(peer.pid, expected_pid);
        assert_eq!(peer.uid, nix::unistd::getuid().as_raw());
        return Ok(());
    }

    let (_parent, child_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    let test_name = current_test_name()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", &test_name, "--nocapture"])
        .env(PEER_CHILD_ENV, "1")
        .stdin(Stdio::from(child_end))
        .output()?;
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
        "child peer verification failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn restrict_and_drop_capabilities_in_isolated_child() -> io::Result<()> {
    if std::env::var_os(CAPS_CHILD_ENV).is_some() {
        let original = thread::capabilities(None)?;
        restrict_capabilities(CapabilitySet::NET_RAW)?;
        let expected = narrow_capabilities(original, CapabilitySet::NET_RAW);
        confirm_capabilities(expected)?;
        drop_all_capabilities()?;
        let empty = CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        };
        confirm_capabilities(empty)?;
        let mismatched = CapabilitySets {
            effective: CapabilitySet::NET_RAW,
            ..empty
        };
        assert!(confirm_capabilities(mismatched).is_err());
        return Ok(());
    }

    let test_name = current_test_name()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", &test_name, "--nocapture"])
        .env(CAPS_CHILD_ENV, "1")
        .output()?;
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
        "child capability test failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn restrict_worker_process_hardens_child() -> io::Result<()> {
    if std::env::var_os(WORKER_CHILD_ENV).is_some() {
        restrict_worker_process(CapabilitySet::empty())?;
        assert!(thread::no_new_privs()?);
        assert_eq!(
            rustix::process::dumpable_behavior()?,
            rustix::process::DumpableBehavior::NotDumpable
        );
        assert_eq!(
            rustix::process::parent_process_death_signal()?,
            Some(rustix::process::Signal::KILL)
        );
        return Ok(());
    }

    let test_name = current_test_name()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", &test_name, "--nocapture"])
        .env(WORKER_CHILD_ENV, "1")
        .output()?;
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
        "child worker restriction failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
