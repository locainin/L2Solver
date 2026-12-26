use std::{
    cell::{Cell, RefCell},
    io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

type BeforeDirectoryExchangeHook = Box<dyn FnOnce() -> io::Result<()>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestFault {
    UnsupportedFilesystem,
    SecurePublication,
    FileSync,
    Link,
    DirectorySync,
    UnsupportedDirectoryExchange,
}

// Only the publication harness arms faults; every caller uses the same per-thread slot
thread_local! {
    pub(crate) static TEST_FAULT: Cell<Option<TestFault>> = const { Cell::new(None) };
    static BEFORE_DIRECTORY_EXCHANGE: RefCell<Option<BeforeDirectoryExchangeHook>> =
        const { RefCell::new(None) };
}

pub fn take_fault(fault: TestFault) -> bool {
    TEST_FAULT.with(|slot| {
        if slot.get() == Some(fault) {
            slot.set(None);
            true
        } else {
            false
        }
    })
}

pub fn set_before_directory_exchange(hook: impl FnOnce() -> io::Result<()> + 'static) {
    BEFORE_DIRECTORY_EXCHANGE.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

pub fn before_directory_exchange() -> io::Result<()> {
    let hook = BEFORE_DIRECTORY_EXCHANGE.with(|slot| slot.borrow_mut().take());
    hook.map_or(Ok(()), |hook| hook())
}

pub fn enter_filesystem_fault_root(base: &Path) -> io::Result<PathBuf> {
    let parent_namespace = std::env::var_os("L2_TEST_PARENT_MOUNT_NAMESPACE")
        .ok_or_else(|| io::Error::other("private mount namespace identity missing"))?;
    if std::fs::read_link("/proc/self/ns/mnt")?.as_os_str() == parent_namespace {
        return Err(io::Error::other(
            "full-filesystem test requires a private mount namespace",
        ));
    }

    let (Some(root), Some(name)) = (base.parent(), base.file_name()) else {
        return Err(io::Error::other(
            "filesystem fixture needs a named mount in a private root",
        ));
    };
    // The host's root UID is unmapped. The harness creates a root owned by the mapped UID 0
    rustix::process::chroot(root)?;
    std::env::set_current_dir("/")?;
    Ok(Path::new("/").join(name))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PauseStage {
    BeforeLink,
    AfterLink,
}

pub fn pause_before_link() -> io::Result<()> {
    pause_at(PauseStage::BeforeLink)
}

pub fn pause_after_link() -> io::Result<()> {
    pause_at(PauseStage::AfterLink)
}

fn pause_at(stage: PauseStage) -> io::Result<()> {
    let expected = match stage {
        PauseStage::BeforeLink => "before-link",
        PauseStage::AfterLink => "after-link",
    };
    if std::env::var("L2SOLVER_PUBLISH_PAUSE_STAGE")
        .ok()
        .as_deref()
        != Some(expected)
    {
        return Ok(());
    }
    let ready = PathBuf::from(std::env::var_os("L2SOLVER_PUBLISH_READY").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing publication-ready marker",
        )
    })?);
    let release = PathBuf::from(std::env::var_os("L2SOLVER_PUBLISH_RELEASE").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing publication-release marker",
        )
    })?);
    std::fs::write(ready, b"ready")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !release.exists() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for publication release",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{io, os::fd::AsRawFd, path::Path};

    use rustix::fs::{self, CWD, Mode, OFlags};

    #[test]
    fn relative_parent_cwd_identity() -> Result<(), Box<dyn std::error::Error>> {
        let cwd = tempfile::tempdir()?;
        let different_cwd = tempfile::tempdir()?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let held_cwd = fs::openat(CWD, cwd.path(), flags, Mode::empty())?;
        let trust = super::super::trust_policy::TrustPolicy::load()?;

        let root = fs::openat(CWD, "/", flags, Mode::empty())?;
        super::super::open_relative_parent(&trust, root, &held_cwd, cwd.path(), Path::new("."))?;

        let root = fs::openat(CWD, "/", flags, Mode::empty())?;
        let result = super::super::open_relative_parent(
            &trust,
            root,
            &held_cwd,
            different_cwd.path(),
            Path::new("missing"),
        );
        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        Ok(())
    }

    #[test]
    fn proc_fd_exact_held_file() -> Result<(), Box<dyn std::error::Error>> {
        let proc_fd = super::super::open_proc_fd_directory()?;
        let expected = std::fs::File::open(std::env::current_exe()?)?;
        let other = std::fs::File::open(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))?;

        assert!(
            super::super::verify_proc_fd_entry(
                &proc_fd,
                &expected,
                &expected.as_raw_fd().to_string(),
            )
            .is_ok()
        );
        assert!(super::super::verify_proc_fd_entry(
            &proc_fd,
            &expected,
            &other.as_raw_fd().to_string(),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn unsupported_tmpfile_errnos_are_classified() {
        for error_number in [
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EISDIR,
            libc::ENOENT,
            libc::EINVAL,
        ] {
            assert!(super::super::is_unsupported_tmpfile(
                &io::Error::from_raw_os_error(error_number)
            ));
        }
        assert!(super::super::is_unsupported_tmpfile(&io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported",
        )));
        assert!(!super::super::is_unsupported_tmpfile(
            &io::Error::from_raw_os_error(libc::EIO)
        ));
    }

    #[test]
    fn proc_fd_without_other_io() {
        for error_number in [
            libc::EACCES,
            libc::EPERM,
            libc::ENOENT,
            libc::ENOTDIR,
            libc::ELOOP,
            libc::ENOSYS,
            libc::EOPNOTSUPP,
            libc::EINVAL,
        ] {
            assert!(super::super::is_unavailable_proc_fd_error(
                &io::Error::from_raw_os_error(error_number)
            ));
        }
        assert!(super::super::is_unavailable_proc_fd_error(&io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported",
        )));
        assert!(!super::super::is_unavailable_proc_fd_error(
            &io::Error::from_raw_os_error(libc::EIO)
        ));
        assert!(!super::super::is_unavailable_proc_fd_error(
            &io::Error::from_raw_os_error(libc::EEXIST)
        ));
    }

    #[test]
    fn sync_errnos_without_io_failures() {
        for error_number in [libc::EINVAL, libc::EOPNOTSUPP, libc::ENOSYS] {
            assert!(super::super::is_unsupported_sync_error(
                &io::Error::from_raw_os_error(error_number)
            ));
        }
        assert!(super::super::is_unsupported_sync_error(&io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported",
        )));
        for error_number in [libc::EIO, libc::ENOSPC] {
            assert!(!super::super::is_unsupported_sync_error(
                &io::Error::from_raw_os_error(error_number)
            ));
        }
    }
}

#[cfg(test)]
#[path = "."]
mod suite {
    pub(super) use super::super as publish;

    pub(super) struct OwnedChild(pub(super) std::process::Child);

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    #[path = "directory/mod.rs"]
    mod directory;

    #[path = "concurrent_refresh.rs"]
    mod concurrent_refresh;

    #[path = "faults.rs"]
    mod faults;

    #[path = "trust.rs"]
    mod trust;

    #[path = "linux.rs"]
    mod linux;
}
