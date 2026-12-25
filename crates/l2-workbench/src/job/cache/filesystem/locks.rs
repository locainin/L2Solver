//! OS advisory file locks anchored to held cache directories

use super::dir::{HeldDirectory, open_error, same_file, set_private_file_mode, validate_component};
use crate::job::cache::error::{CacheError, Result};
use std::{
    fs::{self, File},
    io, thread,
    time::{Duration, Instant},
};

const INTERNAL_LOCK_WAIT: Duration = Duration::from_secs(5);
const INTERNAL_LOCK_RETRY: Duration = Duration::from_millis(10);

/// An OS advisory lock whose file descriptor stays open for the full lease
pub(in crate::job::cache) struct LockGuard {
    file: File,
}

impl HeldDirectory {
    pub(in crate::job::cache) fn lock(
        &self,
        file_name: &str,
        exclusive: bool,
    ) -> Result<LockGuard> {
        self.lock_inner(file_name, exclusive, true)
    }

    pub(in crate::job::cache) fn inspect_lock(&self, file_name: &str) -> Result<LockGuard> {
        self.lock_inner(file_name, true, false)
    }

    fn lock_inner(
        &self,
        file_name: &str,
        exclusive: bool,
        restrict_mode: bool,
    ) -> Result<LockGuard> {
        self.check_location()?;
        validate_component(file_name)?;

        #[cfg(unix)]
        let file = File::from(
            rustix::fs::openat(
                &self.file,
                file_name,
                rustix::fs::OFlags::RDWR
                    | if restrict_mode {
                        rustix::fs::OFlags::CREATE
                    } else {
                        rustix::fs::OFlags::empty()
                    }
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            )
            .map_err(|error| open_error(error, "cache lock must not be a symlink"))?,
        );
        #[cfg(not(unix))]
        let file = {
            let path = self.path.join(file_name);
            let metadata = fs::symlink_metadata(&path);
            match metadata {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(CacheError::UnsafePath("cache lock is a symlink"));
                }
                Ok(metadata) if !metadata.is_file() => {
                    return Err(CacheError::UnsafePath("cache lock is not a file"));
                }
                Ok(_) => File::options().read(true).write(true).open(path)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound && restrict_mode => {
                    File::options()
                        .read(true)
                        .write(true)
                        .create_new(true)
                        .open(path)?
                }
                Err(error) => return Err(error.into()),
            }
        };

        let held_metadata = file.metadata()?;
        let path_metadata = fs::symlink_metadata(self.path.join(file_name))?;
        if !path_metadata.is_file()
            || path_metadata.file_type().is_symlink()
            || !same_file(&held_metadata, &path_metadata)
        {
            return Err(CacheError::UnsafePath("cache lock changed while opening"));
        }
        if restrict_mode {
            set_private_file_mode(&file)?;
        }
        acquire_lock(&file, exclusive)?;
        Ok(LockGuard { file })
    }

    pub(in crate::job::cache) fn lock_with_retry(
        &self,
        file_name: &str,
        exclusive: bool,
    ) -> Result<LockGuard> {
        let deadline = Instant::now() + INTERNAL_LOCK_WAIT;
        loop {
            match self.lock(file_name, exclusive) {
                Ok(lock) => return Ok(lock),
                Err(CacheError::LockBusy) if Instant::now() < deadline => {
                    thread::sleep(INTERNAL_LOCK_RETRY);
                }
                Err(CacheError::LockBusy) => return Err(CacheError::CacheBusy),
                Err(error) => return Err(error),
            }
        }
    }
}

impl LockGuard {
    pub(in crate::job::cache) fn downgrade(&self) -> Result<()> {
        set_lock(&self.file, LockMode::Shared)
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // Explicit unlock releases the open file description even if a concurrent fork() inherited the fd
        unlock(&self.file);
    }
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}

fn acquire_lock(file: &File, exclusive: bool) -> Result<()> {
    let mode = if exclusive {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    };
    set_nonblocking_lock(file, mode)
}

#[cfg(not(any(
    target_os = "espidf",
    target_os = "horizon",
    target_os = "solaris",
    target_os = "vita",
    target_os = "wasi"
)))]
fn set_nonblocking_lock(file: &File, mode: LockMode) -> Result<()> {
    let operation = match mode {
        LockMode::Shared => rustix::fs::FlockOperation::NonBlockingLockShared,
        LockMode::Exclusive => rustix::fs::FlockOperation::NonBlockingLockExclusive,
    };
    match rustix::fs::flock(file, operation) {
        Ok(()) => Ok(()),
        Err(error)
            if error == rustix::io::Errno::WOULDBLOCK || error == rustix::io::Errno::AGAIN =>
        {
            Err(CacheError::LockBusy)
        }
        Err(error) => Err(io::Error::from(error).into()),
    }
}

#[cfg(any(
    target_os = "espidf",
    target_os = "horizon",
    target_os = "solaris",
    target_os = "vita",
    target_os = "wasi"
))]
fn set_nonblocking_lock(_file: &File, _mode: LockMode) -> Result<()> {
    Err(CacheError::InvalidInput(
        "OS advisory file locks are unavailable",
    ))
}

fn set_lock(file: &File, mode: LockMode) -> Result<()> {
    #[cfg(not(any(
        target_os = "espidf",
        target_os = "horizon",
        target_os = "solaris",
        target_os = "vita",
        target_os = "wasi"
    )))]
    {
        let operation = match mode {
            LockMode::Shared => rustix::fs::FlockOperation::LockShared,
            LockMode::Exclusive => rustix::fs::FlockOperation::LockExclusive,
        };
        rustix::fs::flock(file, operation).map_err(io::Error::from)?;
        Ok(())
    }
    #[cfg(any(
        target_os = "espidf",
        target_os = "horizon",
        target_os = "solaris",
        target_os = "vita",
        target_os = "wasi"
    ))]
    {
        let _ = (file, mode);
        Err(CacheError::InvalidInput(
            "OS advisory file locks are unavailable",
        ))
    }
}

fn unlock(file: &File) {
    #[cfg(not(any(
        target_os = "espidf",
        target_os = "horizon",
        target_os = "solaris",
        target_os = "vita",
        target_os = "wasi"
    )))]
    {
        let _ = rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock);
    }
    #[cfg(any(
        target_os = "espidf",
        target_os = "horizon",
        target_os = "solaris",
        target_os = "vita",
        target_os = "wasi"
    ))]
    {
        let _ = file;
    }
}

#[cfg(all(test, unix))]
mod lock_tests {
    use super::*;

    #[test]
    fn dropping_lock_guard_unlocks_even_with_duplicated_fd()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let held = HeldDirectory::open_root(dir.path())?;
        let guard = held.lock("entry.lock", true)?;
        // Simulate a concurrent fork() holding a duplicated descriptor before execve()
        let inherited = guard.file.try_clone()?;
        drop(guard);

        let reacquired = held.lock("entry.lock", false)?;
        drop(reacquired);
        drop(inherited);
        Ok(())
    }
}
