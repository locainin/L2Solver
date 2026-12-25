//! Inspect installation metadata without launching any program
use std::{env, io, path::Path};

#[cfg(target_os = "linux")]
fn executable(path: &Path) -> bool {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn executable(path: &Path) -> bool {
    path.is_file()
}

pub(super) fn dependency(name: &str) -> &'static str {
    let Some(paths) = env::var_os("PATH") else {
        return "path_unset";
    };
    dependency_in_path(name, &paths)
}

fn dependency_in_path(name: &str, paths: &std::ffi::OsStr) -> &'static str {
    let mut status = "missing";
    // Bound filesystem lookups and distinguish an incomplete search from absence
    for (index, dir) in env::split_paths(paths).enumerate() {
        if index == 64 {
            return "search_limit";
        }
        // Never probe the current working directory for empty PATH entries
        if dir.as_os_str().is_empty() {
            continue;
        }
        let path = dir.join(name);
        match path.metadata() {
            Ok(meta) if meta.is_file() && executable(&path) => return "available",
            Ok(meta) if meta.is_file() => status = "not_executable",
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(_) if status == "missing" => status = "inaccessible",
            Ok(_) | Err(_) => {}
        }
    }
    status
}

#[cfg(all(target_os = "linux", feature = "live"))]
pub(super) fn helper_status() -> &'static str {
    use l2_helper::process_security::pin_trusted_executable;
    use std::{
        fs,
        os::{fd::AsRawFd, unix::fs::MetadataExt},
    };

    let Ok(exe) = env::current_exe() else {
        return "unknown";
    };
    let helper = exe.with_file_name("l2-capture-helper");
    match fs::symlink_metadata(&helper) {
        Ok(meta) if !meta.is_file() => return "invalid",
        Err(error) if error.kind() == io::ErrorKind::NotFound => return "missing",
        Err(_) => return "inaccessible",
        Ok(_) => {}
    }
    // Reuse the launcher's ownership and mode policy and check execution on the pinned inode
    match pin_trusted_executable(&helper) {
        Ok(pinned) => {
            let proc_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
            let can_execute = if Path::new("/proc/self/fd").is_dir() {
                executable(Path::new(&proc_path))
            } else {
                pinned.metadata().is_ok_and(|meta| meta.mode() & 0o111 != 0)
            };
            drop(pinned);
            if can_execute {
                "present"
            } else {
                "not_executable"
            }
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => "untrusted",
        Err(_) => "inaccessible",
    }
}

#[cfg(not(all(target_os = "linux", feature = "live")))]
pub(super) const fn helper_status() -> &'static str {
    "disabled"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;

    #[test]
    fn empty_path_and_directory_named_like_tool_do_not_report_not_executable()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(dependency_in_path("openssl", OsStr::new("")), "missing");
        let dir = tempfile::tempdir()?;
        fs::create_dir(dir.path().join("mytool"))?;
        assert_eq!(
            dependency_in_path("mytool", dir.path().as_os_str()),
            "missing"
        );
        // A regular file as a PATH entry triggers ENOTDIR and must not clobber missing/not_executable
        let not_a_dir = dir.path().join("file_entry");
        fs::write(&not_a_dir, b"x")?;
        assert_eq!(
            dependency_in_path("mytool", not_a_dir.as_os_str()),
            "missing"
        );
        Ok(())
    }
}
